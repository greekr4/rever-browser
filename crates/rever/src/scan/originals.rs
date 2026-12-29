//! What the source maps of the site's scripts give: the calls in its original files, and where the
//! code of a script was written. The app asks for a map itself, so neither a map nor a file out of
//! it is ever in the captured traffic, where an agent would read the code of a script once more.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use futures::future::{Either, select};
use regex::Regex;
use rever_analysis::source_scan::{SourceFindings, scan_sources};
use rever_core::traffic::StoredRequest;
use rever_scan_report::SOURCE_MAP;
use rever_scope::fence;
use rever_scope::site_pause::SitePause;
use rever_tools_scripts::sourcemap::{ScriptMap, named_map, read_map};
use url::Url;

use super::seen_links::{SHARED_TURN, turn};
use crate::scan_report::{SOURCE_BODY_BYTES, SiteCalls, add_new, guarded, scrub};

/// A larger map is not read.
const MAP_BYTES: usize = 32 * 1024 * 1024;
/// Misses in a row that end the asking for the site.
const MISSES: usize = 3;
/// How long one reading of the scripts may ask for maps, and what it reads of them in all.
const TIME: Duration = Duration::from_secs(30);
const ALL_BYTES: usize = 8 * MAP_BYTES;
/// The bytes that the places of all scripts of a scan may take in memory.
const PLACES: usize = 32 * 1024 * 1024;

/// `?page=` and `&page=`.
static SENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[?&]([\w-]+)=").expect("constant pattern"));

/// The endings of files with code. What a bundler adds has none: `webpack/runtime/load script`.
const CODE: [&str; 10] = [
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte",
];
/// In the names of files that the site did not write.
const FOREIGN: [&str; 5] = [
    "node_modules/",
    "bower_components/",
    "(webpack)",
    "[turbopack]",
    "\0",
];
/// The calls, constants and sockets that are kept of the original files. A report shows fewer.
const MOST: usize = 2_000;
/// The parameters in comments that are kept.
const PARAMS: usize = 200;

/// What the maps of one scan gave. The copies of its [`SiteCalls`] share it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Originals(Arc<Mutex<Known>>);

#[derive(Debug, Default)]
struct Known {
    /// The scripts whose map was asked for.
    asked: HashSet<String>,
    /// The misses in a row, of maps that a script names and of those that none names.
    misses: [usize; 2],
    /// The original files read, as a hash of their name and their text.
    read: HashSet<u64>,
    /// Where the code of a script was written, by its address, and the bytes that this takes.
    places: HashMap<String, Places>,
    size: usize,
    /// What the static pass found in the files.
    found: SourceFindings,
    /// The maps and the files read since the last line of the log.
    new: (usize, usize),
    /// Whether the time or the room ended before all maps were read.
    late: bool,
}

/// From which byte on the code of a script comes from which file and which 0-based line.
type Stretch = (u32, Option<(u32, u32)>);

#[derive(Debug)]
struct Places {
    /// The names of the files that the stretches are from.
    files: Vec<String>,
    stretches: Vec<Stretch>,
}

impl Originals {
    fn known(&self) -> MutexGuard<'_, Known> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks for the maps of the scripts among `rows` ([`crate::scan_report::script_rows`]) that
    /// no reading asked for yet, and reads them one after the other.
    pub(crate) fn read(
        &self,
        rows: &[Arc<StoredRequest>],
        calls: &SiteCalls,
        stop: &AtomicBool,
        pause: &SitePause,
    ) {
        self.read_with(rows, calls, stop, pause, async |map| {
            read_map(&map, MAP_BYTES, pause).await
        });
    }

    fn read_with(
        &self,
        rows: &[Arc<StoredRequest>],
        calls: &SiteCalls,
        stop: &AtomicBool,
        pause: &SitePause,
        ask: impl AsyncFn(String) -> Result<ScriptMap, String>,
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let Ok(runtime) = runtime else {
            return;
        };
        let end = Instant::now() + TIME;
        let over = || Instant::now() >= end || stop.load(Ordering::Relaxed);
        let mut room = ALL_BYTES;
        let mut scripts: Vec<(&str, &str, bool)> = rows
            .iter()
            .filter(|row| row.response_body_base64 != Some(true))
            .filter_map(|row| {
                let cut = row.response_body_truncated == Some(true);
                Some((row.url.as_str(), row.response_body.as_deref()?, cut))
            })
            // Not the scripts in a page, and not a page in the place of a script.
            .filter(|(url, body, _)| !url.contains('#') && !body.trim_start().starts_with('<'))
            // Other people's code has the largest maps.
            .filter(|(url, _, _)| turn(url) < SHARED_TURN)
            .collect();
        scripts.sort_by_key(|(url, _, _)| (calls.unloaded(url), turn(url)));
        let mut first = true;
        for (url, body, cut) in &scripts {
            let named = named_map(body);
            let Some(map) = address_of(url, named) else {
                continue;
            };
            let kind = usize::from(named.is_none());
            let done = |known: &Known| known.misses[kind] == MISSES || known.asked.contains(*url);
            if !done(&self.known()) && !map.starts_with("data:") {
                pause.wait(over);
            }
            {
                let mut known = self.known();
                if done(&known) {
                    continue;
                }
                // A map that stands in its script needs no waiting.
                if room < MAP_BYTES || over() {
                    known.late = true;
                    break;
                }
                known.asked.insert((*url).to_owned());
            }
            let ended = async {
                while !over() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            };
            let answer =
                runtime.block_on(async { select(Box::pin(ask(map)), Box::pin(ended)).await });
            match answer {
                Either::Left((Ok(map), _)) if !over() => {
                    room = room.saturating_sub(map.size);
                    self.known().misses[kind] = 0;
                    let cut = self.take(url, body, map, &over);
                    // The next reading takes the rest. A map that gave nothing in the time of a
                    // whole reading would not end.
                    if cut.is_some_and(|new| new > 0 || !first) {
                        self.known().asked.remove(*url);
                    }
                }
                // The site gets too many requests, which says nothing about its maps. The next
                // reading asks for this one again.
                Either::Left((Err(_), _)) if pause.is_on() => {
                    self.known().asked.remove(*url);
                }
                // The end of a script that is not whole can name a map: a guess beside it that
                // fails says nothing about the others.
                Either::Left((Err(_), _)) if named.is_none() && *cut => {}
                Either::Left((Err(_), _)) => self.known().misses[kind] += 1,
                Either::Left((Ok(_), _)) | Either::Right(_) => {
                    let mut known = self.known();
                    known.late = true;
                    // Others used up its time, so the next reading asks for it again.
                    if !first {
                        known.asked.remove(*url);
                    }
                    break;
                }
            }
            first = false;
        }
        // The static pass saw one file at a time. A parameter that the site sends is no secret of
        // a comment.
        let mut params = std::mem::take(&mut self.known().found.comment_params);
        if !params.is_empty() {
            let read = |body: &'_ str| body.floor_char_boundary(SOURCE_BODY_BYTES);
            let sent = scripts
                .iter()
                .flat_map(|(_, body, _)| SENT.captures_iter(&body[..read(body)]));
            let sent: HashSet<&str> = sent.map(|sent| sent.extract::<1>().1[0]).collect();
            params.retain(|param| {
                let name = param.param.split('=').next().unwrap_or_default();
                !sent.contains(name)
            });
        }
        let mut known = self.known();
        known.found.comment_params = params;
        known.late &= !stop.load(Ordering::Relaxed);
    }

    /// Reads the original files of `map`, the one of the script `url` with the text `body`, until
    /// it is `over`. Each is dropped before the next one comes. When that is before the end, it
    /// gives how many new files it read, and the script has no places yet.
    pub(crate) fn take(
        &self,
        url: &str,
        body: &str,
        mut map: ScriptMap,
        over: &dyn Fn() -> bool,
    ) -> Option<usize> {
        let (mut read, mut cut) = (0, false);
        for (file, text) in map.take_texts() {
            if over() {
                cut = true;
                break;
            }
            let name = map.file(file).map(|file| shown(&file));
            let Some(name) = name.filter(|name| is_own(name)) else {
                continue;
            };
            let mut hasher = DefaultHasher::new();
            (&name, &text).hash(&mut hasher);
            // Two pieces of a build can hold the same file.
            if !self.known().read.insert(hasher.finish()) {
                continue;
            }
            read += 1;
            let place = format!("{url}{SOURCE_MAP}{name}");
            let mut found = guarded(|| scan_sources(&[(&place, &code_of(&name, &text))]));
            for call in &mut found.endpoints {
                call.at = None;
            }
            // `// see https://help.test/faq?q=1`: the address of another site.
            found.comment_params.retain(|param| {
                let path = param
                    .path
                    .as_deref()
                    .and_then(|path| path[1..].split_once('/'));
                let end = path.and_then(|(first, _)| first.rsplit_once('.'));
                end.is_none_or(|(_, end)| end.bytes().any(|b| !b.is_ascii_alphabetic()))
            });
            let mut known = self.known();
            let all = &known.found;
            found
                .endpoints
                .truncate(MOST.saturating_sub(all.endpoints.len()));
            found
                .constants
                .truncate(MOST.saturating_sub(all.constants.len()));
            found
                .sockets
                .truncate(MOST.saturating_sub(all.sockets.len()));
            let params = PARAMS.saturating_sub(all.comment_params.len());
            found.comment_params.truncate(params);
            add_new(&mut known.found, found);
        }
        let small = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let mut files = Vec::new();
        let mut numbers: HashMap<usize, Option<u32>> = HashMap::new();
        // The static pass and the analysts read no more of a script.
        let stretches = match cut {
            true => Vec::new(),
            false => map.stretches(body, SOURCE_BODY_BYTES),
        };
        let stretches = stretches.into_iter().map(|(at, from)| {
            let from = from.and_then(|(file, line)| {
                let number = numbers.entry(file).or_insert_with(|| {
                    cut |= over();
                    let name = map.file(file).filter(|_| !cut)?;
                    files.push(shown(&name));
                    Some(small(files.len() - 1))
                });
                Some(((*number)?, small(line)))
            });
            (small(at), from)
        });
        let stretches: Vec<Stretch> = stretches.collect();
        let names: usize = files.iter().map(String::len).sum();
        let size = names + stretches.len() * size_of::<Stretch>();
        let mut known = self.known();
        known.new = (known.new.0 + 1, known.new.1 + read);
        if cut {
            known.late = true;
            return Some(read);
        }
        if known.size + size > PLACES {
            known.late = true;
            return None;
        }
        known.size += size;
        let places = Places { files, stretches };
        known.places.insert(url.to_owned(), places);
        None
    }

    /// What the original files name.
    pub(crate) fn found(&self) -> SourceFindings {
        self.known().found.clone()
    }

    /// The original file, and the line there, of the code at the byte `at` of the script `url`.
    pub(crate) fn place(&self, url: &str, at: usize) -> Option<(String, usize)> {
        let known = self.known();
        let Places { files, stretches } = known.places.get(url)?;
        let next = stretches.partition_point(|(from, _)| *from as usize <= at);
        let (file, line) = stretches.get(next.checked_sub(1)?)?.1?;
        let file = files.get(file as usize).filter(|file| !file.is_empty())?;
        Some((file.clone(), line as usize + 1))
    }

    /// A line of the log about the maps read since the last one.
    pub(crate) fn news(&self) -> Option<String> {
        let mut known = self.known();
        let (maps, files) = std::mem::take(&mut known.new);
        let late = std::mem::take(&mut known.late);
        let read = format!("Read {maps} source map(s) with {files} new file(s) of the site");
        let rest = "The time or the memory for source maps ended before all of them were read";
        let lines = [(maps > 0).then_some(read), late.then(|| rest.to_owned())];
        let lines: Vec<String> = lines.into_iter().flatten().collect();
        (!lines.is_empty()).then(|| lines.join(". "))
    }
}

/// Where the map of the script `url` is: at the address that it `named`, or beside it. One at
/// another site is not asked for.
fn address_of(url: &str, named: Option<&str>) -> Option<String> {
    if let Some(map) = named.filter(|named| named.starts_with("data:")) {
        return Some(map.to_owned());
    }
    let own = Url::parse(url).ok()?;
    let map = named.map_or_else(
        || {
            let mut map = own.clone();
            map.set_query(None);
            map.set_path(&format!("{}.map", own.path()));
            Some(map)
        },
        |named| own.join(named).ok(),
    )?;
    let of_site = map.origin() == own.origin() && !fence::deletes("GET", map.as_str());
    of_site.then(|| map.into())
}

/// The name of an original file as the report shows it: `src/api/admin.js` for
/// `webpack://shop/./src/api/admin.js?5c1c` and for `../../src/api/admin.js`.
fn shown(file: &str) -> String {
    let file = file.split(['?', '#']).next().unwrap_or(file);
    let mut path = file.split_once("://").map_or(file, |(_, rest)| {
        rest.split_once('/').map_or(rest, |(_, path)| path)
    });
    while let Some(rest) = ["../", "./", "/"]
        .iter()
        .find_map(|up| path.strip_prefix(up))
    {
        path = rest;
    }
    // A name that long is none. The report writes it as text, so no mark of Markdown or HTML stays.
    let end = path.floor_char_boundary(300);
    let mark = |c: char| c.is_control() || matches!(c, '<' | '>' | '`');
    scrub(&path[..end].replace(mark, "_").replace("](", "] ("))
}

/// Whether the original file `name` has code that the site's own people wrote.
fn is_own(name: &str) -> bool {
    CODE.iter().any(|end| name.ends_with(end))
        && !FOREIGN.iter().any(|part| name.contains(part))
        && !name.starts_with("vite/")
}

/// The code of the original file `name`. Around the scripts of a `.vue` file only its lines are
/// left, so that each call keeps its own.
fn code_of<'a>(name: &str, text: &'a str) -> Cow<'a, str> {
    static SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<script\b[^>]*>(.*?)</script\s*>").expect("constant pattern")
    });
    if !name.ends_with(".vue") && !name.ends_with(".svelte") {
        return Cow::Borrowed(text);
    }
    let lines = |text: &str| "\n".repeat(text.matches('\n').count());
    let (mut code, mut at) = (String::new(), 0);
    for script in SCRIPT.captures_iter(text).filter_map(|found| found.get(1)) {
        code.push_str(&lines(&text[at..script.start()]));
        code.push_str(script.as_str());
        at = script.end();
    }
    Cow::Owned(code)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SITE: &str = "https://shop.test";

    fn script(path: &str, body: &str) -> Arc<StoredRequest> {
        Arc::new(StoredRequest {
            url: format!("{SITE}{path}"),
            resource_type: "Script".to_owned(),
            response_body: Some(body.to_owned()),
            ..StoredRequest::default()
        })
    }

    fn map_of(map: serde_json::Value) -> Result<ScriptMap, String> {
        ScriptMap::new(&map.to_string())
    }

    /// Reads the maps of `rows` from a site that answers with `answer`. Gives what was asked for.
    fn read(
        originals: &Originals,
        rows: &[Arc<StoredRequest>],
        answer: impl Fn(&str) -> Result<ScriptMap, String>,
    ) -> Vec<String> {
        let asked = Mutex::new(Vec::new());
        let stop = AtomicBool::new(false);
        let pause = no_pause();
        originals.read_with(rows, &SiteCalls::default(), &stop, &pause, async |map| {
            let answer = answer(&map);
            asked.lock().unwrap().push(map);
            answer
        });
        asked.into_inner().unwrap()
    }

    fn no_pause() -> SitePause {
        SitePause::new(SITE)
    }

    fn no_map(_: &str) -> Result<ScriptMap, String> {
        Err("a page".to_owned())
    }

    #[test]
    fn the_original_files_of_the_site_are_read_and_each_once() {
        let map = |_: &str| {
            map_of(json!({
                "version": 3,
                "sources": [
                    "webpack://shop/./src/api/admin.ts",
                    "webpack://shop/./node_modules/http/index.js",
                    "webpack://shop/webpack/runtime/load script",
                    "webpack://shop/./src/Team.vue?5c1c",
                    "webpack://shop/./src/names.js",
                ],
                "sourcesContent": [
                    "// fetch('/api/old');\n// also ?trace=1\nfetch('/api/admin');",
                    "fetch('/api/library')",
                    "fetch('/api/runtime')",
                    "<template>it's\n</template>\n<script>\nfetch('/api/team')</script>",
                ],
                // The second call of the script is from the line 3 of the first file.
                "mappings": "AAAA,OAEA",
            }))
        };
        let originals = Originals::default();
        let body = "a();b();\n//# sourceMappingURL=admin.js.map";
        let rows = [script("/js/admin.js", body), script("/js/b.js", body)];
        let asked = read(&originals, &rows, map);
        assert_eq!(asked, vec![format!("{SITE}/js/admin.js.map"); 2]);
        let found = originals.found();
        let calls: Vec<(&str, &str, usize, bool)> = found
            .endpoints
            .iter()
            .map(|e| (e.url.as_str(), e.script.as_str(), e.line, e.commented))
            .collect();
        let of = |file: &str| format!("{SITE}/js/admin.js{SOURCE_MAP}{file}");
        assert_eq!(
            calls,
            [
                ("/api/old", of("src/api/admin.ts").as_str(), 1, true),
                ("/api/admin", of("src/api/admin.ts").as_str(), 3, false),
                ("/api/team", of("src/Team.vue").as_str(), 4, false),
            ]
        );
        assert!(found.endpoints.iter().all(|e| e.at.is_none()));
        assert_eq!(found.comment_params[0].param, "trace=1");
        let place = |at| originals.place(&format!("{SITE}/js/admin.js"), at);
        assert_eq!(place(0), Some(("src/api/admin.ts".to_owned(), 1)));
        assert_eq!(place(7), Some(("src/api/admin.ts".to_owned(), 3)));
        assert_eq!(originals.place(&format!("{SITE}/js/c.js"), 0), None);
        let line = "Read 2 source map(s) with 2 new file(s) of the site";
        assert_eq!(originals.news().as_deref(), Some(line));
        assert_eq!(originals.news(), None);
        // The next reading asks for nothing again.
        assert!(read(&originals, &rows, map).is_empty());
    }

    #[test]
    fn three_misses_in_a_row_end_the_asking_for_maps_that_no_script_names() {
        let originals = Originals::default();
        let plain = |n: usize| script(&format!("/js/page{n}.js?v=2"), "a()");
        let rows: Vec<_> = (0..5).map(plain).collect();
        let guessed = |n: usize| format!("{SITE}/js/page{n}.js.map");
        let asked = read(&originals, &rows, no_map);
        assert_eq!(asked, [guessed(0), guessed(1), guessed(2)]);
        // One that is named is asked for all the same.
        let named = script("/js/c.js", "a()\n//# sourceMappingURL=/maps/c.map");
        let rows = [plain(5), named];
        assert_eq!(
            read(&originals, &rows, no_map),
            [format!("{SITE}/maps/c.map")]
        );
        // An answer between them begins the count again.
        let originals = Originals::default();
        let rows: Vec<_> = (0..7).map(plain).collect();
        let empty = |map: &str| match map == guessed(1) {
            true => map_of(json!({ "sources": ["a.js"], "mappings": "" })),
            false => no_map(map),
        };
        assert_eq!(read(&originals, &rows, empty).len(), 5);
        assert!(originals.found().is_empty());
    }

    #[test]
    fn only_the_maps_of_the_sites_own_code_are_asked_for() {
        let at = |url: &str, named: &str| address_of(&format!("{SITE}{url}"), Some(named));
        assert_eq!(
            at("/js/a.js?v=1", "a.js.map?v=1"),
            Some(format!("{SITE}/js/a.js.map?v=1"))
        );
        assert_eq!(at("/js/a.js", "https://maps.test/a.js.map"), None);
        assert_eq!(at("/js/a.js", "/users/7/delete"), None);
        assert!(at("/js/a.js", "data:application/json,{}").is_some());
        let rows = [
            script("/js/vendors~main.js", "a()"),
            script("/orders#inline-script-1-L20", "a()"),
            script("/js/gone.js", "<!doctype html>"),
        ];
        assert!(read(&Originals::default(), &rows, no_map).is_empty());
    }

    /// The bundle of a large site is longer than what the static pass reads of it.
    #[test]
    fn a_script_that_is_read_in_part_has_its_map_and_its_places_as_far_as_that() {
        let code = format!("a();{}b();", " ".repeat(SOURCE_BODY_BYTES));
        let body = format!("{code}\n//# sourceMappingURL=/maps/big.map");
        // The first four letters are of the file, and so is all that follows.
        let map = |_: &str| map_of(json!({ "sources": ["src/a.js"], "mappings": "AAAA,IACA" }));
        let originals = Originals::default();
        let asked = read(&originals, &[script("/js/big.js", &body)], map);
        assert_eq!(asked, [format!("{SITE}/maps/big.map")]);
        let place = |at| originals.place(&format!("{SITE}/js/big.js"), at);
        let second = Some(("src/a.js".to_owned(), 2));
        assert_eq!(place(SOURCE_BODY_BYTES - 1), second);
        assert_eq!(place(SOURCE_BODY_BYTES), None);
    }

    #[test]
    fn a_guess_for_a_script_that_was_cut_is_no_miss_of_the_others() {
        let cut = |n: usize| {
            let row = script(&format!("/js/big{n}.js"), "a()");
            Arc::new(StoredRequest {
                response_body_truncated: Some(true),
                ..(*row).clone()
            })
        };
        let rows: Vec<_> = (0..MISSES).map(cut).collect();
        let rows = [rows, vec![script("/js/page.js", "a()")]].concat();
        let asked = read(&Originals::default(), &rows, no_map);
        assert_eq!(asked.len(), MISSES + 1);
    }

    #[test]
    fn one_reading_takes_so_many_bytes_of_maps_and_the_next_one_goes_on() {
        let originals = Originals::default();
        let rows: Vec<_> = (0..10)
            .map(|n| script(&format!("/js/page{n}.js"), "a()"))
            .collect();
        let map = |_: &str| {
            let mut map = map_of(json!({ "sources": ["a.js"], "mappings": "" }))?;
            map.size = MAP_BYTES;
            Ok(map)
        };
        assert_eq!(read(&originals, &rows, map).len(), 8);
        let line = "Read 8 source map(s) with 0 new file(s) of the site. The time or the memory for \
            source maps ended before all of them were read";
        assert_eq!(originals.news().as_deref(), Some(line));
        assert_eq!(read(&originals, &rows, map).len(), 2);
    }

    /// Only the files that code is from are kept by name.
    #[test]
    fn the_places_of_a_scan_have_one_limit() {
        let originals = Originals::default();
        let sources: Vec<String> = (0..9_000).map(|n| format!("src/{n}.js")).collect();
        let map = |_: &str| map_of(json!({ "sources": sources, "mappings": "AACA" }));
        read(&originals, &[script("/js/a.js", "a()")], map);
        let known = originals.known();
        assert_eq!(known.places[&format!("{SITE}/js/a.js")].files, ["src/0.js"]);
        assert_eq!(known.size, "src/0.js".len() + 2 * size_of::<Stretch>());
        drop(known);
        originals.known().size = PLACES;
        read(&originals, &[script("/js/b.js", "a()")], map);
        assert!(originals.place(&format!("{SITE}/js/a.js"), 0).is_some());
        assert_eq!(originals.place(&format!("{SITE}/js/b.js"), 0), None);
    }

    #[test]
    fn a_scan_that_was_stopped_waits_for_no_map() {
        let originals = Originals::default();
        let stop = AtomicBool::new(false);
        let pause = no_pause();
        let rows = [script("/js/a.js", "a()")];
        originals.read_with(&rows, &SiteCalls::default(), &stop, &pause, async |_| {
            stop.store(true, Ordering::Relaxed);
            futures::future::pending().await
        });
        assert_eq!(originals.news(), None);
    }

    /// Three misses in a row would end the maps of the site.
    #[test]
    fn a_site_that_gets_too_many_requests_is_asked_for_its_maps_again() {
        let originals = Originals::default();
        let names = ["/js/a.js", "/js/b.js", "/js/c.js"];
        let rows = names.map(|name| script(name, "a()"));
        let (pause, stop) = (no_pause(), AtomicBool::new(false));
        let asked = Mutex::new(Vec::new());
        originals.read_with(&rows, &SiteCalls::default(), &stop, &pause, async |_| {
            asked.lock().unwrap().push(Instant::now());
            pause.answered(rever_scope::site_pause::Answer {
                url: SITE,
                sent_ms: u64::MAX - 1,
                status: 429,
                retry_after: Some("1"),
                is_page: false,
            });
            Err("HTTP 429".to_owned())
        });
        let asked = asked.into_inner().unwrap();
        assert_eq!(asked.len(), 3);
        let waited = |at: &[Instant]| at[1] - at[0] > Duration::from_millis(900);
        assert!(asked.windows(2).all(waited), "{asked:?}");
        assert_eq!(read(&originals, &rows, no_map).len(), 3);
        // Those were misses.
        assert!(read(&originals, &[script("/js/d.js", "a()")], no_map).is_empty());
    }

    #[test]
    fn a_map_that_comes_when_the_time_ended_is_read_the_next_time() {
        let map = json!({ "sources": ["src/a.js"], "mappings": "AAAA" });
        let inline = format!("a()\n//# sourceMappingURL=data:application/json,{map}");
        let rows = [
            script("/js/a.js", "a()"),
            script("/js/b.js", "a()"),
            script("/js/c.js", &inline),
        ];
        let originals = Originals::default();
        let stop = AtomicBool::new(false);
        let pause = no_pause();
        let asked = Mutex::new(Vec::new());
        // The time ends with the answer for the second one.
        let read = |last: &str| {
            originals.read_with(&rows, &SiteCalls::default(), &stop, &pause, async |at| {
                stop.store(at.ends_with(last), Ordering::Relaxed);
                asked.lock().unwrap().push(at);
                map_of(map.clone())
            });
            std::mem::take(&mut *asked.lock().unwrap()).len()
        };
        let place = |name: &str| originals.place(&format!("{SITE}/js/{name}.js"), 0);
        assert_eq!(read("/b.js.map"), 2);
        assert_eq!(
            ["a", "b", "c"].map(|name| place(name).is_some()),
            [true, false, false]
        );
        stop.store(false, Ordering::Relaxed);
        assert_eq!(read("/none"), 2);
        assert!(["b", "c"].iter().all(|name| place(name).is_some()));
    }

    /// A map with 1,500 files in `folder`, each with a call of its own.
    fn many_files(folder: &str) -> Result<ScriptMap, String> {
        let files = 0..1_500;
        let texts: Vec<String> = files
            .clone()
            .map(|n| format!("fetch('/api/a{n}')"))
            .collect();
        let names: Vec<String> = files.map(|n| format!("{folder}/{n}.js")).collect();
        map_of(json!({ "sources": names, "sourcesContent": texts, "mappings": "AAAA" }))
    }

    #[test]
    fn the_next_reading_takes_the_files_of_a_map_that_the_time_left_out() {
        let originals = Originals::default();
        let rows = [script("/js/a.js", "a()")];
        let stop = AtomicBool::new(false);
        let pause = no_pause();
        std::thread::scope(|threads| {
            // The time ends after the first files.
            threads.spawn(|| {
                while originals.known().read.is_empty() {
                    std::thread::sleep(Duration::from_millis(1));
                }
                stop.store(true, Ordering::Relaxed);
            });
            originals.read_with(&rows, &SiteCalls::default(), &stop, &pause, async |_| {
                many_files("src")
            });
        });
        let first = originals.found().endpoints.len();
        assert!((1..1_500).contains(&first), "{first}");
        let place = || originals.place(&format!("{SITE}/js/a.js"), 0);
        assert_eq!(place(), None);
        let line = format!("Read 1 source map(s) with {first} new file(s) of the site");
        assert_eq!(originals.news(), Some(line));

        assert_eq!(read(&originals, &rows, |_| many_files("src")).len(), 1);
        let found = originals.found().endpoints;
        let calls: HashSet<&str> = found.iter().map(|call| call.url.as_str()).collect();
        assert_eq!((found.len(), calls.len()), (1_500, 1_500));
        assert_eq!(place(), Some(("src/0.js".to_owned(), 1)));
        assert!(read(&originals, &rows, |_| many_files("src")).is_empty());
    }

    #[test]
    fn a_map_that_gives_nothing_in_one_reading_is_not_asked_for_again() {
        let originals = Originals::default();
        let rows = [script("/js/a.js", "a()")];
        let stop = &AtomicBool::new(false);
        let pause = no_pause();
        std::thread::scope(|threads| {
            originals.read_with(&rows, &SiteCalls::default(), stop, &pause, async |_| {
                threads.spawn(move || stop.store(true, Ordering::Relaxed));
                many_files("node_modules/a")
            });
        });
        assert!(read(&originals, &rows, no_map).is_empty());
    }

    #[test]
    fn a_parameter_in_a_comment_is_only_listed_when_no_script_sends_it() {
        let text =
            "// /orders?page=2 and /orders?trace=1\n// https://help.test/faq?topic=maps\nx()";
        let map = |_: &str| {
            map_of(json!({
                "sources": ["src/a.js"], "sourcesContent": [text], "mappings": "AAAA",
            }))
        };
        let originals = Originals::default();
        let body = "x(`/orders?page=${n}`)\n//# sourceMappingURL=a.js.map";
        read(&originals, &[script("/js/a.js", body)], map);
        let found = originals.found().comment_params;
        let params: Vec<&str> = found.iter().map(|param| param.param.as_str()).collect();
        assert_eq!(params, ["trace=1"]);
    }

    #[test]
    fn a_file_has_the_name_that_its_people_know() {
        for (file, name) in [
            ("webpack://shop/./src/a.js?5c1c", "src/a.js"),
            ("webpack:///src/a.js", "src/a.js"),
            ("../../src/a.js", "src/a.js"),
            ("a.js", "a.js"),
            ("app/(shop)/[id].js", "app/(shop)/[id].js"),
            ("a/<img src=x>\n[b](c).js", "a/_img src=x__[b] (c).js"),
        ] {
            assert_eq!(shown(file), name);
        }
        for name in [
            "node_modules/a/b.js",
            "webpack/bootstrap",
            "(webpack)/buildin/global.js",
            "src/a.css",
            "\0vite/preload-helper.js",
            "vite/preload-helper.js",
        ] {
            assert!(!is_own(name), "{name}");
        }
        assert!(is_own("src/invite/accept.tsx"));
    }
}
