//! Addresses that begin with a word for a folder, as the applications of Nexacro have them:
//! `this.transaction("close", "svc::orders/close.do", ..)`, with
//! `<Service prefixid="svc" type="JSP" url="./svc/"/>` in `default_typedef.xml`. No text has the
//! whole address. One that was requested and ends like such a text says what the word stands for, and
//! every other text with the word is an address too.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::{Rows, SeenCall, SourceEndpoint, UNKNOWN_METHOD, refill, spend};
use crate::endpoint_template::is_file_address;

/// Texts that are read, and addresses that are found.
const TEXTS: usize = 20_000;
const CALLS: usize = 1_000;

/// `"dep::orders/close.do"`.
static WORDED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`]([A-Za-z_][\w-]{0,30}::?)/?([A-Za-z_][\w.-]*(?:/[\w.-]+)*)["'`]"#)
        .expect("constant pattern")
});
/// A tag with its attributes, an object with its fields.
static GROUP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<\w[^<>]*>|\{[^{}]*\}").expect("constant pattern"));
/// `url="/base/dep/"`, `"url": "/base/dep/"`.
static PAIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([\w-]+)["']?\s*[=:]\s*["']([^"'<>]*)["']"#).expect("constant pattern")
});

/// A text with a word before it.
struct Text<'a> {
    script: &'a str,
    body: &'a str,
    at: usize,
    /// `dep::`.
    word: &'a str,
    /// `orders/close.do`.
    rest: &'a str,
}

/// What a word stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Folder {
    origin: String,
    /// `/base/dep/`.
    path: String,
}

/// The ending of a file: `do` of `orders/close.do`.
fn ending(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.').map_or("", |(_, ending)| ending)
}

/// What the texts of the scripts say with the addresses that were requested.
#[derive(Default)]
struct Words<'a> {
    folders: BTreeMap<&'a str, Folder>,
    /// How the requested ones were sent and what they end with.
    methods: BTreeSet<&'a str>,
    endings: BTreeSet<&'a str>,
}

fn texts<'a>(scripts: &[(&'a str, &'a str)]) -> Vec<Text<'a>> {
    let all = scripts.iter().flat_map(|&(script, body)| {
        WORDED.captures_iter(body).filter_map(move |found| {
            let (at, word, rest) = (found.get(0)?.start(), found.get(1)?, found.get(2)?);
            Some(Text {
                script,
                body,
                at,
                word: word.as_str(),
                rest: rest.as_str(),
            })
        })
    });
    all.take(TEXTS).collect()
}

impl<'a> Words<'a> {
    fn of(texts: &[Text<'a>], seen: &[SeenCall<'a>]) -> Self {
        let mut rests: BTreeMap<&'a str, BTreeSet<&'a str>> = BTreeMap::new();
        for text in texts {
            rests.entry(text.word).or_default().insert(text.rest);
        }
        let mut words = Self::default();
        for (word, rests) in rests {
            let mut folders: BTreeMap<(&str, &str), Vec<(&'a str, &'a str)>> = BTreeMap::new();
            for one in seen {
                if !spend(rests.len()) {
                    break;
                }
                for rest in &rests {
                    let folder = one.path.strip_suffix(rest);
                    if let Some(folder) = folder.filter(|folder| folder.ends_with('/')) {
                        let found = folders.entry((one.origin, folder)).or_default();
                        found.push((rest, one.method));
                    }
                }
            }
            // One short name can end like an address by chance.
            let sure = |found: &[(&str, &str)]| {
                let names: BTreeSet<&str> = found.iter().map(|(rest, _)| *rest).collect();
                names.len() > 1 || names.iter().any(|rest| rest.contains('/'))
            };
            folders.retain(|_, found| sure(found));
            let most = folders.values().map(Vec::len).max();
            let mut best = folders
                .into_iter()
                .filter(|(_, found)| Some(found.len()) == most);
            if let (Some(((origin, path), found)), None) = (best.next(), best.next()) {
                let (origin, path) = (origin.to_owned(), path.to_owned());
                words.folders.insert(word, Folder { origin, path });
                words
                    .methods
                    .extend(found.iter().map(|(_, method)| *method));
                words
                    .endings
                    .extend(found.iter().map(|(rest, _)| ending(rest)));
            }
        }
        words
    }

    /// The words that `files` define like one that is known, with the same two names: each `id`
    /// beside a `url`.
    fn defined(&mut self, texts: &[Text<'a>], files: &[(&str, &str)]) {
        let bare = |word: &str| word.trim_end_matches(':').to_owned();
        let plain = |url: &str, origin: &str| {
            let url = url.strip_prefix(origin).unwrap_or(url);
            let url = url.trim_start_matches("./").trim_matches('/');
            url.to_owned()
        };
        let known: Vec<(String, Folder)> = self
            .folders
            .iter()
            .map(|(word, folder)| (bare(word), folder.clone()))
            .collect();
        let mut defined: BTreeMap<String, Folder> = BTreeMap::new();
        for (_, body) in files {
            if !known.iter().any(|(word, _)| body.contains(word.as_str())) {
                continue;
            }
            let groups = GROUP.find_iter(body).take(TEXTS).map(|group| {
                let pairs = PAIR.captures_iter(group.as_str());
                let pair = |pair: regex::Captures| (pair[1].to_owned(), pair[2].to_owned());
                pairs.map(pair).collect::<BTreeMap<String, String>>()
            });
            let groups: Vec<BTreeMap<String, String>> = groups.collect();
            // The names of the two, and what stands before each folder.
            let shape = known.iter().find_map(|(word, folder)| {
                groups.iter().find_map(|pairs| {
                    let id = pairs.iter().find(|(_, value)| *value == word)?.0;
                    let ends = |value: &str| {
                        let value = plain(value, &folder.origin);
                        let path = folder.path.trim_end_matches('/');
                        let before = path.strip_suffix(value.as_str())?;
                        (before.ends_with('/') && !value.is_empty()).then(|| before.to_owned())
                    };
                    let mut others = pairs.iter().filter(|(name, _)| *name != id);
                    let (url, before) =
                        others.find_map(|(name, value)| Some((name, ends(value)?)))?;
                    Some((id.clone(), url.clone(), before, folder.origin.clone()))
                })
            });
            let Some((id, url, before, origin)) = shape else {
                continue;
            };
            for pairs in &groups {
                let (word, url) = (pairs.get(&id), pairs.get(&url));
                let url = url.map(|url| plain(url, &origin));
                if let (Some(word), Some(url)) = (word, url)
                    && !url.contains(':')
                {
                    let path = format!("{before}/{url}/");
                    let parts: Vec<&str> =
                        path.split('/').filter(|part| !part.is_empty()).collect();
                    let path = match parts.is_empty() {
                        true => "/".to_owned(),
                        false => format!("/{}/", parts.join("/")),
                    };
                    let origin = origin.clone();
                    defined.insert(word.clone(), Folder { origin, path });
                }
            }
        }
        for text in texts {
            if let Some(folder) = defined.get(&bare(text.word)) {
                let known = self.folders.entry(text.word);
                known.or_insert_with(|| folder.clone());
            }
        }
    }

    /// The whole address of `text`.
    fn address(&self, text: &Text) -> Option<String> {
        let folder = self.folders.get(text.word)?;
        let like = self.endings.contains(ending(text.rest));
        like.then(|| format!("{}{}{}", folder.origin, folder.path, text.rest))
    }
}

/// The calls that `scripts` (their address and their text) name with a word before them and
/// that no page made. `files`: what the site answered beside them, where the words can stand.
pub fn worded_calls(
    scripts: &[(&str, &str)],
    files: &[(&str, &str)],
    seen: &[SeenCall],
) -> Vec<SourceEndpoint> {
    refill();
    let texts = texts(scripts);
    let mut words = Words::of(&texts, seen);
    if words.folders.is_empty() {
        return Vec::new();
    }
    words.defined(&texts, files);
    let known: HashSet<String> = seen
        .iter()
        .map(|one| format!("{}{}", one.origin, one.path))
        .collect();
    let mut methods = words.methods.iter();
    let method = match (methods.next(), methods.next()) {
        (Some(method), None) => method,
        _ => UNKNOWN_METHOD,
    };
    let mut out = Rows::new(CALLS);
    for text in &texts {
        let url = words.address(text);
        let Some(url) = url.filter(|url| !known.contains(url) && !out.has(url)) else {
            continue;
        };
        // `frame.src = at("dep::orders/may.do")`: the browser gets it.
        let mut from = text.at.saturating_sub(80);
        while !text.body.is_char_boundary(from) {
            from += 1;
        }
        let before = text.body[from..text.at]
            .rsplit([';', '\n', '{', '}'])
            .next();
        let has = |words: &[&str]| {
            before.is_some_and(|before| words.iter().any(|word| before.contains(word)))
        };
        // The script sends the browser there: it is a page.
        if has(&["location", ".href", "window.open("]) && !is_file_address(&url) {
            continue;
        }
        let got = has(&[".src", ".href", "location", "window.open("]);
        let method = if got { "GET" } else { method };
        out.add(method, url, (text.script, text.body), text.at);
    }
    out.rows
}

/// The files that `scripts` name with a word before them, as one of the `loaded` is named
/// (addresses without a query): the screens of a site that nobody opened.
pub(super) fn worded_files(scripts: &[(&str, &str)], loaded: &HashSet<String>) -> Vec<String> {
    let texts = texts(scripts);
    if texts.is_empty() {
        return Vec::new();
    }
    // `dep::orders.form` can be the file `orders.form.js`.
    let of = |url: &'_ str| -> Option<(String, String)> {
        let url = url::Url::parse(url).ok()?;
        Some((url.origin().ascii_serialization(), url.path().to_owned()))
    };
    let files: Vec<(String, String)> = loaded.iter().filter_map(|url| of(url)).collect();
    let (mut out, mut met) = (Vec::new(), HashSet::new());
    for more in ["", ".js"] {
        let seen: Vec<SeenCall> = files
            .iter()
            .filter_map(|(origin, path)| {
                let path = path.strip_suffix(more)?;
                Some(SeenCall {
                    method: "GET",
                    origin,
                    path,
                })
            })
            .collect();
        let words = Words::of(&texts, &seen);
        for text in &texts {
            let url = words.address(text).map(|url| format!("{url}{more}"));
            if let Some(url) = url.filter(|url| !loaded.contains(url) && met.insert(url.clone())) {
                out.push(url);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen<'a>(calls: &[(&'a str, &'a str)]) -> Vec<SeenCall<'a>> {
        let one = |(method, path): &(&'a str, &'a str)| SeenCall {
            method,
            origin: "https://a.test",
            path,
        };
        calls.iter().map(one).collect()
    }

    const SCREEN: &str = r#"load("dep::trips/list.do");send("dep::trips/close.do",x);
        // send("dep::trips/old.do")
        open("dep::trips.form");send("sys::log/clear.do");t("a:b");go("http://b.test/x.do")"#;

    fn found(files: &[(&str, &str)], calls: &[(&str, &str)]) -> Vec<String> {
        let rows = worded_calls(&[("https://a.test/trips.js", SCREEN)], files, &seen(calls));
        rows.iter()
            .map(|row| format!("{} {}:{}", row.method, row.url, row.line))
            .collect()
    }

    #[test]
    fn an_address_that_was_called_says_what_the_word_before_the_others_stands_for() {
        let calls = [("POST", "/base/dep/trips/list.do"), ("GET", "/me")];
        let close = "POST https://a.test/base/dep/trips/close.do:1";
        assert_eq!(found(&[], &calls), [close]);
        // The file with the definitions has the other word.
        let clear = "POST https://a.test/base/sys/log/clear.do:3";
        for file in [
            r#"<Services><Service prefixid="dep" type="JSP" url="./dep/" version="0"/>
                <Service prefixid="sys" type="JSP" url="./sys/" version="0"/></Services>"#,
            r#"[{"id":"dep","url":"/base/dep"},{"id":"sys","url":"/base/sys"}]"#,
        ] {
            assert_eq!(
                found(&[("https://a.test/defs", file)], &calls),
                [close, clear]
            );
        }
        // A definition for the folder itself, and a file that a frame gets.
        let script = [(
            "https://a.test/s.js",
            r#"load("dep::trips/list.do");go("top::login.do");
            f.src=at("dep::down.do")+"?a="+n;location.href=at("top::start.do")"#,
        )];
        let defs = r#"<d id="dep" url="./dep/"/><d id="top" url="./"/>"#;
        let rows = worded_calls(&script, &[("https://a.test/defs", defs)], &seen(&calls));
        let rows: Vec<String> = rows
            .iter()
            .map(|row| format!("{} {}", row.method, row.url))
            .collect();
        assert_eq!(
            rows,
            [
                "POST https://a.test/base/login.do",
                "GET https://a.test/base/dep/down.do"
            ]
        );
        let both = [calls[0], ("GET", "/base/dep/trips/close.do")];
        assert!(found(&[], &both).is_empty());
    }

    #[test]
    fn a_text_that_only_looks_so_is_no_address() {
        assert!(found(&[], &[("GET", "/base/dep/trips/all.do")]).is_empty());
        let script = [(
            "https://a.test/a.js",
            r#"on("update:value");on("update:name");"#,
        )];
        assert!(worded_calls(&script, &[], &seen(&[("GET", "/api/value")])).is_empty());
    }

    #[test]
    fn the_scripts_of_the_other_screens_are_named_with_a_word() {
        let main = r#"menu("dep::trips/list.form","dep::rooms/list.form","dep::pic.png")"#;
        let loaded = |file: &str| HashSet::from([format!("https://a.test/ui/dep/{file}")]);
        let files = worded_files(
            &[("https://a.test/m.js", main)],
            &loaded("trips/list.form.js"),
        );
        assert_eq!(files, ["https://a.test/ui/dep/rooms/list.form.js"]);
        let files = worded_files(&[("https://a.test/m.js", main)], &loaded("other.js"));
        assert!(files.is_empty());
    }
}
