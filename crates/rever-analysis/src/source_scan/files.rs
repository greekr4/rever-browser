//! The files that a script opens in place of its page, the common way to a download that needs no
//! `Blob`: `location.assign("/orders/export")` and `window.open(url)`. No call is made for one, and
//! no link names it.

use std::collections::HashSet;
use std::ops::Range;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;

use super::chunks::Builds;
use super::clients::Bases;
use super::worded::worded_files;
use super::wrapped::Names;
use super::{
    STEPS, Source, SourceEndpoint, budget, last_word, refill, span, spend, split_top, url_of,
};
use crate::endpoint_template::is_file_address;

static OPENS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\blocation\.(?:assign|replace)\(|\bwindow\.open\(|\blocation(?:\.href)?\s*=\s*|\.href\s*=\s*",
    )
    .expect("constant pattern")
});

/// The addresses of files that `scripts` (their address and their text) open, each whole.
pub fn opened_files(scripts: &[(&str, &str)]) -> Vec<SourceEndpoint> {
    refill();
    let mut out: Vec<SourceEndpoint> = Vec::new();
    let names: Vec<Names> = scripts
        .iter()
        .map(|(url, body)| Names::of(url, body))
        .collect();
    let bases = Bases::of(scripts, &names);
    for (of, (script, body)) in scripts.iter().enumerate() {
        let mut source: Option<Source> = None;
        let Ok(base) = url::Url::parse(script) else {
            continue;
        };
        for opens in OPENS.find_iter(body) {
            let rest = span(&body[opens.end()..]);
            // `location == "/x"` compares.
            let expr = split_top(rest, b';')[0];
            let expr = split_top(expr, b',')[0];
            // `${http.defaults.baseURL}/orders.zip`.
            let base_of = |code: &str| {
                let name = code.trim().strip_suffix(".defaults.baseURL")?;
                bases
                    .get(of, name, opens.start(), &names[of])
                    .map(str::to_owned)
            };
            let Some(path) = url_of(expr, None, base_of).filter(|_| !rest.starts_with('=')) else {
                continue;
            };
            let whole = path.starts_with('/');
            let url = match whole {
                true => format!("{}{path}", base.origin().ascii_serialization()),
                false => path.clone(),
            };
            let known = |row: &SourceEndpoint| row.script == **script && row.url == url;
            if !(whole || path.starts_with("http"))
                || !is_file_address(&path)
                || out.iter().any(known)
            {
                continue;
            }
            let source = source.get_or_insert_with(|| Source::new(script, body));
            if source.commented(opens.start()) {
                continue;
            }
            out.push(SourceEndpoint {
                method: "GET".to_owned(),
                url,
                script: (*script).to_owned(),
                line: body[..opens.start()].matches('\n').count() + 1,
                at: Some(opens.start()),
                ..SourceEndpoint::default()
            });
        }
    }
    out
}

/// `import("./desk-44BA.js")`, `from "../lib/a.js"` and the pieces that a build lists for them:
/// `"assets/desk-44BA.js"`. Next.js has `"static/chunks/pages/orders/[id]-1d0b.js"`.
static PIECE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`]((?:\.{0,2}/)?[\w@~.-]+(?:/[\w@~.%\[\]-]+)*\.m?js)["'`]"#)
        .expect("constant pattern")
});

/// `path` in the folder that `own`, the address of a script, has it in: `assets/a.js` in
/// `/app/assets/main.js` begins where that folder does.
pub(super) fn above(own: &url::Url, path: &str) -> Option<url::Url> {
    let folder = own.path().rsplit_once('/').map_or("", |(folder, _)| folder);
    let (first, _) = path.split_once('/')?;
    let at = folder.rfind(&format!("/{first}"))?;
    own.join(&format!("{}/{path}", &folder[..at])).ok()
}

/// How long one reading of the scripts of a site may take. All of a large site take less, and what
/// is left waits for the next reading.
const READING: Duration = Duration::from_millis(500);
/// How much code around a literal is read, a comment there included.
const AROUND: usize = 1024;

/// What one reading found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pieces {
    /// The addresses of the files.
    pub urls: Vec<String>,
    /// How many of the scripts were read, from the first one on.
    pub read: usize,
}

/// The files that `scripts` (their address and their text) name as pieces of theirs on their own
/// site and that are not `loaded` (addresses without a query). The first script always counts as
/// read, so one that is written to be slow does not come back.
pub fn pieces_not_loaded(scripts: &[(&str, &str)], loaded: &HashSet<String>) -> Pieces {
    pieces_within(scripts, loaded, READING)
}

fn pieces_within(scripts: &[(&str, &str)], loaded: &HashSet<String>, time: Duration) -> Pieces {
    budget(STEPS, time);
    let worded = worded_files(scripts, loaded);
    let mut builds = Builds::new(scripts, loaded);
    // Each with the name in the script when that can be the id of a module.
    let mut found: Vec<(String, Option<&str>)> = Vec::new();
    let (mut modules, mut read) = (HashSet::new(), 0);
    for (at, (script, body)) in scripts.iter().enumerate() {
        // The patterns take much less than a step for a byte.
        if at > 0 && !spend(body.len() / 16) {
            break;
        }
        let Ok(own) = url::Url::parse(script) else {
            read += 1;
            continue;
        };
        for piece in PIECE.captures_iter(body) {
            if !spend(200) {
                break;
            }
            let (_, [path]) = piece.extract();
            let whole = piece.get(0).map_or(0..0, |whole| whole.range());
            // `"js/" + name(e) + ".chunk.js"`: [`Builds`] reads the function with the name.
            let joined = body[..whole.start].trim_end().ends_with('+')
                || body[whole.end..].trim_start().starts_with('+');
            let last = path.rsplit('/').next().unwrap_or_default();
            if joined || last.starts_with(['.', '-', '_']) && last.matches('.').count() > 1 {
                continue;
            }
            let dotted = path.starts_with('.').then_some(path);
            if dotted.is_some() && builds.name(at).is_some() {
                match module(body, whole, !modules.is_empty()) {
                    Some(Module::Key) => {
                        modules.insert(path);
                        continue;
                    }
                    Some(Module::Named) => continue,
                    None => {}
                }
            }
            // The browser asks for `[id]` as it asks for everything: encoded.
            let path = &path.replace('[', "%5B").replace(']', "%5D");
            let url = match path.starts_with(['.', '/']) {
                true => own.join(path).ok(),
                false => above(&own, path),
            };
            let Some(mut url) = url.filter(|url| url.origin() == own.origin()) else {
                continue;
            };
            url.set_query(None);
            found.push((url.into(), dotted));
        }
        let named = builds.named_by(at);
        found.extend(named.into_iter().map(|url| (url, None)));
        // It is read again when others took its time.
        if at > 0 && !spend(0) {
            break;
        }
        read += 1;
    }
    refill();
    let found = found.into_iter();
    let found = found.filter(|(_, name)| name.is_none_or(|name| !modules.contains(name)));
    let mut met = HashSet::new();
    let urls = found.map(|(url, _)| url).chain(worded);
    let urls = urls.filter(|url| !loaded.contains(url) && met.insert(url.clone()));
    let urls = urls.collect();
    Pieces { urls, read }
}

/// What a literal like `"./src/admin.js"` is in a build for development.
#[derive(Debug, PartialEq, Eq)]
enum Module {
    /// Before a module: `"./src/admin.js":function(e,t,r){`.
    Key,
    /// What the build asks its own function for: `__webpack_require__("./src/admin.js")`,
    /// `r.bind(r,"./src/admin.js")` and `"./de.js":"./src/de.js"`.
    Named,
}

/// What the literal at `at` in `body` is when it names a module of the build and no file. With
/// `keyed` the modules of the build have such names.
fn module(body: &str, at: Range<usize>, keyed: bool) -> Option<Module> {
    let mut before = &body[body.ceil_char_boundary(at.start.saturating_sub(AROUND))..at.start];
    // `(/*! ./admin */ "./src/admin.js")`.
    loop {
        before = before.trim_end();
        let Some(comment) = before.strip_suffix("*/") else {
            break;
        };
        before = &before[..comment.rfind("/*")?];
    }
    // webpack 5 writes the name again: `"./src/admin.js" /*! ./src/admin.js */ (e,t,r) {`.
    let mut after = body[at.end..body.floor_char_boundary(at.end + AROUND)].trim_start();
    while let Some(comment) = after.strip_prefix("/*") {
        after = comment[comment.find("*/")? + 2..].trim_start();
    }
    if before.ends_with(['{', ',']) && after.starts_with([':', '(']) {
        return Some(Module::Key);
    }
    // `a?"./a.js":"./b.js"` has no `{` or `,` before the first one.
    let value = before.strip_suffix('[').unwrap_or(before).trim_end();
    let key = value.strip_suffix(':').map_or("", str::trim_end);
    let key = key.strip_suffix(['"', '\'']).unwrap_or_default();
    if let Some((first, key)) = key.rsplit_once(['"', '\''])
        && key.starts_with('.')
        && first.trim_end().ends_with(['{', ','])
    {
        return Some(Module::Named);
    }
    // `__webpack_require__`, which is one letter after the minifier.
    let own = |name: &str| {
        name.starts_with("__webpack")
            || name.starts_with("__nested_webpack")
            || keyed && (1..=2).contains(&name.len())
    };
    let takes = match before.strip_suffix(',') {
        Some(first) => {
            let name = last_word(first);
            let call = first.trim_end().strip_suffix(name)?.trim_end();
            let bound = call.strip_suffix(".bind(").unwrap_or_default();
            // `r.t.bind(r,"./src/a.js",23)`, and `r.bind(null,"./src/a.js")` in webpack 4.
            let bound = last_word(bound.strip_suffix(".t").unwrap_or(bound));
            !bound.is_empty() && (bound == name || name == "null" && own(bound))
        }
        None => own(last_word(before.strip_suffix('(')?)),
    };
    takes.then_some(Module::Named)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_piece_of_a_script_that_no_page_loaded_is_named() {
        let main = r#"const a=()=>p(()=>import("./desk-44BA.js"),["assets/desk-44BA.js","assets/lib-9.js"]);
            import{x}from"./core-1.js";import"/vendor/v.mjs";load("https://cdn.test/x.js");name("a.js");
            t.p+"static/js/"+t.u(e)+".chunk.js";q(".chunk.js");w("./parts/"+n+"-min.js")"#;
        let loaded = HashSet::from(["https://a.test/app/assets/core-1.js".to_owned()]);
        let scripts = [("https://a.test/app/assets/main-7.js?v=1", main)];
        assert_eq!(
            pieces_not_loaded(&scripts, &loaded).urls,
            [
                "https://a.test/app/assets/desk-44BA.js",
                "https://a.test/app/assets/lib-9.js",
                "https://a.test/vendor/v.mjs"
            ]
        );
    }

    /// The list that Next.js writes, and its function for the pieces that no list has.
    #[test]
    fn the_pieces_of_next_are_named_once() {
        let script = "https://a.test/_next/static/chunks/webpack-1.js";
        let build = "https://a.test/_next/static/k3/_buildManifest.js";
        let scripts = [
            (
                build,
                r#"self.__BUILD_MANIFEST={"/orders/[id]":["static/chunks/pages/orders/[id]-1d0b.js"],"/me":["static/chunks/pages/me-22.js"]}"#,
            ),
            (
                script,
                r#"r.u=e=>45===e?"static/chunks/45-9e0b.js":"static/chunks/"+(({12:"editor"})[e]||e)+"."+({12:"5c1c"})[e]+".js",r.p="/_next/""#,
            ),
        ];
        let me = "https://a.test/_next/static/chunks/pages/me-22.js";
        assert_eq!(
            pieces_not_loaded(&scripts, &HashSet::from([me.to_owned()])).urls,
            [
                "https://a.test/_next/static/chunks/pages/orders/%5Bid%5D-1d0b.js",
                "https://a.test/_next/static/chunks/45-9e0b.js",
                "https://a.test/_next/static/chunks/editor.5c1c.js",
            ]
        );
    }

    fn named(body: &str) -> Vec<String> {
        let scripts = [("https://a.test/js/main.js", body)];
        pieces_not_loaded(&scripts, &HashSet::new()).urls
    }

    #[test]
    fn a_module_of_a_build_for_development_is_no_file() {
        for body in [
            r#"r.e("admin").then(r.bind(r,"./src/admin.js"))"#,
            r#"r.e("admin").then(r.t.bind(r,/*! ./admin */ "./src/admin.js",23))"#,
            r#"var a=__webpack_require__(/*! ./admin */ "./src/admin.js")"#,
            r#"({"./src/admin.js":function(e,t,r){},"./src/b.js"(e,t,r){r("./src/admin.js")}})"#,
            r#"var map={"./de.js":"./src/de.js","./en.js":["./src/en.js",7]}"#,
            "({\n/***/ \"./src/b.js\"\n/*!***!*\\\n  !*** ./src/b.js ***!\n  \\***/\n(e, t, r) {}})",
            r#"r.e("b").then(__webpack_require__.bind(null, /*! ./b */ "./src/b.js"))"#,
            r#"({"./src/a.js":(e,t,r)=>{r("./src/b.js")}});r.e("c").then(r.bind(null,"./src/c.js"))"#,
        ] {
            let body = format!(r#"self.webpackChunkshop=[];{body};r.u=e=>"js/"+e+".js""#);
            let found = named(&body);
            assert!(!found.iter().any(|url| url.contains("/src/")), "{found:?}");
        }
    }

    /// A script that only speaks of a build of webpack, and what every build leaves as it is.
    #[test]
    fn a_file_beside_a_script_is_named_in_every_build() {
        for body in [
            r#"import(/* webpackChunkName: "admin" */ "./admin.js")"#,
            r#"(self.webpackChunkwidget=self.webpackChunkwidget||[]).push([[1],{}]);import("./admin.js")"#,
            r#"self.webpackChunkshop=[];new Worker("./admin.js")"#,
            r#"self.webpackChunkshop=[];importScripts("./lib.js","./admin.js")"#,
            r#"self.webpackChunkshop=[];new Worker(old?"./lib.js":"./admin.js")"#,
            r#"self.webpackChunkshop=[];({"./a.js":(e,t,r)=>{new Worker("./admin.js")}})"#,
        ] {
            let found = named(body);
            assert!(
                found.contains(&"https://a.test/js/admin.js".to_owned()),
                "{body} {found:?}"
            );
        }
    }

    /// Scripts of 2 MiB that are written to be slow.
    #[test]
    fn a_script_that_is_written_to_be_slow_is_left_soon() {
        let long = |part: &str| part.repeat((2 << 20) / part.len());
        let ids = (0..5_000).map(|id| format!("r.e({id}).then(c);"));
        let ids: String = ids.collect();
        let text = "x".repeat((2 << 20) - ids.len());
        let bodies = [
            long("a.p+`${"),
            long("a.p+\"js/\"+({1:\""),
            long("x.p+r.h(),"),
            long("x.e(1,function),"),
            long("\"./a.js\","),
            long("\"./a.js\"/*"),
            long("*/\"./a.js\""),
            long("r.u=e=>({1:\"a\"})[e]+\".js\";"),
            format!("{ids}r.u=e=>\"{text}\"+e+\".js\""),
        ];
        for body in &bodies {
            let body = format!("self.webpackChunkshop=[];{body};r.u=e=>e+\".js\"");
            let since = std::time::Instant::now();
            named(&body);
            let took = since.elapsed();
            println!("{} ms {}", took.as_millis(), &body[25..50]);
            // Much more than it takes: other tests run beside it.
            assert!(took.as_secs() < 5, "{took:?} {}", &body[..50]);
        }
    }

    #[test]
    fn a_script_that_no_time_is_left_for_is_read_the_next_time() {
        let scripts = [
            // Enough of them for a look at the clock.
            ("https://a.test/js/a.js", &*r#""one.js","#.repeat(6_000)),
            ("https://a.test/js/b.js", r#"import("./two.js")"#),
        ];
        let first = pieces_within(&scripts, &HashSet::new(), Duration::ZERO);
        assert_eq!(first.read, 1);
        let next = pieces_not_loaded(&scripts[first.read..], &HashSet::new());
        let two = "https://a.test/js/two.js".to_owned();
        let all = Pieces {
            urls: vec![two],
            read: 1,
        };
        assert_eq!(next, all);
    }

    #[test]
    fn a_file_that_a_script_opens_is_a_get() {
        let script = r#"a.onclick=()=>{location.assign("/orders/export?as="+k)};window.open('/get.ashx?id='+n,"_blank");
            location.href="/login";if(location=="/x/export")b();l.href=`/orders/${n}/download`;l.click();
            // location.href="/old/export"
            location.replace("https://files.a.test/may.csv");window.open("/export");window.open("/export")"#;
        let rows = opened_files(&[("https://a.test/js/a.js", script)]);
        let rows: Vec<&str> = rows.iter().map(|row| row.url.as_str()).collect();
        assert_eq!(rows.len(), 5, "{rows:?}");
        for (row, start) in rows.iter().zip([
            "https://a.test/orders/export",
            "https://a.test/get.ashx",
            "https://a.test/orders/{id}/download",
            "https://files.a.test/may.csv",
            // It ends another one, and is one of its own.
            "https://a.test/export",
        ]) {
            assert!(row.starts_with(start), "{row}");
        }
    }
}
