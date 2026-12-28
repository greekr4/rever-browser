//! The files that a script opens in place of its page, the common way to a download that needs no
//! `Blob`: `location.assign("/orders/export")` and `window.open(url)`. No call is made for one, and
//! no link names it.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use super::clients::Bases;
use super::worded::worded_files;
use super::wrapped::Names;
use super::{Source, SourceEndpoint, refill, span, split_top, url_of};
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
                ..SourceEndpoint::default()
            });
        }
    }
    out
}

/// `import("./desk-44BA.js")`, `from "../lib/a.js"` and the pieces that a build lists for them:
/// `"assets/desk-44BA.js"`.
static PIECE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`]((?:\.{0,2}/)?[\w@~.-]+(?:/[\w@~.-]+)*\.m?js)["'`]"#)
        .expect("constant pattern")
});

/// The files that `scripts` (their address and their text) name as pieces of theirs on their own
/// site and that are not `loaded` (addresses without a query).
pub fn pieces_not_loaded(scripts: &[(&str, &str)], loaded: &HashSet<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (script, body) in scripts {
        let Ok(own) = url::Url::parse(script) else {
            continue;
        };
        let folder = own.path().rsplit_once('/').map_or("", |(folder, _)| folder);
        for piece in PIECE.captures_iter(body) {
            let path = &piece[1];
            let whole = piece.get(0).map_or(0..0, |whole| whole.range());
            // `"js/" + name(e) + ".chunk.js"`: only a function knows the name.
            let joined = body[..whole.start].trim_end().ends_with('+')
                || body[whole.end..].trim_start().starts_with('+');
            let last = path.rsplit('/').next().unwrap_or_default();
            if joined || last.starts_with(['.', '-', '_']) && last.matches('.').count() > 1 {
                continue;
            }
            // `assets/a.js` in `/app/assets/main.js` begins where that folder does.
            let first = path.split('/').next().unwrap_or_default();
            let relative = path.starts_with(['.', '/']);
            let above = folder.rfind(&format!("/{first}"));
            let url = match (relative, above) {
                (true, _) => own.join(path).ok(),
                (false, Some(at)) if path.contains('/') => {
                    own.join(&format!("{}/{path}", &folder[..at])).ok()
                }
                _ => None,
            };
            let Some(mut url) = url.filter(|url| url.origin() == own.origin()) else {
                continue;
            };
            url.set_query(None);
            let url = url.to_string();
            if !loaded.contains(&url) && !out.contains(&url) {
                out.push(url);
            }
        }
    }
    for url in worded_files(scripts, loaded) {
        if !out.contains(&url) {
            out.push(url);
        }
    }
    out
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
            pieces_not_loaded(&scripts, &loaded),
            [
                "https://a.test/app/assets/desk-44BA.js",
                "https://a.test/app/assets/lib-9.js",
                "https://a.test/vendor/v.mjs"
            ]
        );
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
