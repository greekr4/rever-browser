//! Calls through a function of another file. `import { j as h } from './http.js'` and
//! `h('/orders/stats')` name no method, and not where the address begins. Other uses of the
//! same function say both, once the pages sent them: with `h('/orders')` in a script and
//! `GET /v2/orders` in the traffic, `j` of that file is a GET below `/v2`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

use regex::Regex;

use super::pages::moves;
use super::{
    ID, Pages, Source, SourceEndpoint, UNKNOWN_METHOD, named_methods, refill, span, split_top, top,
    url_of,
};
use crate::endpoint_template::is_id;

/// A call the traffic has. Ids in the path are folded (`:id`).
#[derive(Clone, Copy, Debug)]
pub struct SeenCall<'a> {
    pub method: &'a str,
    pub origin: &'a str,
    pub path: &'a str,
}

/// The calls through functions of other files, as far as the traffic says where these begin.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WrappedCalls {
    /// Those no page made, with their whole address.
    pub unseen: Vec<SourceEndpoint>,
    /// How the scripts write them and the ones that were made: `/orders/stats` for
    /// `/v2/orders/stats`. None of these is an address by itself.
    pub written: Vec<String>,
    /// What a function gets that opens another page. No request goes there.
    pub moves: Vec<String>,
}

static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\bimport\s*(?:([A-Za-z_$][\w$]*)\s*,?\s*)?(?:\*\s*as\s+([A-Za-z_$][\w$]*)\s*)?(?:\{([^{}]*)\}\s*)?from\s*["']([^"']+)["']"#,
    )
    .expect("constant pattern")
});
static EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bexport\s*(?:\{([^{}]*)\}|(?:async\s+)?(?:function\*?|const|let|var)\s+([A-Za-z_$][\w$]*))"#)
        .expect("constant pattern")
});
/// `n = r(4711)`: a module of a bundle by its number.
static NUMBERED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$]*\((\d{2,7})\)").expect("constant pattern")
});
/// `h("`, `n.j("`, `(0,n.j)("` and `http.get("`.
static CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?(\)?)\(\s*["'`]"#)
        .expect("constant pattern")
});

/// What a name in a script stands for: a file or a numbered module, and what it exports.
type Export = (String, String);

/// The names of elements of a page. A function that gets three of them makes the page:
/// `h("div", h("h1"), h("section"))`.
const ELEMENTS: [&str; 48] = [
    "a", "article", "aside", "b", "br", "button", "canvas", "dd", "div", "dl", "dt", "em",
    "fieldset", "figure", "footer", "form", "h1", "h2", "h3", "h4", "header", "hr", "i", "iframe",
    "img", "input", "label", "legend", "li", "main", "nav", "ol", "option", "p", "pre", "section",
    "select", "small", "span", "strong", "svg", "table", "tbody", "td", "textarea", "th", "tr",
    "ul",
];
const MAKES_ELEMENTS: usize = 3;

/// The names of other files a script uses.
#[derive(Default)]
pub(super) struct Names {
    /// `import { j as h }` and what the script exports itself.
    values: HashMap<String, Export>,
    /// `import * as n`.
    files: HashMap<String, String>,
    /// `n = r(4711)`, in the order of the script: a name is used again and again.
    numbered: Vec<(usize, String, String)>,
}

/// `a as b, c` as `(a, b)` and `(c, c)`.
fn renamed(list: &str) -> impl Iterator<Item = (&str, &str)> {
    list.split(',').filter_map(|part| {
        let mut words = part.split_whitespace().filter(|word| *word != "type");
        let first = words.next()?;
        Some((first, words.nth(1).unwrap_or(first)))
    })
}

impl Names {
    /// What the value `name` of the script is called in the file that exports it.
    pub(super) fn export(&self, name: &str) -> Option<(String, String)> {
        self.values.get(name).cloned()
    }

    pub(super) fn of(url: &str, body: &str) -> Self {
        let mut names = Self::default();
        let base = url::Url::parse(url).ok();
        for found in IMPORT.captures_iter(body) {
            let from = &found[4];
            let file = base.as_ref().and_then(|base| base.join(from).ok());
            let file = file.map_or_else(|| from.to_owned(), |file| file.to_string());
            let mut value = |local: &str, export: &str| {
                let export = (file.clone(), export.to_owned());
                names.values.insert(local.to_owned(), export);
            };
            if let Some(local) = found.get(1) {
                value(local.as_str(), "default");
            }
            for (export, local) in found.get(3).iter().flat_map(|list| renamed(list.as_str())) {
                value(local, export);
            }
            if let Some(local) = found.get(2) {
                names.files.insert(local.as_str().to_owned(), file);
            }
        }
        for found in EXPORT.captures_iter(body) {
            let own =
                |local: &str, export: &str| (local.to_owned(), (url.to_owned(), export.to_owned()));
            let named = found.get(2).map(|name| own(name.as_str(), name.as_str()));
            let list = found.get(1).into_iter();
            let list = list.flat_map(|list| renamed(list.as_str()));
            let list = list.map(|(local, export)| own(local, export));
            for (local, export) in named.into_iter().chain(list) {
                names.values.entry(local).or_insert(export);
            }
        }
        names.numbered = NUMBERED
            .captures_iter(body)
            .map(|found| {
                let at = found.get(0).map_or(0, |all| all.start());
                (at, found[1].to_owned(), format!("#{}", &found[2]))
            })
            .collect();
        names
    }

    /// The function that `name` or `name.member` is at `at`.
    fn function(&self, name: &str, member: Option<&str>, at: usize) -> Option<Export> {
        let Some(member) = member else {
            return self.values.get(name).cloned();
        };
        if let Some(file) = self.files.get(name) {
            return Some((file.clone(), member.to_owned()));
        }
        if let Some((file, export)) = self.values.get(name) {
            return Some((file.clone(), format!("{export}.{member}")));
        }
        let before = self.numbered.partition_point(|(bound, ..)| *bound < at);
        let mut bound = self.numbered[..before].iter().rev();
        let (.., module) = bound.find(|(_, local, _)| local == name)?;
        Some((module.clone(), member.to_owned()))
    }
}

/// One call of such a function.
struct Use {
    script: usize,
    at: usize,
    /// `/orders/{id}`, without a query.
    path: String,
    /// The method its options name. Empty when they leave it open.
    method: Option<String>,
    /// It gets more than the address.
    more: bool,
    /// Its options are those of a move to another page.
    moves: bool,
    /// It is written with a slash. A bare word can be anything.
    slash: bool,
}

/// `text` up to one of `stops` or to the bracket that closes what it stands in.
fn until<'a>(text: &'a str, stops: &[u8]) -> &'a str {
    let text = span(text);
    &text[..top(text, stops)]
}

/// What the function `name` does that the script `body` declares: `function go(e){..}`,
/// `go=function(e){..}`, `go=e=>..`.
fn declared<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    const HEAD: usize = 100;
    let inside = |c: char| c.is_alphanumeric() || "_$.".contains(c);
    body.match_indices(name).find_map(|(at, _)| {
        let rest = &body[at + name.len()..];
        let of_function = |rest: &'a str| {
            let head = rest.find(')')?;
            let open = head + rest[head..].find('{')?;
            Some(until(&rest[open + 1..], b""))
        };
        if body[..at].ends_with("function ") && rest.starts_with('(') {
            return of_function(rest);
        }
        let given = rest.trim_start().strip_prefix('=')?.trim_start();
        if body[..at].ends_with(inside) || given.starts_with('=') {
            return None;
        }
        let given = given.strip_prefix("async").unwrap_or(given).trim_start();
        if given.starts_with("function") {
            return of_function(given);
        }
        let arrow = given.find("=>").filter(|arrow| *arrow < HEAD)?;
        let does = given[arrow + 2..].trim_start();
        Some(match does.strip_prefix('{') {
            Some(block) => until(block, b""),
            None => until(does, b";,"),
        })
    })
}

/// Whether the function `name` that the script `body` declares opens a page of the site and asks
/// no server.
fn opens_pages(body: &str, name: &str) -> bool {
    const OPENS: [&str; 5] = [
        "pushState(",
        "replaceState(",
        "location.assign(",
        "location.href",
        "location.hash",
    ];
    const ASKS: [&str; 4] = ["fetch(", "XMLHttpRequest", ".send(", "axios"];
    declared(body, name).is_some_and(|code| {
        OPENS.iter().any(|word| code.contains(word)) && !ASKS.iter().any(|word| code.contains(word))
    })
}

/// `url`, a path that the script `body` writes for a call, with its whole address when the
/// others of the script say where they begin: two of them stand in the traffic below the
/// same path, and none of the pages called anything where `url` itself points.
pub fn completed(body: &str, url: &str, seen: &[SeenCall]) -> Option<String> {
    static WRITTEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"["'`](/[A-Za-z][^"'`\s?#]*)"#).expect("constant pattern"));
    static COMPUTED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\$\{[^{}]*\}").expect("constant pattern"));
    let first = |path: &str| path.split('/').nth(1).unwrap_or_default().to_owned();
    if !url.starts_with('/') || seen.iter().any(|one| first(one.path) == first(url)) {
        return None;
    }
    let written = WRITTEN.captures_iter(body);
    let written: BTreeSet<String> = written
        .map(|path| COMPUTED.replace_all(&path[1], ID).into_owned())
        .collect();
    let all = start(&mut written.iter().map(String::as_str), 2, seen);
    // One neighbour that begins with the same word is enough: `/things/{id}/slots` beside
    // `/things/{id}/group`.
    let beside = || {
        let neighbours = written.iter().filter(|path| first(path) == first(url));
        start(&mut neighbours.map(String::as_str), 1, seen)
    };
    let (origin, prefix) = all.or_else(beside)?;
    (!prefix.is_empty()).then(|| format!("{origin}{prefix}{url}"))
}

/// The one beginning that all of `starts` are.
fn agreed<'a>(
    mut starts: impl Iterator<Item = &'a (String, String)>,
) -> Option<&'a (String, String)> {
    let first = starts.next()?;
    starts.all(|other| other == first).then_some(first)
}

/// Where the traffic says that the paths `written` in one script begin, each with its whole address:
/// `/things/{id}` was seen at one place alone, as `/v1/things/7`, and `/things/{id}/group` begins
/// there too. `None` for one that nothing says it of.
pub fn placed(written: &[&str], seen: &[SeenCall]) -> Vec<Option<String>> {
    let first = |path: &str| path.split('/').nth(1).unwrap_or_default().to_owned();
    let mut found: Vec<BTreeSet<Start>> = Vec::new();
    for path in written {
        let there = seen.iter().filter(|_| path.starts_with('/'));
        let starts = there.filter_map(|one| Some((one.origin, before(one.path, path)?)));
        found.push(starts.collect());
    }
    let only = |starts: &BTreeSet<Start>| match (starts.first(), starts.len()) {
        (Some((origin, prefix)), 1) => Some(((*origin).to_owned(), (*prefix).to_owned())),
        _ => None,
    };
    let votes = |start: &(String, String)| {
        let alone = found.iter().filter_map(only);
        alone.filter(|other| other == start).count()
    };
    // One word alone can end an address by chance.
    let own: Vec<Option<(String, String)>> = written
        .iter()
        .zip(&found)
        .map(|(path, starts)| {
            only(starts).filter(|start| path.matches('/').count() > 1 || votes(start) > 1)
        })
        .collect();
    let known: Vec<(String, &(String, String))> = written
        .iter()
        .zip(&own)
        .filter_map(|(path, start)| Some((first(path), start.as_ref()?)))
        .collect();
    let mut out = Vec::new();
    for ((path, starts), own) in written.iter().zip(&found).zip(&own) {
        let beside = || {
            let word = first(path);
            let whole = seen.iter().any(|one| first(one.path) == word);
            if !path.starts_with('/') || !starts.is_empty() || whole {
                return None;
            }
            let same = known.iter().filter(|(other, _)| *other == word);
            let all = known.iter().map(|(_, start)| *start);
            agreed(same.map(|(_, start)| *start))
                .or_else(|| agreed(all).filter(|_| known.len() > 1))
        };
        let start = own.as_ref().or_else(beside);
        out.push(start.map(|(origin, prefix)| format!("{origin}{prefix}{path}")));
    }
    out
}

/// What fills the hole in the address `url`, which the script takes from somewhere else
/// (`/shop//batch`), when a call that was made ends the same way: the origin, what stands
/// before the address, and the part in the hole.
pub fn hole_of<'a>(url: &str, seen: &[SeenCall<'a>]) -> Option<(&'a str, &'a str, &'a str)> {
    let (head, tail) = url
        .split_once("//")
        .filter(|(_, tail)| !tail.contains("//"))?;
    seen.iter().find_map(|one| {
        let rest = before(one.path, &format!("/{tail}"))?;
        let (rest, filling) = rest.rsplit_once('/')?;
        let prefix = match head.trim_matches('/') {
            "" => rest,
            _ => before(rest, head)?,
        };
        (!filling.is_empty() && !filling.starts_with(':')).then_some((one.origin, prefix, filling))
    })
}

/// Whether the segment `written` of a script can be `sent` in the traffic. What a script
/// computes is an id there or reads like a value, and no word: that is another address.
fn is_sent(written: &str, sent: &str) -> bool {
    let id = sent.starts_with(":id");
    let value = |c: char| c.is_ascii_digit() || c == '-';
    let capitals = sent.chars().all(|c| c.is_ascii_uppercase());
    written == sent
        || written == ID && !sent.is_empty() && (id || capitals || sent.contains(value))
        || id && written != ID && is_id(written)
}

/// What stands in `path` before the segments that `written` spells, when it ends in them.
pub(super) fn before<'a>(path: &'a str, written: &str) -> Option<&'a str> {
    let (mut rest, mut spelled) = (path.trim_end_matches('/'), false);
    for segment in written.trim_matches('/').split('/').rev() {
        let (head, last) = rest.rsplit_once('/')?;
        if !is_sent(segment, last) {
            return None;
        }
        spelled |= segment == last;
        rest = head;
    }
    spelled.then_some(rest)
}

/// Where the paths `written` begin in the traffic, by the most of them and by `least` or
/// more. `None` when nothing or not one place alone says it.
pub(super) fn start<'a>(
    written: &mut dyn Iterator<Item = &str>,
    least: usize,
    seen: &[SeenCall<'a>],
) -> Option<Start<'a>> {
    let mut votes: BTreeMap<Start<'a>, BTreeSet<String>> = BTreeMap::new();
    for path in written {
        for one in seen {
            if let Some(prefix) = before(one.path, path) {
                let start = (one.origin, prefix);
                votes.entry(start).or_default().insert(path.to_owned());
            }
        }
    }
    let most = votes.values().map(BTreeSet::len).max()?;
    if most < least {
        return None;
    }
    let mut best = votes.iter().filter(|(_, paths)| paths.len() == most);
    let (start, _) = best.next()?;
    best.next().is_none().then_some(*start)
}

/// An origin and the path before what a function is given.
pub(super) type Start<'a> = (&'a str, &'a str);

/// The method a member of a client has in its name: `http.post(`.
pub(super) fn verb(export: &str) -> Option<&'static str> {
    let (_, member) = export.rsplit_once('.').unwrap_or(("", export));
    Some(match member.to_ascii_lowercase().as_str() {
        "get" => "GET",
        "post" => "POST",
        "put" => "PUT",
        "patch" => "PATCH",
        "delete" | "del" => "DELETE",
        _ => return None,
    })
}

/// The calls that `scripts` (their address and their text) make through functions of other
/// files, as far as the calls `seen` say what those functions do. A function that opens one
/// of the `pages` looks the same where a page and a call share a name.
pub fn wrapped_calls(scripts: &[(&str, &str)], seen: &[SeenCall], pages: &Pages) -> WrappedCalls {
    refill();
    let mut sources: HashMap<usize, Source> = HashMap::new();
    let mut uses: BTreeMap<Export, Vec<Use>> = BTreeMap::new();
    for (script, (url, body)) in scripts.iter().enumerate() {
        let names = Names::of(url, body);
        for found in CALL.captures_iter(body) {
            let (Some(all), Some(name)) = (found.get(0), found.get(1)) else {
                continue;
            };
            let at = name.start();
            let inside = body[..at].ends_with(|c: char| c.is_alphanumeric() || "_$.".contains(c));
            let member = found.get(2).map(|member| member.as_str());
            let Some(function) = names
                .function(name.as_str(), member, at)
                .filter(|_| !inside)
            else {
                continue;
            };
            let args = split_top(span(&body[all.end() - 1..]), b',');
            let Some(path) = url_of(args[0], None, |_| None) else {
                continue;
            };
            let path = path.split(['?', '#']).next().unwrap_or_default();
            let slash = path.contains('/');
            let plain = |c: char| c.is_ascii_alphanumeric() || "/-_.~{}:@%".contains(c);
            if !path.contains(char::is_alphabetic)
                || !path.chars().all(plain)
                || path.contains("//")
            {
                continue;
            }
            let (named, _) = named_methods(&args[1..], "");
            uses.entry(function).or_default().push(Use {
                script,
                at,
                path: format!("/{}", path.trim_matches('/')),
                method: named.and_then(|methods| methods.into_iter().next()),
                more: args.len() > 1,
                moves: moves(&args[1..]),
                slash,
            });
        }
    }
    let mut out = WrappedCalls::default();
    uses.retain(|_, calls| {
        let opens = calls.iter().any(|call| call.moves);
        if opens {
            out.moves.extend(calls.iter().map(|call| call.path.clone()));
        }
        !opens
    });
    uses.retain(|_, calls| {
        let words = calls.iter().filter(|call| !call.slash);
        let elements: BTreeSet<&str> = words
            .map(|call| call.path.trim_matches('/'))
            .filter(|word| ELEMENTS.contains(word))
            .collect();
        elements.len() < MAKES_ELEMENTS
    });
    // What gets the pages of the site opens them, and says nothing about where a call begins.
    uses.retain(|(file, export), calls| {
        let paths: BTreeSet<&str> = calls.iter().map(|call| &*call.path).collect();
        let of_pages = paths.iter().filter(|path| pages.has(path)).count();
        let asks = verb(export).is_some() || calls.iter().any(|call| call.method.is_some());
        let script = scripts.iter().find(|(url, _)| url == file);
        let opens = script.is_some_and(|(_, body)| opens_pages(body, export));
        asks || !opens && 2 * of_pages <= paths.len()
    });
    for ((file, export), calls) in &uses {
        // The other functions of a file mostly begin at the same place.
        let own = start(&mut calls.iter().map(|call| &*call.path), 1, seen);
        let of_file = || {
            let all = uses.iter().filter(|((of, _), _)| of == file);
            let mut paths = all.flat_map(|(_, uses)| uses).map(|call| &*call.path);
            start(&mut paths, 1, seen)
        };
        let by_itself_there = own.is_some();
        let Some((origin, prefix)) = own.or_else(of_file) else {
            continue;
        };
        let seen_there = |path: &str| -> BTreeSet<&str> {
            let there = seen.iter().filter(|one| one.origin == origin);
            there
                .filter(|one| before(one.path, path) == Some(prefix))
                .map(|one| one.method)
                .collect()
        };
        // A use that names no method shows what the function does by itself.
        let by_itself = |more: bool| -> Option<&str> {
            let mut methods: Option<BTreeSet<&str>> = None;
            for call in calls {
                let seen = seen_there(&call.path);
                if call.method.is_none() && call.more == more && !seen.is_empty() {
                    methods = Some(match methods {
                        Some(known) => known.intersection(&seen).copied().collect(),
                        None => seen,
                    });
                }
            }
            let methods = methods?;
            methods.first().copied().filter(|_| methods.len() == 1)
        };
        let methods = [by_itself(false), by_itself(true)].map(|method| verb(export).or(method));
        // It asks a server for sure: it names a method, or got an answer where no page is.
        let asks = verb(export).is_some()
            || calls.iter().any(|call| {
                call.method.is_some()
                    || !pages.has(&call.path) && !seen_there(&call.path).is_empty()
            });
        for call in calls {
            // What the others of its file say counts for a path, and not for any word.
            if !asks && pages.has(&call.path) || !by_itself_there && !call.slash {
                continue;
            }
            let method = match &call.method {
                Some(method) => method.as_str(),
                None => methods[usize::from(call.more)].unwrap_or(UNKNOWN_METHOD),
            };
            if !out.written.contains(&call.path) {
                out.written.push(call.path.clone());
            }
            let there = seen_there(&call.path);
            if there.contains(method) || method == UNKNOWN_METHOD && !there.is_empty() {
                continue;
            }
            let (url, body) = scripts[call.script];
            let endpoint = SourceEndpoint {
                method: method.to_owned(),
                url: format!("{origin}{prefix}{}", call.path),
                script: url.to_owned(),
                line: body[..call.at].matches('\n').count() + 1,
                at: Some(call.at),
                ..SourceEndpoint::default()
            };
            let known = |other: &SourceEndpoint| {
                (&other.method, &other.url) == (&endpoint.method, &endpoint.url)
            };
            let read = sources
                .entry(call.script)
                .or_insert_with(|| Source::new(url, body));
            if !read.commented(call.at) && !out.unseen.iter().any(known) {
                out.unseen.push(endpoint);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HTTP: &str = "https://shop.test/assets/http-1.js";
    const PAGE: &str = "https://shop.test/assets/page-2.js";

    fn seen<'a>(calls: &[(&'a str, &'a str)]) -> Vec<SeenCall<'a>> {
        let origin = "https://api.shop.test";
        let calls = calls.iter();
        calls
            .map(|(method, path)| SeenCall {
                method,
                origin,
                path,
            })
            .collect()
    }

    fn found(scripts: &[(&str, &str)], calls: &[(&str, &str)]) -> Vec<String> {
        let pages = Pages::of(scripts, [].into_iter());
        let calls = wrapped_calls(scripts, &seen(calls), &pages).unseen;
        calls
            .iter()
            .map(|call| format!("{} {}", call.method, call.url))
            .collect()
    }

    #[test]
    fn a_seen_call_says_what_an_imported_function_does_with_the_others() {
        let page = r#"import{j as h,k as D}from"./http-1.js";import{z as Q}from"./x.js";
            const a=()=>h("/orders/list"),b=e=>h(`/orders/${e}/parts?full=1`),c=e=>D("/orders",{n:e});
            const d=()=>h("/orders/stats"),f=e=>D("/orders/pay",{n:e}),g=()=>Q("/orders/other");"#;
        let calls = [("GET", "/v9/orders/list"), ("POST", "/v9/orders")];
        let mut all = found(&[(PAGE, page)], &calls);
        all.sort_unstable();
        assert_eq!(
            all,
            [
                "GET https://api.shop.test/v9/orders/stats",
                "GET https://api.shop.test/v9/orders/{id}/parts",
                "POST https://api.shop.test/v9/orders/pay"
            ]
        );
        let written = wrapped_calls(&[(PAGE, page)], &seen(&calls), &Pages::default()).written;
        assert!(written.contains(&"/orders/stats".to_owned()), "{written:?}");
    }

    #[test]
    fn a_function_is_the_same_in_the_file_that_exports_it_and_in_two_others() {
        let http = r#"const q=e=>fetch(B+e);q("/session");export{q as j};"#;
        let page = r#"import{j as h}from"./http-1.js";h("/orders");"#;
        let other = r#"import{j as x}from"./http-1.js";x("/teams")"#;
        let more = "https://shop.test/assets/other-3.js";
        let mut all = found(
            &[(HTTP, http), (PAGE, page), (more, other)],
            &[("GET", "/v2/orders")],
        );
        all.sort_unstable();
        assert_eq!(
            all,
            [
                "GET https://api.shop.test/v2/session",
                "GET https://api.shop.test/v2/teams"
            ]
        );
    }

    #[test]
    fn a_numbered_module_and_a_client_with_methods_are_read_too() {
        let bundle = r#"7:(e,t,n)=>{var r=n(4711);(0,r.fetchIt)("/orders");r.fetchIt("/teams")},
            8:(e,t,n)=>{var r=n(99);r.fetchIt("/not/mine")}"#;
        assert_eq!(
            found(&[(PAGE, bundle)], &[("GET", "/api/orders")]),
            ["GET https://api.shop.test/api/teams"]
        );
        let client = r#"import{h as c}from"./http-1.js";
            c.get("/orders");c.get("/teams");c.post("/orders",b);c.post("/teams",b);c.delete("/teams")"#;
        let calls = [("GET", "/api/orders"), ("POST", "/api/orders")];
        // The others of the client say where `delete` begins, and its name what it does.
        assert_eq!(
            found(&[(PAGE, client)], &calls),
            [
                "DELETE https://api.shop.test/api/teams",
                "GET https://api.shop.test/api/teams",
                "POST https://api.shop.test/api/teams"
            ]
        );
    }

    #[test]
    fn options_name_the_method_and_what_is_not_sure_stays_unknown() {
        let page = r#"import{r as q}from"./http-1.js";q("/orders");q("/teams",{method:"PUT",body:b});
            q("/plans",o);"#;
        assert_eq!(
            found(&[(PAGE, page)], &[("GET", "/api/orders")]),
            [
                "PUT https://api.shop.test/api/teams",
                "? https://api.shop.test/api/plans"
            ]
        );
        // The traffic has the path below two starts, and nothing tells which one is meant.
        let calls = [("GET", "/api/orders"), ("GET", "/old/orders")];
        assert!(found(&[(PAGE, page)], &calls).is_empty());
        // A comment calls nothing.
        let page = r#"import{r as q}from"./http-1.js";q("/orders");
            // q("/teams")"#;
        assert!(found(&[(PAGE, page)], &[("GET", "/api/orders")]).is_empty());
    }

    #[test]
    fn a_function_that_opens_a_page_calls_nothing() {
        // `n` moves to another page. The names of the pages are those of the calls.
        let page = r#"import{j as h,n as n,L as l}from"./http-1.js";
            h("/orders");h("/teams",{method:"POST"});h("/desk");
            n("/orders");n("/profile",{state:{from:1}});l("/teams");l("/help");
            const r=[{path:"/help",element:a},{path:"/orders",element:b},{path:"/teams",element:c},{path:"/desk",element:d}];"#;
        let calls = [("GET", "/v9/orders"), ("GET", "/v9/teams")];
        assert_eq!(
            found(&[(PAGE, page)], &calls),
            [
                "POST https://api.shop.test/v9/teams",
                "GET https://api.shop.test/v9/desk"
            ]
        );
        let pages = Pages::default();
        let all = wrapped_calls(&[(PAGE, page)], &seen(&calls), &pages);
        assert_eq!(all.moves, ["/orders", "/profile"]);
    }

    #[test]
    fn what_makes_elements_or_opens_pages_says_nothing_about_calls() {
        // All of it is one file. `go` opens `/things`, and the page there calls `/base/things`.
        let page = r#"export function h(e,...t){const n=document.createElement(e);return n}
            export function go(e){history.pushState({},"",e);draw()}
            export const say=e=>e;export const ask=e=>fetch(B+e);
            h("div",h("h1"),h("section",h("p")));go("/things");go("/things/new");go("/about");
            say("welcome");say("/hello");"#;
        let calls = [("GET", "/base/things"), ("GET", "/base/orders")];
        assert_eq!(found(&[(PAGE, page)], &calls), [""; 0]);
        // With a caller beside them its start counts for what is written as a path.
        let page = format!("{page}ask(\"/orders\");ask(\"/teams\");");
        assert_eq!(
            found(&[(PAGE, &page)], &calls),
            [
                "GET https://api.shop.test/base/teams",
                "? https://api.shop.test/base/hello"
            ]
        );
    }

    #[test]
    fn a_path_is_completed_as_the_others_of_its_script_are() {
        let body = r#"class Api{list(){return this.ask("/orders")}
            one(e){return this.ask(`/orders/${e}/parts`)}end(){return this.ask("/session/end")}}"#;
        let calls = [("GET", "/v9/orders"), ("GET", "/v9/orders/:id/parts")];
        assert_eq!(
            completed(body, "/session/end", &seen(&calls)).as_deref(),
            Some("https://api.shop.test/v9/session/end")
        );
        // One other path is chance, and a path the pages called from the root is whole.
        assert_eq!(completed(body, "/session/end", &seen(&calls[..1])), None);
        // A neighbour with the same first word is none.
        assert_eq!(
            completed(body, "/orders/{id}/close", &seen(&calls[..1])).as_deref(),
            Some("https://api.shop.test/v9/orders/{id}/close")
        );
        let calls = [calls[0], calls[1], ("GET", "/session")];
        assert_eq!(completed(body, "/session/end", &seen(&calls)), None);
    }

    #[test]
    fn the_calls_of_a_script_begin_where_those_that_were_seen_begin() {
        let calls = [
            ("GET", "/v1/things/:id/slots"),
            ("PATCH", "/v1/things/:id/lines/:id"),
            ("GET", "/me"),
        ];
        let written = [
            "/things/{id}/slots",
            "/things/{id}/lines/{id}",
            "/things/{id}/group",
            "/teams/{id}",
            "/me/orders",
            "https://b.test/x",
        ];
        let v1 = |path: &str| Some(format!("https://api.shop.test/v1{path}"));
        let all = placed(&written, &seen(&calls));
        // `/me` was called where it is written.
        assert_eq!(
            all,
            [
                v1(written[0]),
                v1(written[1]),
                v1(written[2]),
                v1(written[3]),
                None,
                None
            ]
        );
        // One neighbour speaks for its own word alone, and one word alone can be chance.
        let one = placed(&written[1..4], &seen(&calls[1..2]));
        assert_eq!(one, [v1(written[1]), v1(written[2]), None]);
        assert_eq!(placed(&["/list"], &seen(&[("GET", "/v1/a/list")])), [None]);
        // Two places have it.
        let calls = [calls[0], ("GET", "/v2/things/:id/slots")];
        assert_eq!(placed(&written[..1], &seen(&calls)), [None]);
    }

    #[test]
    fn a_hole_in_an_address_is_filled_from_a_call_that_ends_the_same_way() {
        let calls = [("POST", "/pre/shop/v1/batch"), ("GET", "/pre/shop/v1")];
        let calls = seen(&calls);
        let filled = Some(("https://api.shop.test", "/pre", "v1"));
        assert_eq!(hole_of("/shop//batch", &calls), filled);
        assert_eq!(hole_of("/shop//cart/add", &calls), None);
        assert_eq!(hole_of("/shop/batch", &calls), None);
    }

    #[test]
    fn an_address_is_matched_by_whole_parts() {
        assert_eq!(before("/v9/orders/list", "/orders/list"), Some("/v9"));
        assert_eq!(
            before("/v9/orders/:id/parts", "/orders/{id}/parts"),
            Some("/v9")
        );
        assert_eq!(before("/orders", "/orders"), Some(""));
        assert_eq!(before("/v9/reorders", "/orders"), None);
        assert_eq!(before("/v9/orders", "/v9/v9/orders"), None);
        // An id is no word, and a computed part is none either.
        assert_eq!(before("/v9/orders/:id", "/orders/stats"), None);
        assert_eq!(before("/v9/orders/list", "/orders/{id}"), None);
        assert_eq!(before("/v9/coins/EUR", "/coins/{id}"), Some("/v9"));
        // Only computed parts say nothing.
        assert_eq!(before("/v9/orders/:id", "/{id}"), None);
    }
}
