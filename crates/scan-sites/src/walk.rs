//! The recorded walk of a person through a copy (`walk.txt`) next to its key. A walk is
//! the hit log of the copy with a line in front of each step:
//!
//! ```text
//! # files 5f0c0b1f2f6f7a31
//! # load /markets
//! 2026-12-23T09:30:02.123Z GET /v1/markets 200 anonymous null origin=http://127.0.0.1:8220
//! # act types "sol" into the search box
//! ```
//!
//! `load` opens a page and touches nothing. `act` is anything a person does on it. So
//! the walk proves what a page sends on its own, what needs a hand and what no page
//! sends at all.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use crate::{
    site::{Site, files, fills},
    truth::{Endpoint, Key, address, origin, served},
};

/// A short name for everything a copy serves. A walk names the one it was made with.
pub fn digest<S: Site>() -> String {
    let mut hash = Sha256::new();
    for (path, text) in served::<S>(None) {
        hash.update(format!("{path}\n{}\n{text}", text.len()));
    }
    // The walk of a far file and a near one with the same path differ in the port.
    for (port, _) in files::<S>() {
        hash.update(port.to_be_bytes());
    }
    hash.finalize()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// One request of a walk.
struct Step<'a> {
    method: &'a str,
    path: &'a str,
    status: u16,
    origin: &'a str,
    operations: Vec<&'a str>,
}

/// Reads `time METHOD target status caller shape` and the words after it.
fn step(line: &str) -> Option<Step<'_>> {
    let mut words = line.split_whitespace().skip(1);
    let (method, target, status) = (words.next()?, words.next()?, words.next()?);
    let extra = |name: &str| words.clone().find_map(|word| word.strip_prefix(name));
    Some(Step {
        method,
        path: target.split('?').next().unwrap_or(target),
        status: status.parse().ok()?,
        origin: extra("origin=").unwrap_or(""),
        operations: extra("operation=").map_or(vec![""], |names| names.split(',').collect()),
    })
}

/// The entry of the key that a request belongs to. A written name wins over a parameter.
fn entry<'a>(key: &'a Key, step: &Step<'_>, operation: &str) -> Option<&'a Endpoint> {
    key.endpoints
        .iter()
        .filter(|endpoint| {
            endpoint.method == step.method
                && endpoint.origin.as_deref().unwrap_or("") == step.origin
                && endpoint.operation.as_deref().unwrap_or("") == operation
                && fills(&endpoint.path, step.path)
        })
        .min_by_key(|endpoint| endpoint.path.matches('{').count())
}

/// Every way the walk and the key disagree.
pub fn check<S: Site>(key: &Key, log: &str) -> Vec<String> {
    let digest = digest::<S>();
    let mut problems = Vec::new();
    if !log.lines().any(|line| line == format!("# files {digest}")) {
        problems.push(format!(
            "the walk was made with other files than the ones served now ({digest}). Record it again"
        ));
    }
    let mut strangers = BTreeSet::new();
    // What a page sends as it opens and what it sends for a person.
    let mut seen: BTreeMap<bool, BTreeSet<&str>> = BTreeMap::new();
    let mut opened = BTreeSet::new();
    let mut opens = false;
    for line in log.lines().filter(|line| !line.is_empty()) {
        if let Some(mark) = line.strip_prefix("# ") {
            match mark.split(' ').next() {
                Some("load") => opens = true,
                Some("act") => opens = false,
                _ => {}
            }
            continue;
        }
        let Some(step) = step(line) else {
            problems.push(format!("the walk holds a line that is no request: {line}"));
            continue;
        };
        let page = S::PAGES.iter().find(|page| {
            step.method == "GET"
                && origin(page.origin) == step.origin
                && fills(page.path, step.path)
        });
        for operation in &step.operations {
            match entry(key, &step, operation) {
                Some(endpoint) if step.status < 400 => {
                    seen.entry(opens).or_default().insert(&endpoint.id);
                }
                Some(_) => {}
                None if page.is_some() => {}
                None => {
                    strangers.insert(format!(
                        "{} {}{} {operation}",
                        step.method, step.origin, step.path
                    ));
                }
            }
        }
        if let Some(page) = page.filter(|_| opens) {
            opened.insert(address(page));
        }
    }
    for stranger in strangers {
        problems.push(format!(
            "the walk sends {} and the key does not list it",
            stranger.trim_end()
        ));
    }
    for page in key.pages.iter().filter(|page| !opened.contains(*page)) {
        problems.push(format!("the walk never opens the page {page}"));
    }
    let sent = |opens: bool, id: &str| seen.get(&opens).is_some_and(|ids| ids.contains(id));
    for endpoint in &key.endpoints {
        let (load, act) = (sent(true, &endpoint.id), sent(false, &endpoint.id));
        let problem = match endpoint.how.as_str() {
            "load" if !load => "how is load and no page of the walk sends it as it opens",
            "action" if load => "how is action and a page of the walk sends it as it opens",
            "action" if !act => "how is action and the walk never sends it",
            "source" if load || act => "how is source and the walk sends it",
            "source" if endpoint.source == "absent" => {
                "how is source and no served file holds the path"
            }
            _ => continue,
        };
        problems.push(format!("{}: {problem}", endpoint.id));
    }
    problems
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::site::{Call, Fail, Page, Route, Static};

    #[derive(Default)]
    struct State;

    struct Demo;
    impl Site for Demo {
        type State = State;
        const NAME: &'static str = "demo";
        const PORT: u16 = 8298;
        const ORIGINS: &'static [u16] = &[8297];
        const PAGES: &'static [Page<State>] = &[Page::shell("/list/{id}", "/list/1")];
        const FILES: &'static [Static] = &[Static {
            path: "/",
            content_type: "text/html",
            body: "/items /old",
        }];
        const ROUTES: &'static [Route<State>] = &[
            Route::get("/items", nothing).on(8297),
            Route::post("/items", nothing).on(8297),
            Route::get("/old", nothing).on(8297),
        ];
        const KEY: &'static str = "";
    }

    fn nothing(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(Value::Null)
    }

    fn key() -> Key {
        let entry = |id: &str, method: &str, path: &str, how: &str| {
            json!({ "id": id, "method": method, "path": path, "origin": "http://127.0.0.1:8297",
                "auth": "none", "how": how, "note": "n", "source": "literal", "patterns": [] })
        };
        serde_json::from_value(json!({
            "url": "", "server": "", "hits": "", "accounts": [], "pages": ["/list/{id}"],
            "endpoints": [
                entry("items", "GET", "/items", "load"),
                entry("add", "POST", "/items", "action"),
                entry("old", "GET", "/old", "source"),
            ],
        }))
        .expect("a key")
    }

    fn problems(lines: &[&str]) -> Vec<String> {
        let log = format!("# files {}\n{}", digest::<Demo>(), lines.join("\n"));
        check::<Demo>(&key(), &log)
    }

    const PAGE: &str = "T GET /list/7 200 anonymous null";
    const ITEMS: &str = "T GET /items?q=1 200 anonymous null origin=http://127.0.0.1:8297";
    const ADD: &str = "T POST /items 201 anonymous {} origin=http://127.0.0.1:8297";

    #[test]
    fn a_walk_that_sends_what_the_key_says_agrees() {
        let walk = ["# load /list/7", PAGE, ITEMS, "# act clicks Add", ADD];
        assert_eq!(problems(&walk), [""; 0]);
    }

    #[test]
    fn a_request_the_key_does_not_list_is_a_problem_and_so_is_an_entry_nobody_sends() {
        let other = "T GET /items 200 anonymous null";
        assert_eq!(
            problems(&["# load /list/7", other, ADD]),
            [
                "the walk sends GET /items and the key does not list it",
                "the walk never opens the page /list/{id}",
                "items: how is load and no page of the walk sends it as it opens",
                "add: how is action and a page of the walk sends it as it opens",
            ]
        );
    }

    #[test]
    fn a_refused_call_proves_nothing_and_a_source_entry_must_stay_unsent() {
        let refused = ADD.replace(" 201 ", " 401 ");
        let old = ITEMS.replace("/items?q=1", "/old");
        assert_eq!(
            problems(&["# load /list/7", PAGE, ITEMS, "# act x", &refused, &old]),
            [
                "add: how is action and the walk never sends it",
                "old: how is source and the walk sends it",
            ]
        );
    }

    #[test]
    fn a_walk_of_other_files_has_to_be_recorded_again() {
        let walk = ["# files 0", "# load /list/7", PAGE, ITEMS, "# act x", ADD].join("\n");
        let problems = check::<Demo>(&key(), &walk);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("Record it again"), "{problems:?}");
    }
}
