//! The addresses of the pages of a site as its scripts write them: the routes of a client
//! router, the target of a link and of a move to another page. They look like the address of
//! a call, `/orders` can be both, and no request goes there.

use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::{ID, span, spend, split_top};
use crate::endpoint_template::{is_id, is_item_code};

/// How far back the object around a route is looked for, and how many objects deep.
const BACK: usize = 20_000;
const DEEP: usize = 6;
/// Routes and links of a site at most.
const PAGES: usize = 5_000;

/// `{path: "/orders", element: ...}`.
static ROUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bpath["']?\s*:\s*["'`]([^"'`\s]*)["'`]"#).expect("constant pattern")
});
/// `{to: "/orders"}`, `navigate("/orders")` and `router.push("/orders")`.
static LINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:(?:to|href|pathname|routerLink|redirect|redirectTo)["']?\s*:|(?:navigate|navigateTo|navigateByUrl|push|redirect|replace|goto)\()\s*["'`](/[^"'`\s]*)["'`]"#,
    )
    .expect("constant pattern")
});
static COMPUTED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{[^{}]*\}").expect("constant pattern"));

/// The paths of the pages, with [`ID`] for each part that is no fixed word.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pages(BTreeSet<String>);

/// `path` without its query, and with [`ID`] for a parameter and for the name of an item.
fn plain(path: &str) -> String {
    let path = COMPUTED.replace_all(path, ID);
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let part = |(at, part): (usize, &&str)| {
        let before = at.checked_sub(1).map_or("", |at| parts[at]);
        let item = part.starts_with([':', '{', '[', '$', '*', '<'])
            || !part.is_empty() && is_id(part)
            || is_item_code(before, part);
        format!("/{}", if item { ID } else { *part })
    };
    parts.iter().enumerate().map(part).collect()
}

/// Where the object that holds the byte `at` of `body` begins.
pub(super) fn opening(body: &str, at: usize) -> Option<usize> {
    let from = at.saturating_sub(BACK);
    let mut depth = 0;
    let back = body.as_bytes()[from..at].iter().rposition(|byte| {
        match byte {
            b'}' => depth += 1,
            b'{' if depth == 0 => return true,
            b'{' => depth -= 1,
            _ => {}
        }
        false
    });
    let found = back.map(|back| from + back);
    spend(at - found.unwrap_or(from)).then_some(found?)
}

/// The keys and the values of the object that opens at `open`.
fn entries(body: &str, open: usize) -> Vec<(&str, &str)> {
    let entries = split_top(span(&body[open + 1..]), b',').into_iter();
    let quoted = |c: char| "\"'`".contains(c);
    entries
        .filter_map(|entry| entry.split_once(':'))
        .map(|(key, value)| (key.trim().trim_matches(quoted), value.trim()))
        .collect()
}

/// Whether an object with the keys of `entries` and a path is a route of a router.
fn is_route(entries: &[(&str, &str)]) -> bool {
    const VIEW: [&str; 21] = [
        "Component",
        "children",
        "component",
        "components",
        "element",
        "errorElement",
        "exact",
        "handle",
        "icon",
        "label",
        "layout",
        "lazy",
        "loadChildren",
        "loadComponent",
        "loader",
        "meta",
        "name",
        "page",
        "redirect",
        "title",
        "view",
    ];
    const CALL: [&str; 6] = ["body", "data", "handler", "headers", "method", "methods"];
    let has = |keys: &[&str]| entries.iter().any(|(key, _)| keys.contains(key));
    has(&VIEW) && !has(&CALL)
}

/// The whole path of the route `path` in the object that opens at `open`: a route below
/// another one says its own part only.
fn whole(body: &str, mut open: usize, path: &str) -> String {
    let mut path = path.to_owned();
    for _ in 0..DEEP {
        if path.starts_with('/') {
            break;
        }
        let Some(outer) = opening(body, open) else {
            break;
        };
        let own = entries(body, outer);
        let own = own.iter().find(|(key, _)| *key == "path");
        if let Some((_, above)) = own {
            let above = above.trim_matches(|c| "\"'`".contains(c));
            path = format!("{}/{path}", above.trim_end_matches('/'));
        }
        open = outer;
    }
    path
}

impl Pages {
    /// The pages that `scripts` name, and the addresses `opened`.
    pub fn of<'a>(scripts: &[(&str, &str)], opened: impl Iterator<Item = &'a str>) -> Self {
        let mut pages = Self::default();
        for page in opened.filter_map(|page| url::Url::parse(page).ok()) {
            pages.add(page.path());
        }
        let mut met = HashSet::new();
        for (_, body) in scripts {
            for link in LINK.captures_iter(body) {
                if met.insert(link[1].to_owned()) {
                    pages.add(&link[1]);
                }
            }
            for route in ROUTE.captures_iter(body) {
                let at = route.get(0).map_or(0, |all| all.start());
                let Some(open) = opening(body, at).filter(|_| pages.0.len() < PAGES) else {
                    continue;
                };
                if is_route(&entries(body, open)) {
                    pages.add(&whole(body, open, &route[1]));
                }
            }
        }
        pages
    }

    /// One more. The start of the site alone is none: every call begins there.
    pub fn add(&mut self, path: &str) {
        let path = plain(path);
        if path != "/" && self.0.len() < PAGES {
            self.0.insert(path);
        }
    }

    pub fn has(&self, path: &str) -> bool {
        self.0.contains(&plain(path))
    }

    /// Those with a whole address: no part of it is the name of an item.
    pub fn fixed(&self) -> impl Iterator<Item = &str> {
        let pages = self.0.iter().map(String::as_str);
        pages.filter(|page| !page.contains(['{', '*', '$', ':', '(']))
    }
}

/// Whether the options that `args` give to a function are those of a move to another page.
pub(super) fn moves(args: &[&str]) -> bool {
    const MOVE: [&str; 6] = [
        "preventScrollReset",
        "replace",
        "scroll",
        "shallow",
        "state",
        "viewTransition",
    ];
    const CALL: [&str; 7] = [
        "body", "data", "headers", "json", "method", "params", "signal",
    ];
    let options = args.iter().find(|arg| arg.starts_with('{'));
    options.is_some_and(|options| {
        let entries = entries(options, 0);
        let has = |keys: &[&str]| entries.iter().any(|(key, _)| keys.contains(key));
        has(&MOVE) && !has(&CALL)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pages(body: &str) -> Pages {
        super::super::refill();
        Pages::of(&[("https://a.test/a.js", body)], [].into_iter())
    }

    #[test]
    fn the_routes_of_a_router_are_pages() {
        let found = pages(
            r#"const r=[{path:"/",element:x(Home),children:[{index:!0,element:x(A)},
                {path:"orders",lazy:()=>import("./o.js"),children:[{path:":id",element:x(O)},{path:"new",title:"New"}]}]},
                {path:"/teams/:team",component:()=>import("./t.js"),meta:{title:"{"}}];
                ask({path:"/parts",method:"POST"});const c={path:"/plain"}"#,
        );
        for page in [
            "/orders",
            "/orders/new",
            "/orders/{id}",
            "/orders/7",
            "/teams/{id}",
        ] {
            assert!(found.has(page), "{page} {found:?}");
        }
        for call in ["/", "/parts", "/plain", "/orders/stats", "/teams", "/new"] {
            assert!(!found.has(call), "{call}");
        }
        assert_eq!(
            found.fixed().collect::<Vec<_>>(),
            ["/orders", "/orders/new"]
        );
    }

    #[test]
    fn what_a_link_or_a_move_names_is_a_page() {
        let found = pages(
            r#"l(Link,{to:"/help?from=menu",children:"Help"});e.push(`/orders/${n}/edit`);
                navigate("/session/end",{replace:!0});fetch("/orders")"#,
        );
        for page in ["/help", "/orders/{id}/edit", "/session/end"] {
            assert!(found.has(page), "{page} {found:?}");
        }
        assert!(!found.has("/orders"));
        let opened = ["https://a.test/desk/7?x=1", "none"];
        let found = Pages::of(&[], opened.into_iter());
        assert!(found.has("/desk/{id}") && !found.has("/desk"));
    }

    #[test]
    fn options_say_whether_a_function_moves_or_calls() {
        assert!(moves(&["{replace:!0}"]) && moves(&["{state:{from:e}}"]));
        for args in [
            &["{method:'PUT',replace:!0}"][..],
            &["{n:e}"],
            &["e"],
            &[],
            &["{"],
        ] {
            assert!(!moves(args), "{args:?}");
        }
    }
}
