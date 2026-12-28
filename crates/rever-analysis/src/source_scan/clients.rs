//! Calls of a client that was made with a base: `const http = create({baseURL: "/svc"})` and
//! `http.get("/contracts")`, also in another file that imports it. No text has the whole address.
//! Where the scripts do not say the base, a call that was made does: with `/svc/contracts/77` in the
//! traffic `/contracts/${id}` begins at `/svc`, and so does every other call of that client.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::wrapped::{Names, WrappedCalls, before, start, verb};
use super::{Rows, SeenCall, Source, refill, span, split_top, url_of};

/// Calls of clients that are read, and addresses that are found.
const USES: usize = 20_000;
const CALLS: usize = 500;

/// `http.get("/orders"` and `http.post(`.
static USE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete|del)\(\s*["'`]/?[A-Za-z]"#)
        .expect("constant pattern")
});
/// `http = axios.create({` and `http = new Client({`.
static MADE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+)?[A-Za-z_$][\w$.]*\(\s*\{")
        .expect("constant pattern")
});
/// `http.defaults.baseURL = "/svc"`.
static SET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_$][\w$]*)\.defaults\.baseURL\s*=\s*["'`]([^"'`$]+)["'`]"#)
        .expect("constant pattern")
});
/// `$.ajaxSetup({`, for every call of that library.
static SETUP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z_$][\w$]*)\.ajaxSetup\(\s*\{").expect("constant pattern")
});
static DEFAULT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bexport\s+default\s+([A-Za-z_$][\w$]*)").expect("constant pattern")
});

/// What clients call their base.
const KEYS: [&str; 4] = ["baseURL", "baseUrl", "base_url", "prefixUrl"];

/// A base and the part of the script where the name of its client means it.
type InRange = (Range<usize>, String);

/// The bases of the clients that `scripts` make, by the script and the name there with the part of
/// the script that knows the name, and by the file and what it exports. In a bundle each module has
/// a client `r` of its own.
#[derive(Default)]
pub(super) struct Bases {
    local: HashMap<(usize, String), Vec<InRange>>,
    exported: HashMap<(String, String), String>,
}

/// The base among the options `inside` of a client, under one of `keys`.
fn base_in(inside: &str, keys: &[&str]) -> Option<String> {
    split_top(span(inside), b',')
        .into_iter()
        .find_map(|option| {
            let (key, value) = option.split_once(':')?;
            let key = key.trim().trim_matches(['"', '\'']);
            let value = value.trim();
            let text = value.trim_matches(['"', '\'', '`']);
            let plain = text.len() + 2 == value.len() && !text.contains(['$', '"', '\'', '`', ' ']);
            let base = text.starts_with('/') || text.starts_with("http");
            (keys.contains(&key) && plain && base).then(|| text.trim_end_matches('/').to_owned())
        })
}

impl Bases {
    pub(super) fn of(scripts: &[(&str, &str)], names: &[Names]) -> Self {
        let mut bases = Self::default();
        for (script, (url, body)) in scripts.iter().enumerate() {
            let clients = MADE.captures_iter(body).map(|found| (found, &KEYS[..]));
            let setups = SETUP.captures_iter(body).map(|found| (found, &["url"][..]));
            let made = clients.chain(setups).filter_map(|(found, keys)| {
                let (all, name) = (found.get(0)?, found.get(1)?);
                let base = base_in(&body[all.end()..], keys)?;
                Some((name.as_str().to_owned(), all.start(), base))
            });
            let set = SET.captures_iter(body).map(|found| {
                let at = found.get(0).map_or(0, |all| all.start());
                (
                    found[1].to_owned(),
                    at,
                    found[2].trim_end_matches('/').to_owned(),
                )
            });
            let all: Vec<(String, usize, String)> = made.chain(set).collect();
            let source = (!all.is_empty()).then(|| Source::new(url, body));
            for (name, at, base) in all {
                if let Some(export) = names[script].export(&name) {
                    bases.exported.insert(export, base.clone());
                }
                let default = DEFAULT.captures_iter(body).any(|found| found[1] == name);
                if default {
                    let export = ((*url).to_owned(), "default".to_owned());
                    bases.exported.insert(export, base.clone());
                }
                let range = source.as_ref().map(|source| {
                    let block = &source.blocks[source.block(at)];
                    block.range.clone()
                });
                let of_name = bases.local.entry((script, name)).or_default();
                of_name.push((range.unwrap_or(0..body.len()), base));
            }
        }
        bases
    }

    /// The base of the client that `name` means at the byte `at` of the `script`.
    pub(super) fn get(&self, script: usize, name: &str, at: usize, names: &Names) -> Option<&str> {
        let local = self.local.get(&(script, name.to_owned()));
        let known = local.into_iter().flatten();
        let known = known.filter(|(range, _)| range.contains(&at));
        let known = known
            .min_by_key(|(range, _)| range.len())
            .map(|(_, base)| base);
        // A name that the script gives to another client elsewhere is none of another file.
        let exported = || {
            self.exported
                .get(&names.export(name)?)
                .filter(|_| local.is_none())
        };
        known.or_else(exported).map(String::as_str)
    }
}

/// One call of a client.
struct Use {
    at: usize,
    method: &'static str,
    /// `/contracts/{id}`, without a query.
    path: String,
}

/// The calls that `scripts` (their address and their text) make through clients, with the whole
/// address of each that no page made (`seen`).
pub fn client_calls(scripts: &[(&str, &str)], seen: &[SeenCall]) -> WrappedCalls {
    refill();
    let names: Vec<Names> = scripts
        .iter()
        .map(|(url, body)| Names::of(url, body))
        .collect();
    let bases = Bases::of(scripts, &names);
    let mut out = WrappedCalls::default();
    let mut rows = Rows::new(CALLS);
    for (script, (url, body)) in scripts.iter().enumerate() {
        let mut clients: BTreeMap<&str, Vec<Use>> = BTreeMap::new();
        for found in USE.captures_iter(body).take(USES) {
            let (Some(all), Some(name), Some(member)) = (found.get(0), found.get(1), found.get(2))
            else {
                continue;
            };
            let at = name.start();
            let inside = body[..at].ends_with(|c: char| c.is_alphanumeric() || "_$.".contains(c));
            let open = all
                .as_str()
                .find('(')
                .map_or(all.end(), |open| all.start() + open + 1);
            let args = split_top(span(&body[open..]), b',');
            let Some(path) = url_of(args[0], None, |_| None).filter(|_| !inside) else {
                continue;
            };
            let path = path.split(['?', '#']).next().unwrap_or_default();
            let plain = |c: char| c.is_ascii_alphanumeric() || "/-_.~{}:@%".contains(c);
            let Some(method) = verb(member.as_str()).filter(|_| path.chars().all(plain)) else {
                continue;
            };
            let path = format!("/{}", path.trim_matches('/'));
            let one = Use { at, method, path };
            clients.entry(name.as_str()).or_default().push(one);
        }
        let own = url::Url::parse(url).map(|url| url.origin().ascii_serialization());
        for (name, uses) in clients {
            let whole = |base: &str| match base.contains("://") {
                true => base.to_owned(),
                false => format!("{}{base}", own.as_deref().unwrap_or_default()),
            };
            let said = |one: &Use| bases.get(script, name, one.at, &names[script]).map(whole);
            let by_calls = {
                let unsaid = uses.iter().filter(|one| said(one).is_none());
                let mut paths = unsaid.map(|one| one.path.as_str());
                let start = start(&mut paths, 1, seen).filter(|(_, prefix)| !prefix.is_empty());
                start.map(|(origin, prefix)| format!("{origin}{prefix}"))
            };
            for one in uses {
                let Some(base) = said(&one).or_else(|| by_calls.clone()) else {
                    continue;
                };
                // It was called below another base: the script means another client.
                let begins = |call: &SeenCall| {
                    let begins = before(call.path, &one.path)?;
                    Some(format!("{}{begins}", call.origin))
                };
                let elsewhere: BTreeSet<String> = seen.iter().filter_map(begins).collect();
                if !elsewhere.is_empty() && !elsewhere.contains(&base) {
                    if !out.written.contains(&one.path) {
                        out.written.push(one.path);
                    }
                    continue;
                }
                let was_made = seen.iter().any(|call| {
                    let begins = before(call.path, &one.path);
                    call.method == one.method
                        && begins.is_some_and(|begins| base == format!("{}{begins}", call.origin))
                });
                let whole = format!("{base}{}", one.path);
                if !out.written.contains(&one.path) {
                    out.written.push(one.path);
                }
                if !was_made {
                    rows.add(one.method, whole, (*url, *body), one.at);
                }
            }
        }
    }
    out.unseen = rows.rows;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HTTP: &str = "https://a.test/js/http.js";
    const PAGE: &str = "https://a.test/js/page.js";

    fn found(scripts: &[(&str, &str)], calls: &[(&str, &str)]) -> Vec<String> {
        let seen: Vec<SeenCall> = calls
            .iter()
            .map(|(method, path)| SeenCall {
                method,
                origin: "https://a.test",
                path,
            })
            .collect();
        let rows = client_calls(scripts, &seen).unseen.into_iter();
        rows.map(|row| format!("{} {}", row.method, row.url))
            .collect()
    }

    #[test]
    fn a_client_puts_its_base_before_the_addresses_of_every_file() {
        let http = r#"import axios from "axios";export const http=axios.create({timeout:9,baseURL:"/svc/"});
            http.get("/session")"#;
        let page = r#"import{http as h}from"./http.js";h.get("/contracts");h.get(`/contracts/${id}?full=1`);
            h.post(`/contracts/${id}/premium`,body);map.get("/contracts/other");
            // h.delete("/contracts/all")"#;
        let calls = [("GET", "/svc/contracts"), ("GET", "/svc/contracts/:id")];
        assert_eq!(
            found(&[(HTTP, http), (PAGE, page)], &calls),
            [
                "GET https://a.test/svc/session",
                "POST https://a.test/svc/contracts/{id}/premium"
            ]
        );
        let written = client_calls(&[(HTTP, http), (PAGE, page)], &[]).written;
        assert!(written.contains(&"/contracts".to_owned()), "{written:?}");
    }

    #[test]
    fn a_base_can_be_set_later_and_a_default_export_has_another_name() {
        for http in [
            r#"const c=make();c.defaults.baseURL="https://api.a.test/v2";export default c"#,
            r#"const c=new Client({prefixUrl:'https://api.a.test/v2'});export default c"#,
        ] {
            let page = r#"import api from "./http.js";api.put("teams/7",b)"#;
            assert_eq!(
                found(&[(HTTP, http), (PAGE, page)], &[]),
                ["PUT https://api.a.test/v2/teams/7"]
            );
        }
        let old = r#"$.ajaxSetup({url:"/old"});$.post("/notes",n)"#;
        assert_eq!(
            found(&[(PAGE, old)], &[]),
            ["POST https://a.test/old/notes"]
        );
    }

    #[test]
    fn a_name_is_the_client_of_the_module_that_makes_it() {
        let bundle = r#"({1:(e,t)=>{const r=make.create({baseURL:"https://one.a.test/v3"});r.get("/tools");r.get("/me/orders")},
            2:(e,t)=>{const r=make.create({baseURL:"https://two.a.test/v1"});r.get("/me/orders");r.post("/me/orders",e)}})"#;
        let seen = [SeenCall {
            method: "GET",
            origin: "https://two.a.test",
            path: "/v1/me/orders",
        }];
        let rows = client_calls(&[(PAGE, bundle)], &seen).unseen.into_iter();
        let rows: Vec<String> = rows
            .map(|row| format!("{} {}", row.method, row.url))
            .collect();
        assert_eq!(
            rows,
            [
                "GET https://one.a.test/v3/tools",
                "POST https://two.a.test/v1/me/orders"
            ]
        );
    }

    #[test]
    fn where_no_script_says_the_base_a_call_does() {
        let page = r#"const c=make(BASE);c.get(`/contracts/${id}`);c.post("/contracts/draft",b);
            cache.get("/contracts/draft");q.get("name")"#;
        assert_eq!(
            found(&[(PAGE, page)], &[("GET", "/svc/contracts/:id")]),
            ["POST https://a.test/svc/contracts/draft"]
        );
        assert_eq!(found(&[(PAGE, page)], &[("GET", "/svc/orders")]), [""; 0]);
    }
}
