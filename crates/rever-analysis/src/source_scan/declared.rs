//! The routes a site tells its own pages: a table from names to `{"uri": "things/{thing}",
//! "methods": ["GET"]}` in the first answer, a service description, links with their method.
//! Its scripts then name no address at all. Read without a model, from JSON alone.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

use super::wrapped::{SeenCall, start};
use super::{ID, SourceEndpoint};
use crate::endpoint_template::{fold_items, is_id};

const VERBS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
/// The largest text that is read, how deep and how many values of it.
const LARGEST: usize = 2 * 1024 * 1024;
const DEPTH: usize = 12;
const VALUES: usize = 200_000;
/// Routes of a site at most.
const ROUTES: usize = 1_000;

/// One route: its methods and its path, with [`ID`] for each part that is computed.
struct Route {
    methods: Vec<String>,
    path: String,
}

/// The methods that `value` names under the key `key`: `"GET"`, `["GET", "HEAD"]`, or in small
/// letters where the key says that it is a method.
fn verbs(key: &str, value: &Value) -> Option<Vec<String>> {
    let key = key.to_lowercase();
    let says = key.contains("method") || key.contains("verb");
    let verb = |value: &Value| {
        let text = value.as_str()?;
        let upper = text.to_uppercase();
        (VERBS.contains(&upper.as_str()) && (says || text == upper)).then_some(upper)
    };
    let named: Vec<String> = match value {
        Value::Array(all) => all.iter().map(verb).collect::<Option<_>>()?,
        one => vec![verb(one)?],
    };
    (!named.is_empty()).then_some(named)
}

/// `text` as the path of a route: `/things/{id}` for `things/{thing}`, `/things/:thing` and
/// `/things/<int:thing>`. `None` for a text that is none, like `application/json`.
fn route_path(text: &str) -> Option<String> {
    static PATH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:https?://[^/\s]+)?/?[\w.~%$*@{}:<>\[\]?-]+(?:/[\w.~%$*@{}:<>\[\]?-]*)*$")
            .expect("constant pattern")
    });
    static PARAM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\{[^{}/]+\}|<[^<>/]+>|\[[^\[\]/]+\]").expect("constant pattern")
    });
    static COLON: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"/:[A-Za-z_]\w*\??").expect("constant pattern"));
    const TYPES: [&str; 8] = [
        "application",
        "audio",
        "font",
        "image",
        "message",
        "multipart",
        "text",
        "video",
    ];
    if text.len() > 300 || !text.contains(['/', '{']) || !PATH.is_match(text) {
        return None;
    }
    let first = text.split('/').next().unwrap_or_default();
    if TYPES.contains(&first) {
        return None;
    }
    let absolute = text.starts_with("http") && text.contains("://");
    let text = PARAM.replace_all(text, ID);
    let text = COLON.replace_all(&text, format!("/{ID}").as_str());
    let text = text.split('?').next().unwrap_or_default();
    let trimmed = text.trim_end_matches('/');
    (trimmed.contains(char::is_alphabetic)).then(|| match absolute {
        true => trimmed.to_owned(),
        false => format!("/{}", trimmed.trim_start_matches('/')),
    })
}

/// Whether the object is a row about something that happened, like a line of a log.
fn is_event(fields: &Map<String, Value>) -> bool {
    const TELLS: [&str; 8] = [
        "agent",
        "at",
        "date",
        "duration",
        "ip",
        "status",
        "time",
        "timestamp",
    ];
    // The last word: `created_at`, `userAgent`.
    let tells = |key: &String| {
        let last = |c: char| c.is_ascii_uppercase() || matches!(c, '_' | '-');
        let at = key.rfind(last).unwrap_or(0);
        let word = key[at..].trim_start_matches(['_', '-']).to_lowercase();
        TELLS.contains(&word.as_str())
    };
    fields.keys().any(tells)
}

/// The route that an object is: a field with methods beside one with a path.
fn route_of(fields: &Map<String, Value>) -> Option<Route> {
    let methods = fields.iter().find_map(|(key, value)| verbs(key, value))?;
    if is_event(fields) {
        return None;
    }
    let paths = fields.iter().filter_map(|(key, value)| {
        let path = route_path(value.as_str()?)?;
        let key = key.to_lowercase();
        let named = ["uri", "url", "path", "href", "route", "endpoint", "pattern"];
        Some((named.iter().any(|name| key.contains(name)), path))
    });
    let paths: Vec<(bool, String)> = paths.collect();
    let named = paths.iter().find(|(named, _)| *named);
    let rooted = || paths.iter().find(|(_, path)| path.contains(ID));
    let (_, path) = named.or_else(rooted)?;
    let path = path.clone();
    Some(Route { methods, path })
}

/// The routes in `value`, and in what it holds.
fn routes_in(value: &Value, depth: usize, left: &mut usize, out: &mut Vec<Route>) {
    *left = left.saturating_sub(1);
    if depth == 0 || *left == 0 || out.len() >= ROUTES {
        return;
    }
    match value {
        Value::Array(all) => {
            for value in all {
                routes_in(value, depth - 1, left, out);
            }
        }
        Value::Object(fields) => {
            if let Some(route) = route_of(fields) {
                out.push(route);
                return;
            }
            for (key, value) in fields {
                // `"/things/{id}": {"get": ...}` and `"/things": ["GET", "POST"]`.
                let methods = match value {
                    Value::Object(by_verb) if key.starts_with('/') => {
                        let verbs = by_verb.keys().map(|verb| verb.to_uppercase());
                        verbs.filter(|verb| VERBS.contains(&&**verb)).collect()
                    }
                    list if key.starts_with('/') => verbs("methods", list).unwrap_or_default(),
                    _ => Vec::new(),
                };
                match route_path(key).filter(|_| !methods.is_empty()) {
                    Some(path) => out.push(Route { methods, path }),
                    None => routes_in(value, depth - 1, left, out),
                }
            }
        }
        _ => {}
    }
}

/// The JSON values a text holds: the text itself, or what a script gives a name to.
fn values(text: &str) -> Vec<Value> {
    static GIVEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"[=(:]\s*[{\[]\s*["{\[]"#).expect("constant pattern"));
    let text = text.trim_start();
    if text.len() > LARGEST {
        return Vec::new();
    }
    if let Ok(value) = serde_json::from_str(text) {
        return vec![value];
    }
    // Only a table of routes is looked for in a script.
    let lower = text.to_lowercase();
    if !lower.contains("\"methods\"") && !lower.contains("\"method\"") {
        return Vec::new();
    }
    let (mut from, mut out) = (0, Vec::new());
    for given in GIVEN.find_iter(text).take(500) {
        if given.start() < from {
            continue;
        }
        let at = given.start() + 1;
        let mut read = serde_json::Deserializer::from_str(&text[at..]).into_iter::<Value>();
        if let Some(Ok(value)) = read.next() {
            from = at + read.byte_offset();
            out.push(value);
        }
    }
    out
}

/// The routes that `texts` (their address and the text: the answers and the scripts of a
/// site) declare, each with its whole address. Where a path is written without its start,
/// the calls `seen` say it. The line of a row is 0: a value has none.
pub fn declared_routes(texts: &[(&str, &str)], seen: &[SeenCall]) -> Vec<SourceEndpoint> {
    let mut rows: Vec<SourceEndpoint> = Vec::new();
    let mut known: BTreeSet<(String, String)> = BTreeSet::new();
    for (from, text) in texts {
        let (mut routes, mut left) = (Vec::new(), VALUES);
        for value in values(text) {
            routes_in(&value, DEPTH, &mut left, &mut routes);
        }
        if routes.is_empty() {
            continue;
        }
        let own = url::Url::parse(from).map(|url| url.origin().ascii_serialization());
        let mut paths = routes.iter().map(|route| &*route.path);
        let (origin, prefix) = match start(&mut paths, 1, seen) {
            Some((origin, prefix)) => (origin.to_owned(), prefix),
            None => (own.unwrap_or_default(), ""),
        };
        for Route { methods, path } in routes {
            let url = match path.starts_with('/') {
                true => format!("{origin}{prefix}{path}"),
                false => path,
            };
            for method in methods {
                if matches!(&*method, "HEAD" | "OPTIONS")
                    || rows.len() >= ROUTES
                    || !known.insert((method.clone(), url.clone()))
                {
                    continue;
                }
                rows.push(SourceEndpoint {
                    method,
                    url: url.clone(),
                    script: (*from).to_owned(),
                    ..SourceEndpoint::default()
                });
            }
        }
    }
    rows
}

/// The paths of the routes a site declares ([`declared_routes`]), to tell the name of an item
/// in an address from a word of it: with `/things/{thing}` declared, `/things/blue` is one.
#[derive(Clone, Debug, Default)]
pub struct Templates(Vec<(String, Vec<String>)>);

impl Templates {
    pub fn of(routes: &[SourceEndpoint]) -> Self {
        let parts = |route: &SourceEndpoint| {
            let url = url::Url::parse(&route.url).ok()?;
            // The parser writes the braces of an id in another way.
            let path = url.path().replace("%7B", "{").replace("%7D", "}");
            Some((
                route.method.clone(),
                path.split('/').map(str::to_owned).collect(),
            ))
        };
        Self(routes.iter().filter_map(parts).collect())
    }

    /// One more, with [`ID`] for each item in its path. A part that is `:id` stands for a code
    /// or a number alone, and for no word ([`fold_items`]).
    pub fn add(&mut self, method: &str, path: &str) {
        let route = (
            method.to_owned(),
            path.split('/').map(str::to_owned).collect(),
        );
        if !self.0.contains(&route) {
            self.0.push(route);
        }
    }

    /// `path` with `:id` for each item of the route it belongs to. `None` when that changes
    /// nothing: no route has it, or one is spelled as it is.
    pub fn fold(&self, method: &str, path: &str) -> Option<String> {
        let parts: Vec<&str> = path.split('/').collect();
        let codes = std::cell::LazyCell::new(|| fold_items(path));
        let fits = |route: &&(String, Vec<String>)| {
            let alike = |(at, (own, part)): (usize, (&String, &&str))| {
                own == part
                    || own == ID && !part.is_empty()
                    || own.starts_with(":id") && codes.split('/').nth(at) == Some(own.as_str())
            };
            route.0.eq_ignore_ascii_case(method)
                && route.1.len() == parts.len()
                && route.1.iter().zip(&parts).enumerate().all(alike)
        };
        let spelled =
            |route: &&(String, Vec<String>)| route.1.iter().filter(|part| *part != ID).count();
        let (_, route) = self.0.iter().filter(fits).max_by_key(spelled)?;
        let folded = route.iter().zip(&parts).map(|(own, part)| {
            let known = part.starts_with([':', '{']) || is_id(part);
            if own == ID && !known { ":id" } else { *part }
        });
        let folded = folded.collect::<Vec<_>>().join("/");
        (folded != path).then_some(folded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOT: &str = "https://shop.test/boot";

    fn declared(text: &str, seen: &[(&str, &str)]) -> Vec<String> {
        let seen: Vec<SeenCall> = seen
            .iter()
            .map(|(method, path)| SeenCall {
                method,
                origin: "https://shop.test",
                path,
            })
            .collect();
        let rows = declared_routes(&[(BOOT, text)], &seen).into_iter();
        let mut rows: Vec<String> = rows
            .map(|row| format!("{} {}", row.method, row.url))
            .collect();
        // An object has its keys in no order.
        rows.sort_unstable();
        rows
    }

    #[test]
    fn a_table_of_named_routes_is_read() {
        let table = r#"{"url":"https://shop.test","routes":{
            "things.show":{"uri":"api/things/{thing}","methods":["GET","HEAD"],"parameters":["thing"]},
            "things.pay":{"uri":"api/things/{thing}/pay","methods":["POST"]}}}"#;
        let all = [
            "GET https://shop.test/api/things/{id}",
            "POST https://shop.test/api/things/{id}/pay",
        ];
        assert_eq!(declared(table, &[]), all);
        // The same in a script of the page.
        let script = format!("const N={table};export{{N}};");
        assert_eq!(declared(&script, &[]), all);
    }

    #[test]
    fn a_service_description_and_links_with_a_method_are_read() {
        let description = r#"{"openapi":"3.0.0","paths":{"/teams":{"get":{},"post":{}},
            "/teams/{teamId}":{"delete":{},"parameters":[]}}}"#;
        // The calls of the pages say where its paths begin.
        assert_eq!(
            declared(description, &[("GET", "/v2/teams")]),
            [
                "DELETE https://shop.test/v2/teams/{id}",
                "GET https://shop.test/v2/teams",
                "POST https://shop.test/v2/teams"
            ]
        );
        let links = r#"{"id":4,"actions":[{"rel":"close","href":"/orders/:order/close","method":"put"}],
            "more":{"/orders/<int:order>/parts":["GET","OPTIONS"]}}"#;
        assert_eq!(
            declared(links, &[]),
            [
                "GET https://shop.test/orders/{id}/parts",
                "PUT https://shop.test/orders/{id}/close"
            ]
        );
    }

    #[test]
    fn a_declared_route_tells_an_item_from_a_word() {
        let table = r#"{"a":{"uri":"api/things/{thing}","methods":["GET"]},
            "b":{"uri":"api/things/latest","methods":["GET"]},
            "c":{"uri":"api/{kind}/{thing}/parts","methods":["GET"]},
            "d":{"uri":"api/things/{thing}/parts","methods":["GET"]}}"#;
        let templates = Templates::of(&declared_routes(&[(BOOT, table)], &[]));
        let fold = |path: &str| templates.fold("get", path);
        assert_eq!(fold("/api/things/blue").as_deref(), Some("/api/things/:id"));
        assert_eq!(
            fold("/api/things/blue/parts").as_deref(),
            Some("/api/things/:id/parts")
        );
        for whole in [
            "/api/things/latest",
            "/api/things/7",
            "/api/things",
            "/x/blue",
        ] {
            assert_eq!(fold(whole), None, "{whole}");
        }
        assert_eq!(templates.fold("POST", "/api/things/blue"), None);
    }

    #[test]
    fn what_only_looks_like_a_route_is_none() {
        for text in [
            // Lines of a log, a type of file, a method of paying and a plain text.
            r#"[{"method":"GET","path":"/login","status":200}]"#,
            r#"[{"method":"POST","path":"/login","created_at":"x"}]"#,
            r#"[{"method":"POST","path":"/login","userAgent":"x"}]"#,
            r#"{"method":"POST","accept":"application/json"}"#,
            r#"{"method":"card","path":"/pay/now"}"#,
            r#"{"type":"get","name":"a/b"}"#,
            r#"{"method":"GET","note":"no path here"}"#,
            "<!doctype html><title>x</title>",
        ] {
            assert_eq!(declared(text, &[]), [""; 0], "{text}");
        }
    }
}
