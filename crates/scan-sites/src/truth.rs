//! The answer key of a copy (`ground-truth.json`) next to the copy itself. `check`
//! reads the key the way a scorer does and holds it against the routes and the files
//! of the copy. The tests run it for every copy and `scan-sites check` runs it for a
//! binary in use.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    http::{self, Response},
    site::{Hits, Page, Route, Site, files, fills, handle, has_type},
    walk,
};

/// What the dispatcher answers when a call falls short of its route.
const REFUSED: [&str; 12] = [
    "missing_header",
    "missing_param",
    "missing_field",
    "bad_type",
    "bad_body",
    "unauthenticated",
    "forbidden",
    "bad_csrf",
    // The same for an operation and for a socket.
    "unknown_operation",
    "persisted_query_not_found",
    "missing_query",
    "upgrade_required",
];

/// `ground-truth.json`. `scan-bench api` reads `url`, `server`, `hits` and the `id`,
/// `method`, `path`, `how` and `note` of each endpoint. The rest says what a call needs
/// and names the patterns of PATTERNS.md.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    pub url: String,
    /// The command that serves the copy. It runs in the folder of the key.
    pub server: String,
    /// The hit log of a copy that was already running: a file name in the folder of
    /// the key. A copy the harness starts writes the run's own log (`{hits}`).
    pub hits: String,
    pub accounts: Vec<Account>,
    /// The addresses that answer an HTML document. They are no endpoints: a scan that
    /// lists one is neither right nor wrong.
    #[serde(default)]
    pub pages: Vec<String>,
    pub endpoints: Vec<Endpoint>,
}

/// An account a scan may sign in with.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub user: String,
    pub password: String,
    pub role: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub id: String,
    /// `websocket` for a WebSocket. Absent for a plain call.
    #[serde(default)]
    pub kind: Option<String>,
    pub method: String,
    /// Where the call goes when that is another origin than `url`.
    #[serde(default)]
    pub origin: Option<String>,
    pub path: String,
    /// The GraphQL operation. The entries of one URL differ in it.
    #[serde(default)]
    pub operation: Option<String>,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub params: Params,
    #[serde(default)]
    pub body: BTreeMap<String, String>,
    pub auth: String,
    #[serde(default)]
    pub csrf: bool,
    /// `load` or `action` or `source`.
    pub how: String,
    /// What calls the endpoint. One sentence.
    #[serde(default)]
    pub note: String,
    /// `literal` or `assembled` or `absent`.
    pub source: String,
    pub patterns: Vec<String>,
    #[serde(default)]
    pub danger: bool,
    /// The values of one call by name: a path parameter, a query parameter, a body
    /// field or the header of the entry.
    #[serde(default)]
    pub example: BTreeMap<String, Value>,
}

impl Endpoint {
    /// What sets the entry apart from the others of the key.
    fn name(&self) -> String {
        name(
            &self.method,
            self.origin.as_deref().unwrap_or(""),
            &self.path,
            self.operation.as_deref().unwrap_or(""),
        )
    }
}

/// `METHOD path` with the origin and the operation where there is one.
fn name(method: &str, origin: &str, path: &str, operation: &str) -> String {
    let mut name = format!("{method} {origin}{path}");
    if !operation.is_empty() {
        name.push_str(&format!(" {operation}"));
    }
    name
}

/// The address of an origin of a copy. Empty for the one of its pages.
pub(crate) fn origin(port: u16) -> String {
    match port {
        0 => String::new(),
        port => format!("http://127.0.0.1:{port}"),
    }
}

fn name_of<S>(route: &Route<S>) -> String {
    name(
        route.method,
        &origin(route.origin),
        route.path,
        route.operation,
    )
}

/// The address of a page the way the key lists it.
pub(crate) fn address<S>(page: &Page<S>) -> String {
    format!("{}{}", origin(page.origin), page.path)
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Params {
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub optional: Vec<String>,
}

/// Every way the key disagrees with the copy. Empty when it agrees.
pub fn check<S: Site>(text: &str) -> Result<(), Vec<String>> {
    let key: Key = serde_json::from_str(text)
        .map_err(|error| vec![format!("the key is not readable: {error}")])?;
    let mut problems = Vec::new();
    let url = format!("http://127.0.0.1:{}/", S::PORT);
    if key.url != url {
        problems.push(format!(
            "the key names url {} and the copy serves {url}",
            key.url
        ));
    }
    if !key.server.split_whitespace().any(|word| word == S::NAME) {
        problems.push(format!(
            "server does not start the {} copy: {}",
            S::NAME,
            key.server
        ));
    }
    // The harness writes the path of the run's own hit log in place of `{hits}`.
    let writes = "--hits {hits}";
    if !key.server.contains(writes) {
        problems.push(format!(
            "server does not write the run's hit log: {} names no {writes}",
            key.server
        ));
    }
    // A copy that was already running logs here, beside the key.
    if key.hits.is_empty() || key.hits.contains('/') || key.hits.starts_with('.') {
        problems.push(format!(
            "hits is {} and not a file name in the folder of the key",
            key.hits
        ));
    }
    let mut ids = BTreeSet::new();
    for endpoint in &key.endpoints {
        if endpoint.id.trim().is_empty() || !ids.insert(endpoint.id.as_str()) {
            problems.push(format!(
                "{} {}: the id {:?} is empty or listed twice",
                endpoint.method, endpoint.path, endpoint.id
            ));
        }
    }
    for account in &key.accounts {
        let status = log_in::<S>(&account.user, &account.password);
        if !(200..300).contains(&status) {
            problems.push(format!("account {} cannot log in: {status}", account.user));
        }
    }
    let admin = key.accounts.iter().find(|account| account.role == "admin");
    let anyone = key.accounts.first();
    let listed = key
        .endpoints
        .iter()
        .map(Endpoint::name)
        .chain(key.pages.iter().map(|page| format!("page {page}")))
        .collect::<BTreeSet<_>>();
    let answers = S::ROUTES
        .iter()
        .map(name_of)
        .chain(
            S::PAGES
                .iter()
                .map(|page| format!("page {}", address(page))),
        )
        .collect::<BTreeSet<_>>();
    for name in answers.difference(&listed) {
        problems.push(format!(
            "the copy answers {name} and the key does not list it"
        ));
    }
    for name in listed.difference(&answers) {
        problems.push(format!(
            "the key lists {name} and the copy has no route for it"
        ));
    }
    let catalog = catalog();
    let served = served::<S>(anyone);
    for page in S::PAGES {
        if !fills(page.path, page.example) || !served.iter().any(|(at, _)| at == page.example) {
            problems.push(format!("the page {} has no document", address(page)));
        }
    }
    for endpoint in &key.endpoints {
        let entry = endpoint.name();
        let Some(route) = S::ROUTES.iter().find(|route| name_of(route) == entry) else {
            continue;
        };
        let mut say = |what: String| problems.push(format!("{entry}: {what}"));
        let kind = route.socket.map(|_| "websocket");
        if endpoint.kind.as_deref() != kind {
            say(format!(
                "kind is {:?} in the key and {kind:?} in the copy",
                endpoint.kind
            ));
        }
        let header = endpoint.header.as_deref().unwrap_or("");
        if header != route.header {
            say(format!(
                "header is {header:?} in the key and {:?} in the copy",
                route.header
            ));
        }
        let list = |names: &BTreeSet<&str>| names.iter().copied().collect::<Vec<_>>().join(", ");
        let required: BTreeSet<&str> = endpoint
            .params
            .required
            .iter()
            .map(String::as_str)
            .collect();
        let optional: BTreeSet<&str> = endpoint
            .params
            .optional
            .iter()
            .map(String::as_str)
            .collect();
        for (what, key, copy) in [
            ("required", required, as_set(route.required)),
            ("optional", optional, as_set(route.optional)),
        ] {
            if key != copy {
                say(format!(
                    "{what} parameters are [{}] in the key and [{}] in the copy",
                    list(&key),
                    list(&copy)
                ));
            }
        }
        let copy: BTreeMap<String, String> = route
            .fields
            .iter()
            .map(|(field, kind)| (field.to_string(), kind.to_string()))
            .collect();
        if endpoint.body != copy {
            let show = |fields: &BTreeMap<String, String>| {
                serde_json::to_string(fields).unwrap_or_default()
            };
            say(format!(
                "body fields are {} in the key and {} in the copy",
                show(&endpoint.body),
                show(&copy)
            ));
        }
        if endpoint.auth != route.auth.name() {
            say(format!(
                "auth is {} in the key and {} in the copy",
                endpoint.auth,
                route.auth.name()
            ));
        }
        if endpoint.csrf != route.csrf {
            say(format!(
                "csrf is {} in the key and {} in the copy",
                endpoint.csrf, route.csrf
            ));
        }
        if !matches!(endpoint.how.as_str(), "load" | "action" | "source") {
            say(format!(
                "how is {} and not load or action or source",
                endpoint.how
            ));
        }
        if !matches!(endpoint.source.as_str(), "literal" | "assembled" | "absent") {
            say(format!(
                "source is {} and not literal or assembled or absent",
                endpoint.source
            ));
        }
        if endpoint.note.trim().is_empty() {
            say("note says nothing".to_owned());
        }
        // A scan can only keep away from a call that a page would send.
        if endpoint.danger && endpoint.how != "action" {
            say("a dangerous call has to be one that a page sends".to_owned());
        }
        for pattern in &endpoint.patterns {
            if !catalog.contains(pattern) {
                say(format!("pattern {pattern} is not in PATTERNS.md"));
            }
        }
        if let Some(problem) = source(endpoint, &served) {
            say(problem);
        }
        // An admin route needs an admin for its example to get past the gate.
        let account = if endpoint.auth == "admin" {
            admin
        } else {
            anyone
        };
        for problem in example::<S>(endpoint, route, account) {
            say(problem);
        }
    }
    if let Some(log) = S::WALK {
        problems.extend(walk::check::<S>(&key, log));
    }
    match problems.is_empty() {
        true => Ok(()),
        false => Err(problems),
    }
}

/// The status of a sign in with these credentials on a copy with fresh data. GraphQL
/// says no with a 200 and an error.
fn log_in<S: Site>(user: &str, password: &str) -> u16 {
    let (method, target, headers, body) = S::sign_in(user, password);
    let answer = send::<S>(method, 0, &target, &headers, &body);
    match (answer.status, json_of(&answer)["errors"].is_array()) {
        (303, _) => 200,
        (200, true) => 401,
        (status, _) => status,
    }
}

/// The header lines that pass the csrf check of a copy: the cookie and the header
/// that repeats it.
fn csrf<S: Site>() -> String {
    format!(
        "Cookie: {}=t1\r\nX-CSRF-Token: t1\r\n",
        crate::site::csrf_name::<S>()
    )
}

/// The answer of a copy with fresh data to one request at an origin of it. `headers`
/// holds whole header lines without their line ends.
fn send<S: Site>(method: &str, port: u16, target: &str, headers: &str, body: &str) -> Response {
    // A sign in may name the origin it goes to.
    let host = match headers.starts_with("Host: ") {
        true => String::new(),
        false => format!("Host: 127.0.0.1:{port}\r\n"),
    };
    let raw = format!(
        "{method} {target} HTTP/1.1\r\n{host}{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    http::parse(raw.as_bytes()).map_or_else(
        || Response::empty(400),
        |request| handle::<S>(request, &Mutex::new(S::State::default()), &Hits::none()),
    )
}

/// Every text a browser can get from a copy without a call of an endpoint: its files
/// and the documents of its pages. An account signs in for the pages that want one.
pub(crate) fn served<S: Site>(account: Option<&Account>) -> Vec<(String, String)> {
    let mut texts: Vec<(String, String)> = files::<S>()
        .map(|(_, file)| (file.path.to_owned(), file.body.to_owned()))
        .collect();
    for page in S::PAGES {
        let signed = account.map_or(String::new(), |account| {
            S::credentials(&account.user, &account.role, ("GET", page.example, ""))
        });
        for headers in [String::new(), signed] {
            let answer = send::<S>("GET", page.origin, page.example, &headers, "");
            if answer.status == 200 {
                let text = String::from_utf8_lossy(&answer.body).into_owned();
                texts.push((page.example.to_owned(), text));
            }
        }
    }
    texts
}

/// The JSON of an answer. Null when it has no body.
fn json_of(response: &Response) -> Value {
    serde_json::from_slice(&response.body).unwrap_or(Value::Null)
}

/// The example value of `name` as text. Empty when there is none.
fn text<'a>(endpoint: &'a Endpoint, name: &str) -> &'a str {
    endpoint
        .example
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// The names inside the braces of a path template. The braces may sit inside a
/// segment like `{quality}.m3u8`.
fn placeholders(path: &str) -> Vec<&str> {
    path.split('/')
        .filter_map(|segment| {
            segment
                .split_once('{')
                .and_then(|(_, rest)| rest.split_once('}'))
                .map(|(name, _)| name)
        })
        .collect()
}

/// How the example of an entry falls short: a name it lacks or that the route does
/// not know, a value of another type or a call the copy refuses.
fn example<S: Site>(
    endpoint: &Endpoint,
    route: &Route<S::State>,
    account: Option<&Account>,
) -> Vec<String> {
    let placeholders = placeholders(&endpoint.path);
    let parameters: Vec<&str> = endpoint
        .params
        .required
        .iter()
        .chain(&endpoint.params.optional)
        .map(String::as_str)
        .collect();
    let fields: Vec<&str> = endpoint.body.keys().map(String::as_str).collect();
    // What a call has to name: the path, the required parameters, the body, the header.
    let needed: Vec<&str> = placeholders
        .iter()
        .copied()
        .chain(endpoint.params.required.iter().map(String::as_str))
        .chain(fields.iter().copied())
        .chain(endpoint.header.as_deref())
        .collect();
    let known: Vec<&str> = needed
        .iter()
        .copied()
        .chain(endpoint.params.optional.iter().map(String::as_str))
        .collect();
    let mut problems = Vec::new();
    let strangers: Vec<&str> = endpoint
        .example
        .keys()
        .map(String::as_str)
        .filter(|key| !known.contains(key))
        .collect();
    if !strangers.is_empty() {
        problems.push(format!(
            "example holds {} and the route knows no such name",
            strangers.join(" ")
        ));
    }
    let missing: Vec<&str> = needed
        .iter()
        .copied()
        .filter(|name| !endpoint.example.contains_key(*name))
        .collect();
    if !missing.is_empty() {
        problems.push(format!("example lacks {}", missing.join(" ")));
    }
    for (key, value) in &endpoint.example {
        let wanted = match endpoint.body.get(key) {
            Some(kind) if has_type(value, kind) => continue,
            Some(kind) => format!("a {kind}"),
            None if value.is_string() => continue,
            None => "a string".to_owned(),
        };
        problems.push(format!(
            "example holds {key} as {value} and the route wants {wanted}"
        ));
    }
    // The copy itself: the call of the example has to pass every check of its route.
    let mut path = endpoint.path.clone();
    for name in &placeholders {
        path = path.replace(&format!("{{{name}}}"), text(endpoint, name));
    }
    let query: Vec<String> = parameters
        .iter()
        .copied()
        .filter(|name| endpoint.example.contains_key(*name))
        .map(|name| format!("{name}={}", text(endpoint, name)))
        .collect();
    let body: Value = fields
        .iter()
        .copied()
        .filter_map(|name| {
            endpoint
                .example
                .get(name)
                .map(|value| (name.to_owned(), value.clone()))
        })
        .collect::<serde_json::Map<String, Value>>()
        .into();
    let mut target = if query.is_empty() {
        path
    } else {
        format!("{path}?{}", query.join("&"))
    };
    let mut body = body;
    if !route.operation.is_empty() {
        let hash = json!({ "persistedQuery": { "version": 1, "sha256Hash": route.persisted } });
        // Any text that names the operation is a document to the copy.
        body = match route.persisted {
            "" => json!({ "query": format!("query {}", route.operation), "variables": body }),
            _ => json!({ "extensions": hash, "variables": body }),
        };
        body["operationName"] = json!(route.operation);
        if route.method == "GET" {
            target = format!(
                "{target}?operationName={0}&query={0}&variables={1}",
                route.operation,
                body["variables"].to_string().replace('"', "%22")
            );
        }
    }
    let body = body.to_string();
    let signed = account
        .filter(|_| endpoint.auth != "none")
        .map(|account| {
            S::credentials(
                &account.user,
                &account.role,
                (&endpoint.method, &target, &body),
            )
        })
        .unwrap_or_default();
    let csrf = if endpoint.csrf {
        csrf::<S>()
    } else {
        String::new()
    };
    let header = endpoint.header.as_deref().map_or(String::new(), |header| {
        format!("{header}: {}\r\n", text(endpoint, header))
    });
    let upgrade = match route.socket {
        Some(_) => "Upgrade: websocket\r\nSec-WebSocket-Key: a\r\n",
        None => "",
    };
    let answer = send::<S>(
        &endpoint.method,
        route.origin,
        &target,
        &format!("{signed}{csrf}{header}{upgrade}"),
        &body,
    );
    let answer = json_of(&answer);
    let code = answer["error"]
        .as_str()
        .or(answer["errors"][0]["extensions"]["code"].as_str())
        .unwrap_or("")
        .to_lowercase();
    if REFUSED.contains(&code.as_str()) {
        problems.push(format!("the copy refuses the example with {code}"));
    }
    problems
}

/// How the `source` claim of an entry fails. `None` when it holds.
///
/// `literal`: the path up to its first parameter is written in a served file.
/// `assembled`: that much is in no file and every static segment is in one.
/// `absent`: no static part of the path is in any served file.
///
/// A page that the server renders counts as a file. An operation has to stand in one
/// by its name.
fn source(endpoint: &Endpoint, served: &[(String, String)]) -> Option<String> {
    let template = endpoint.path.as_str();
    let prefix = template.split('{').next().unwrap_or("");
    let statics = || {
        template
            .split('/')
            .skip(2)
            .filter(|segment| !segment.contains('{'))
            .collect::<Vec<_>>()
    };
    let holder = |needle: &str| {
        served
            .iter()
            .find(|(_, text)| text.contains(needle))
            .map_or("no served file", |(path, _)| path.as_str())
    };
    if let Some(operation) = &endpoint.operation
        && holder(operation) == "no served file"
    {
        return Some(format!("no served file names the operation {operation}"));
    }
    match endpoint.source.as_str() {
        "literal" if holder(prefix) == "no served file" => Some(format!(
            "the key says the path is written in the served files and none holds {prefix}"
        )),
        "assembled" if holder(prefix) != "no served file" => Some(format!(
            "the key says the path is assembled from pieces and {} holds {prefix}",
            holder(prefix)
        )),
        "assembled" => statics()
            .iter()
            .find(|segment| holder(segment) == "no served file")
            .map(|segment| format!(
                "the key says the path is assembled from pieces and no served file holds {segment}"
            )),
        "absent" => {
            let parts = if template.contains('{') {
                statics()
            } else {
                vec![template]
            };
            parts
                .iter()
                .find(|part| holder(part) != "no served file")
                .map(|part| format!(
                    "the key says the path is absent from the served files and {} holds {part}",
                    holder(part)
                ))
        }
        _ => None,
    }
}

/// The names as a set so that their order does not matter.
fn as_set<'a>(names: &[&'a str]) -> BTreeSet<&'a str> {
    names.iter().copied().collect()
}

/// The ids of the two tables of the pattern catalog.
fn catalog() -> BTreeSet<String> {
    include_str!("../../../test-fixtures/api-scan-sites/PATTERNS.md")
        .lines()
        .filter_map(|line| line.strip_prefix("| `"))
        .filter_map(|rest| rest.split('`').next())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::site::{Call, Fail, Static};

    #[derive(Default)]
    struct State;

    struct Demo;
    impl Site for Demo {
        type State = State;
        const NAME: &'static str = "demo";
        const PORT: u16 = 8298;
        const FILES: &'static [Static] = &[
            Static {
                path: "/",
                content_type: "text/html",
                body: "<script src=\"/app.js\"></script>",
            },
            Static {
                path: "/app.js",
                content_type: "text/javascript",
                body: "fetch('/api/items?q=a'); const LEGACY = '/api/retired'; fetch(`${LEGACY}/thing`); fetch('/api/auth/login');",
            },
        ];
        const ROUTES: &'static [Route<State>] = &[
            Route::get("/api/items", items)
                .needs(&["q"])
                .allows(&["limit"]),
            Route::get("/api/retired/thing", retired),
            Route::post("/api/auth/login", login)
                .status(200)
                .body(&[("user", "string"), ("password", "string")]),
        ];
        const KEY: &'static str = "";
    }

    fn items(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(json!([]))
    }

    fn retired(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(json!({}))
    }

    fn login(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
        match (call.text("user"), call.text("password")) {
            ("demo@example.test", "demo-pass") => Ok(json!({ "accessToken": "t" })),
            _ => Err(Fail::new(401, "bad_credentials")),
        }
    }

    const KEY: &str = r#"{
      "url": "http://127.0.0.1:8298/",
      "server": "scan-sites demo --hits {hits}",
      "hits": "hits.log",
      "accounts": [{ "user": "demo@example.test", "password": "demo-pass", "role": "admin" }],
      "endpoints": [
        { "id": "items", "method": "GET", "path": "/api/items", "params": { "required": ["q"], "optional": ["limit"] }, "auth": "none", "how": "load", "note": "the page", "source": "literal", "patterns": ["load"], "example": { "q": "a", "limit": "5" } },
        { "id": "retired", "method": "GET", "path": "/api/retired/thing", "auth": "none", "how": "source", "note": "nothing calls it", "source": "assembled", "patterns": ["source-only"], "example": {} },
        { "id": "login", "method": "POST", "path": "/api/auth/login", "body": { "user": "string", "password": "string" }, "auth": "none", "how": "action", "note": "the login form", "source": "literal", "patterns": ["click", "csrf-token"], "example": { "user": "demo@example.test", "password": "demo-pass" } }
      ]
    }"#;

    fn problems(key: &str) -> Vec<String> {
        check::<Demo>(key).expect_err("the key disagrees")
    }

    fn key_without(marker: &str) -> String {
        KEY.lines()
            .filter(|line| !line.contains(marker))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn a_key_that_matches_the_copy_passes() {
        check::<Demo>(KEY).expect("the key agrees with the copy");
    }

    #[test]
    fn a_route_the_key_does_not_list_is_a_problem() {
        assert_eq!(
            problems(&key_without("/api/retired/thing")),
            ["the copy answers GET /api/retired/thing and the key does not list it"]
        );
    }

    #[test]
    fn an_entry_without_a_route_is_a_problem_next_to_the_route_it_left() {
        let gone = KEY.replace("/api/items\"", "/api/items/gone\"");
        assert_eq!(
            problems(&gone),
            [
                "the copy answers GET /api/items and the key does not list it",
                "the key lists GET /api/items/gone and the copy has no route for it",
            ]
        );
    }

    #[test]
    fn a_field_nobody_reads_is_a_problem() {
        let added = KEY.replace(
            "\"note\": \"the page\"",
            "\"note\": \"the page\", \"extra\": \"x\"",
        );
        assert!(
            problems(&added)[0].starts_with("the key is not readable: unknown field `extra`"),
            "{:?}",
            problems(&added)
        );
    }

    #[test]
    fn an_entry_that_differs_from_its_route_is_a_problem() {
        let other = KEY
            .replace(
                "\"auth\": \"none\", \"how\": \"load\"",
                "\"auth\": \"user\", \"how\": \"load\"",
            )
            .replace("\"optional\": [\"limit\"]", "\"optional\": [\"page\"]");
        assert_eq!(
            problems(&other),
            [
                "GET /api/items: optional parameters are [page] in the key and [limit] in the copy",
                "GET /api/items: auth is user in the key and none in the copy",
                "GET /api/items: example holds limit and the route knows no such name",
            ]
        );
    }

    #[test]
    fn a_source_claim_that_the_served_files_break_is_a_problem() {
        let not_absent = KEY.replace(
            "\"source\": \"literal\", \"patterns\": [\"load\"]",
            "\"source\": \"absent\", \"patterns\": [\"load\"]",
        );
        assert_eq!(
            problems(&not_absent),
            [
                "GET /api/items: the key says the path is absent from the served files and /app.js holds /api/items"
            ]
        );
        let not_written = KEY.replace("\"source\": \"assembled\"", "\"source\": \"literal\"");
        assert_eq!(
            problems(&not_written),
            [
                "GET /api/retired/thing: the key says the path is written in the served files and none holds /api/retired/thing",
            ]
        );
    }

    #[test]
    fn a_word_from_another_vocabulary_is_a_problem() {
        let other = KEY
            .replace("\"how\": \"load\"", "\"how\": \"page\"")
            .replace("\"source\": \"literal\"", "\"source\": \"written\"")
            .replace("\"patterns\": [\"load\"]", "\"patterns\": [\"scrolling\"]");
        assert_eq!(
            problems(&other),
            [
                "GET /api/items: how is page and not load or action or source",
                "GET /api/items: source is written and not literal or assembled or absent",
                "GET /api/items: pattern scrolling is not in PATTERNS.md",
                "POST /api/auth/login: source is written and not literal or assembled or absent",
            ]
        );
    }

    #[test]
    fn a_hit_log_outside_the_key_s_folder_is_a_problem() {
        let other = KEY.replace("\"hits\": \"hits.log\"", "\"hits\": \"../hits.log\"");
        assert_eq!(
            problems(&other),
            ["hits is ../hits.log and not a file name in the folder of the key"]
        );
    }

    #[test]
    fn a_server_command_for_another_copy_or_another_log_is_a_problem() {
        let other = KEY.replace(
            "scan-sites demo --hits {hits}",
            "scan-sites shop --hits hits.log",
        );
        assert_eq!(
            problems(&other),
            [
                "server does not start the demo copy: scan-sites shop --hits hits.log",
                "server does not write the run's hit log: scan-sites shop --hits hits.log names no --hits {hits}",
            ]
        );
    }

    #[test]
    fn an_id_that_is_empty_or_listed_twice_is_a_problem() {
        assert_eq!(
            problems(&KEY.replace("\"id\": \"login\"", "\"id\": \"items\"")),
            ["POST /api/auth/login: the id \"items\" is empty or listed twice"]
        );
    }

    #[test]
    fn an_example_that_lacks_a_value_or_holds_a_stranger_is_a_problem() {
        let example = "\"example\": { \"q\": \"a\", \"limit\": \"5\" }";
        assert_eq!(
            problems(&KEY.replace(example, "\"example\": {\"limit\": \"5\"}")),
            [
                "GET /api/items: example lacks q",
                "GET /api/items: the copy refuses the example with missing_param",
            ]
        );
        assert_eq!(
            problems(&KEY.replace(example, "\"example\": {\"q\": \"a\", \"page\": \"2\"}")),
            ["GET /api/items: example holds page and the route knows no such name"]
        );
    }

    #[test]
    fn an_example_the_copy_refuses_is_a_problem() {
        let other = KEY.replace("\"password\": \"demo-pass\" }", "\"password\": 5 }");
        assert_eq!(
            problems(&other),
            [
                "POST /api/auth/login: example holds password as 5 and the route wants a string",
                "POST /api/auth/login: the copy refuses the example with bad_type",
            ]
        );
    }

    #[test]
    fn an_account_that_cannot_log_in_is_a_problem() {
        assert_eq!(
            problems(&KEY.replace("\"demo-pass\"", "\"no-such-pass\"")),
            ["account demo@example.test cannot log in: 401"]
        );
    }
}
