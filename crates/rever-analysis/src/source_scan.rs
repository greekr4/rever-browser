//! The static pass of an API scan: what a page's scripts name without running them.
//! Endpoint calls with their method, URL constants, WebSocket URLs and query
//! parameters that only a comment mentions. Deterministic: plain patterns over the
//! captured script bodies, no model.
//!
//! shortcut: a light lexer, not a JavaScript parser. A regex literal holding a quote
//! or `//` can throw the comment marks off for the rest of its line, and a call whose
//! URL is built by anything but `CONST + 'literal'` is not resolved. Use a real parser
//! (oxc, swc) if minified bundles need more.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::{Captures, Regex};

/// One endpoint a script calls or describes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceEndpoint {
    /// Upper case, e.g. `POST`.
    pub method: String,
    /// As the script names it, with a known constant prefix resolved, e.g.
    /// `/api/login` or `http://127.0.0.1:8120/api/v1/settings`.
    pub url: String,
    /// The URL of the script that names it.
    pub script: String,
    /// 1-based line in that script.
    pub line: usize,
    /// Every mention is inside a comment: code that was commented out.
    pub commented: bool,
    /// The scan saw this call in traffic. Set by the caller, which holds the traffic.
    pub seen: bool,
}

/// A `const`, `let` or `var` that holds a URL or a path, e.g. `API_BASE`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceConstant {
    pub name: String,
    pub value: String,
    pub script: String,
    pub line: usize,
}

/// A `ws://` or `wss://` URL written in a script.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceSocket {
    pub url: String,
    pub script: String,
    pub line: usize,
    pub commented: bool,
}

/// A query parameter that only a comment names, e.g. `?debug=1`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommentParam {
    /// `name=value` as the comment writes it.
    pub param: String,
    /// The last path the comment names before the parameter.
    pub path: Option<String>,
    pub script: String,
    pub line: usize,
}

/// A credential found in a script, a body or a request header. Masked: the value
/// itself is never held here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceSecret {
    pub kind: String,
    /// Where it was found, e.g. `/static/api.js response-body`.
    pub location: String,
    pub masked: String,
}

/// Everything the static pass found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceFindings {
    pub endpoints: Vec<SourceEndpoint>,
    pub constants: Vec<SourceConstant>,
    pub sockets: Vec<SourceSocket>,
    pub comment_params: Vec<CommentParam>,
    pub secrets: Vec<SourceSecret>,
}

impl SourceFindings {
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
            && self.constants.is_empty()
            && self.sockets.is_empty()
            && self.comment_params.is_empty()
            && self.secrets.is_empty()
    }
}

/// A string literal in any of the three quotes, quotes included.
const LIT: &str = r#"'[^'\n]*'|"[^"\n]*"|`[^`]*`"#;
const IDENT: &str = r"[A-Za-z_$][\w$]*";
const VERBS: &str = "GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS";

/// A call's first argument: a literal, or a name with an optional `+ 'literal'`.
fn arg() -> String {
    format!(r"(?:(?P<lit>{LIT})|(?P<id>{IDENT}(?:\.{IDENT})*)(?:\s*\+\s*(?P<tail>{LIT}))?)")
}

fn re(source: &str) -> Regex {
    Regex::new(source).expect("the patterns are constants")
}

struct Patterns {
    /// `http.post('/api/login'`: the method is the name.
    verb_call: Regex,
    fetch: Regex,
    /// `xhr.open('GET', '/api/products')`.
    xhr: Regex,
    /// `{ method: 'GET', path: '/api/v1/orders' }`, either order.
    descriptor: Regex,
    descriptor_rev: Regex,
    constant: Regex,
    socket: Regex,
    method_option: Regex,
    comment_param: Regex,
    comment_path: Regex,
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| Patterns {
    verb_call: re(&format!(
        r"\.(?P<verb>get|post|put|patch|delete|head)\(\s*{}",
        arg()
    )),
    fetch: re(&format!(r"\bfetch\(\s*{}", arg())),
    xhr: re(&format!(
        r#"\.open\(\s*['"](?P<verb>(?i:{VERBS}))['"]\s*,\s*{}"#,
        arg()
    )),
    descriptor: re(&format!(
        r#"\bmethod\s*:\s*['"](?P<verb>(?i:{VERBS}))['"]\s*,\s*(?:path|url|endpoint|uri)\s*:\s*(?P<lit>{LIT})"#
    )),
    descriptor_rev: re(&format!(
        r#"\b(?:path|url|endpoint|uri)\s*:\s*(?P<lit>{LIT})\s*,\s*method\s*:\s*['"](?P<verb>(?i:{VERBS}))['"]"#
    )),
    constant: re(&format!(
        r"\b(?:const|let|var)\s+(?P<name>{IDENT})\s*=\s*(?P<lit>{LIT})"
    )),
    socket: re(r#"['"`](?P<url>wss?://[^'"`\s]+)['"`]"#),
    method_option: re(&format!(r#"\bmethod\s*:\s*['"](?P<verb>(?i:{VERBS}))['"]"#)),
    comment_param: re(r"[?&](?P<name>[A-Za-z_][\w-]*)=(?P<value>[\w.-]*)"),
    comment_path: re(r"/[A-Za-z0-9_][\w./-]*"),
});

/// One captured script: its URL and its text.
struct Source<'a> {
    url: &'a str,
    body: &'a str,
    /// Per byte of `body`: inside a comment.
    comment: Vec<bool>,
    /// The offset of every `\n` of `body`, so a line costs a search, not a count.
    newlines: Vec<usize>,
}

impl Source<'_> {
    fn line(&self, at: usize) -> usize {
        self.newlines.partition_point(|&n| n < at) + 1
    }

    fn commented(&self, at: usize) -> bool {
        self.comment.get(at).copied().unwrap_or(false)
    }

    /// The text outside comments, comments blanked.
    fn code(&self) -> String {
        self.body
            .char_indices()
            .map(|(at, c)| if self.commented(at) { ' ' } else { c })
            .collect()
    }
}

/// Marks the bytes inside `//` and `/* */` comments, skipping string literals.
fn comment_mask(src: &str) -> Vec<bool> {
    let b = src.as_bytes();
    let mut mask = vec![false; b.len()];
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            quote @ (b'\'' | b'"' | b'`') => {
                i += 1;
                while i < b.len() && b[i] != quote {
                    if b[i] == b'\\' {
                        i += 1;
                    } else if b[i] == b'\n' && quote != b'`' {
                        // An unclosed quote ends at the line, as JavaScript would fail it.
                        break;
                    }
                    i += 1;
                }
                i += 1;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    mask[i] = true;
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let end = src[i + 2..].find("*/").map_or(b.len(), |e| i + 2 + e + 2);
                mask[i..end].fill(true);
                i = end;
            }
            _ => i += 1,
        }
    }
    mask
}

fn unquote(lit: &str) -> &str {
    lit.get(1..lit.len().saturating_sub(1)).unwrap_or_default()
}

/// A literal or `NAME + 'literal'` with `NAME` a known constant.
fn resolve(caps: &Captures, constants: &HashMap<String, String>) -> Option<String> {
    if let Some(lit) = caps.name("lit") {
        return Some(unquote(lit.as_str()).to_owned());
    }
    let base = constants.get(caps.name("id")?.as_str())?;
    let tail = caps.name("tail").map_or("", |t| unquote(t.as_str()));
    Some(format!("{base}{tail}"))
}

/// A path from the site's root or an http URL. `//cdn` and plain words are not.
fn is_endpoint(url: &str) -> bool {
    (url.starts_with('/') && !url.starts_with("//"))
        || url.starts_with("http://")
        || url.starts_with("https://")
}

fn is_url_value(value: &str) -> bool {
    is_endpoint(value) || value.starts_with("ws://") || value.starts_with("wss://")
}

/// The static pass over `scripts`, each `(url, body)`. Secrets are left to the
/// caller, which also sees request headers.
pub fn scan_sources(scripts: &[(&str, &str)]) -> SourceFindings {
    let p = &*PATTERNS;
    let sources: Vec<Source> = scripts
        .iter()
        .map(|&(url, body)| Source {
            url,
            body,
            comment: comment_mask(body),
            newlines: body.match_indices('\n').map(|(at, _)| at).collect(),
        })
        .collect();
    let mut found = SourceFindings::default();

    // Constants first: a call in one script can use a constant of another.
    let mut constants = HashMap::new();
    let mut named = HashSet::new();
    for src in &sources {
        for caps in p.constant.captures_iter(src.body) {
            let whole = caps.get(0).expect("group 0");
            let value = unquote(&caps["lit"]);
            // A script fetched twice names its constants twice.
            if src.commented(whole.start())
                || !is_url_value(value)
                || !named.insert((caps["name"].to_owned(), value.to_owned()))
            {
                continue;
            }
            constants
                .entry(caps["name"].to_owned())
                .or_insert_with(|| value.to_owned());
            found.constants.push(SourceConstant {
                name: caps["name"].to_owned(),
                value: value.to_owned(),
                script: src.url.to_owned(),
                line: src.line(whole.start()),
            });
        }
    }

    let mut endpoints: Vec<SourceEndpoint> = Vec::new();
    let mut index: HashMap<(String, String), usize> = HashMap::new();
    let mut add = |src: &Source, at: usize, verb: &str, url: Option<String>| {
        let Some(url) = url.filter(|url| is_endpoint(url)) else {
            return;
        };
        let method = verb.to_ascii_uppercase();
        let commented = src.commented(at);
        match index.get(&(method.clone(), url.clone())) {
            // One mention in code is enough to call it live code.
            Some(&known) => endpoints[known].commented &= commented,
            None => {
                index.insert((method.clone(), url.clone()), endpoints.len());
                endpoints.push(SourceEndpoint {
                    method,
                    url,
                    script: src.url.to_owned(),
                    line: src.line(at),
                    commented,
                    seen: false,
                });
            }
        }
    };
    for src in &sources {
        for caps in p.verb_call.captures_iter(src.body) {
            let at = caps.get(0).expect("group 0").start();
            add(src, at, &caps["verb"], resolve(&caps, &constants));
        }
        for caps in p.xhr.captures_iter(src.body) {
            let at = caps.get(0).expect("group 0").start();
            add(src, at, &caps["verb"], resolve(&caps, &constants));
        }
        for caps in p.fetch.captures_iter(src.body) {
            let whole = caps.get(0).expect("group 0");
            // shortcut: the method is read from the next 300 bytes up to the next
            // fetch, not from the options object itself.
            let rest = &src.body[whole.end()..];
            let mut window = rest.len().min(300);
            while !rest.is_char_boundary(window) {
                window -= 1;
            }
            let window = &rest[..rest[..window].find("fetch(").unwrap_or(window)];
            let verb = p
                .method_option
                .captures(window)
                .map_or_else(|| "GET".to_owned(), |m| m["verb"].to_owned());
            add(src, whole.start(), &verb, resolve(&caps, &constants));
        }
        for pattern in [&p.descriptor, &p.descriptor_rev] {
            for caps in pattern.captures_iter(src.body) {
                let at = caps.get(0).expect("group 0").start();
                add(src, at, &caps["verb"], resolve(&caps, &constants));
            }
        }
    }
    found.endpoints = endpoints;

    let mut sockets = HashSet::new();
    for src in &sources {
        for caps in p.socket.captures_iter(src.body) {
            let at = caps.get(0).expect("group 0").start();
            let url = caps["url"].to_owned();
            if sockets.insert(url.clone()) {
                found.sockets.push(SourceSocket {
                    url,
                    script: src.url.to_owned(),
                    line: src.line(at),
                    commented: src.commented(at),
                });
            }
        }
    }

    found.comment_params = comment_params(&sources);
    found
}

/// Query parameters a comment names that no code names (`name=` nowhere outside a
/// comment), each with the last path the comment names before it.
fn comment_params(sources: &[Source]) -> Vec<CommentParam> {
    let p = &*PATTERNS;
    let code: String = sources.iter().map(Source::code).collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for src in sources {
        for (start, text) in comment_spans(src) {
            for caps in p.comment_param.captures_iter(text) {
                let name = &caps["name"];
                if code.contains(&format!("{name}=")) || !seen.insert(name.to_owned()) {
                    continue;
                }
                let at = caps.get(0).expect("group 0").start();
                let path = p
                    .comment_path
                    .find_iter(&text[..at])
                    .last()
                    .map(|m| m.as_str().to_owned());
                out.push(CommentParam {
                    param: format!("{name}={}", &caps["value"]),
                    path,
                    script: src.url.to_owned(),
                    line: src.line(start + at),
                });
            }
        }
    }
    out
}

/// Each run of comment bytes with its start offset.
fn comment_spans<'a>(src: &'a Source) -> Vec<(usize, &'a str)> {
    let mut spans = Vec::new();
    let mut start = None;
    for at in 0..=src.body.len() {
        match (start, src.commented(at)) {
            (None, true) => start = Some(at),
            (Some(from), false) => {
                spans.push((from, &src.body[from..at]));
                start = None;
            }
            _ => {}
        }
    }
    spans
}

/// The inline `<script>` blocks of an HTML document: no `src`, not empty, and
/// JavaScript (no `type`, a JavaScript type or `module`; JSON and templates are not).
/// Each with the 1-based line of the document its text starts on.
pub fn inline_scripts(html: &str) -> Vec<(usize, &str)> {
    static SCRIPT: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?is)<script\b(?P<attrs>[^>]*)>(?P<body>.*?)</script\s*>"));
    static SRC: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bsrc\s*="));
    static TYPE: LazyLock<Regex> =
        LazyLock::new(|| re(r#"(?i)\btype\s*=\s*["']?(?P<type>[^"'\s>]*)"#));
    let javascript = |attrs: &str| {
        TYPE.captures(attrs).is_none_or(|caps| {
            let kind = caps["type"].to_ascii_lowercase();
            kind.is_empty()
                || kind == "module"
                || kind.ends_with("javascript")
                || kind.ends_with("ecmascript")
        })
    };
    SCRIPT
        .captures_iter(html)
        .filter(|caps| !SRC.is_match(&caps["attrs"]) && javascript(&caps["attrs"]))
        .filter_map(|caps| {
            let body = caps.name("body")?;
            (!body.as_str().trim().is_empty()).then(|| {
                let line = html[..body.start()].matches('\n').count() + 1;
                (line, body.as_str())
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INLINE: &str = "
  // Internal: /api/users also takes ?debug=1 for internal fields.
  fetch('/api/users', { headers: { 'X-Api-Key': API_KEY } })
    .then((r) => r.json());
  document.getElementById('login').addEventListener('submit', (event) => {
    const form = new FormData(event.target);
    http.post('/api/login', { email: form.get('email') });
  });
";

    const API_JS: &str = "
const API_BASE = 'http://127.0.0.1:8120/api/v1';
const http = {
  request(method, url, body) { return fetch(url, { method }); },
  get(url) { return this.request('GET', url); },
};
const ENDPOINTS = {
  orders: { method: 'GET', path: '/api/v1/orders' },
  invoices: { method: 'POST', path: '/api/v1/invoices' },
};
// GET /api/products?category=all
function loadProducts() { xhr.open('GET', '/api/products?category=all'); }
function loadSettings() { return http.get(API_BASE + '/settings'); }
function saveProfile(p) { return http.put('/api/profile', p); }
function signOut() { return http.delete('/api/sessions/current'); }
const GRAPHQL_URL = '/graphql';
function loadViewer() { return http.post(GRAPHQL_URL, { query: '{ viewer { id } }' }); }
const LIVE_WS_URL = 'ws://127.0.0.1:8120/ws/live';
// http.post('/api/admin/export', { format: 'csv' });
fetch('/api/items', { method: 'DELETE' });
";

    fn scan() -> SourceFindings {
        // api.js twice: a page can fetch a script more than once.
        scan_sources(&[
            ("/#inline-script-2", INLINE),
            ("/static/api.js", API_JS),
            ("/static/api.js", API_JS),
        ])
    }

    fn calls(found: &SourceFindings) -> Vec<(String, String, bool)> {
        found
            .endpoints
            .iter()
            .map(|e| (e.method.clone(), e.url.clone(), e.commented))
            .collect()
    }

    #[test]
    fn finds_every_call_form_with_its_method() {
        let found = calls(&scan());
        let expect = |method: &str, url: &str, commented: bool| {
            assert!(
                found.contains(&(method.to_owned(), url.to_owned(), commented)),
                "{method} {url} missing from {found:?}"
            );
        };
        expect("GET", "/api/users", false);
        expect("POST", "/api/login", false);
        expect("GET", "/api/v1/orders", false);
        expect("POST", "/api/v1/invoices", false);
        expect("GET", "/api/products?category=all", false);
        expect("GET", "http://127.0.0.1:8120/api/v1/settings", false);
        expect("PUT", "/api/profile", false);
        expect("DELETE", "/api/sessions/current", false);
        expect("POST", "/graphql", false);
        expect("DELETE", "/api/items", false);
        expect("POST", "/api/admin/export", true);
    }

    #[test]
    fn skips_calls_that_are_not_endpoints() {
        let found = calls(&scan());
        // `form.get('email')` and the client's own `fetch(url, …)`.
        assert!(
            found
                .iter()
                .all(|(_, url, _)| url.starts_with('/') || url.starts_with("http"))
        );
        assert_eq!(found.len(), 11, "{found:?}");
    }

    #[test]
    fn lists_url_constants_only() {
        let found = scan();
        let names: Vec<&str> = found.constants.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["API_BASE", "GRAPHQL_URL", "LIVE_WS_URL"]);
        assert_eq!(found.constants[0].line, 2);
    }

    #[test]
    fn finds_websocket_urls() {
        let sockets = scan().sockets;
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].url, "ws://127.0.0.1:8120/ws/live");
    }

    #[test]
    fn reports_a_query_parameter_only_a_comment_names() {
        let params = scan().comment_params;
        // `category=` is in code too, so only `debug=1` is comment-only.
        assert_eq!(params.len(), 1, "{params:?}");
        assert_eq!(params[0].param, "debug=1");
        assert_eq!(params[0].path.as_deref(), Some("/api/users"));
        assert_eq!(params[0].line, 2);
    }

    #[test]
    fn a_url_inside_a_string_is_not_a_comment() {
        let mask = comment_mask("a('http://x/y'); // c");
        assert!(!mask[5]);
        assert!(mask[17]);
    }

    #[test]
    fn inline_scripts_skip_external_and_empty_blocks() {
        let html = "<html>\n<script>\nconst A = 1;\n</script>\n<script src=\"/a.js\"></script>\n<SCRIPT type=\"module\">x()</SCRIPT>\n<script> </script>";
        let found = inline_scripts(html);
        assert_eq!(found, [(2, "\nconst A = 1;\n"), (6, "x()")]);
    }

    #[test]
    fn inline_scripts_skip_json_and_templates() {
        let html = "<script type=\"application/ld+json\">{\"a\":1}</script>\n\
                    <script type='application/json' id=__NEXT_DATA__>{}</script>\n\
                    <script type=\"text/template\"><b></b></script>\n\
                    <script type=\"text/javascript\">y()</script>";
        assert_eq!(inline_scripts(html), [(4, "y()")]);
    }
}
