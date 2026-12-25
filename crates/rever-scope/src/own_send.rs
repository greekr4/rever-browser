//! What the tools of a Red Team scan may send to a host the user proved is theirs.
//!
//! The request hook judges what a page sends ([`page_hold_reason`]). A replay, a raw socket
//! and the checks do not pass it, so each of them asks here before anything goes out, and
//! the same rule answers. Off a proven host, and without a Red Team scan, everything passes.

use std::borrow::Cow;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::fence::{
    self, FenceReason, Sender, is_loopback_host, is_verified_owned_host, judges_tools,
    operation_beyond_a_yes,
};
use crate::ip_guard;
use crate::scope::{same_site, scope_block_for_url, site_block, socket_block};
use crate::scope_rules::get_rules;

/// How every sentence of this module starts.
pub const NOT_SENT: &str = "Not sent, because";
/// The most held requests [`held_since`] names.
const HELD_LINES: usize = 3;
/// The longest address it shows.
const URL_CHARS: usize = 200;

/// The headers that make a server act on another method than the one of the request line.
const METHOD_OVERRIDES: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

// The fields of a body that name what the call does where no `jsonrpc` says so: JSON-RPC
// 1.0, a home-made RPC, WordPress (`action=`) and the method a Rails form means.
const OPERATION_FIELDS: [&str; 3] = ["method", "action", "_method"];

// One of them in a multipart form, and its value.
static OPERATION_PART: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)[;\s]name="?(?:method|action|_method)"?(?:;[^\r\n]*|[ \t]*)(?:\r?\n[^\r\n]+)*\r?\n\r?\n\s*([^\r\n]*)"#,
    )
    .expect("built-in pattern compiles")
});

// A request line at the start of any line: a smuggled request is one inside the body of
// another. HTTP/2 frames cannot be read here, so its preface is no request line.
static REQUEST_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \t]+(\S[^\r\n]*?)[ \t]+HTTP/1\.[0-9]")
        .expect("built-in pattern compiles")
});

// A string, a comment, a spread, a word or a sign of a GraphQL text.
static GRAPHQL_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#""""(?:\\"""|(?s:.))*?"""|"(?:\\.|[^"\\\r\n])*"|#[^\r\n]*|\.\.\.|[A-Za-z0-9_]+|\S"#,
    )
    .expect("built-in pattern compiles")
});

/// The method the header `name: value` asks a server to act on instead of the one of the
/// request line.
fn asked_method<'a>(name: &str, value: &'a str) -> Option<&'a str> {
    // Two headers of one name arrive as a list: the one that deletes counts.
    let mut named = value.split(',').map(str::trim);
    let first = named.next().unwrap_or_default();
    let value = named.find(|value| deletes(value)).unwrap_or(first);
    let is_one = |known: &[&str], text: &str| known.iter().any(|k| k.eq_ignore_ascii_case(text));
    let writes = is_one(&["POST", "PUT", "PATCH", "DELETE"], value);
    (writes && is_one(&METHOD_OVERRIDES, name)).then_some(value)
}

fn deletes(method: &str) -> bool {
    method.eq_ignore_ascii_case("DELETE")
}

/// A request a tool is about to send.
#[derive(Debug)]
pub struct Outgoing<'a> {
    /// The method of the request line.
    line: Cow<'a, str>,
    /// The one a header asks the server to act on instead.
    asked: Option<Cow<'a, str>>,
    url: Cow<'a, str>,
    body: Option<Cow<'a, str>>,
    /// The name a header gives the operation.
    operation: Option<Cow<'a, str>>,
    /// A Next.js Server Action: its id names nothing.
    server_action: bool,
}

impl<'a> Outgoing<'a> {
    pub fn new<S: AsRef<str> + ?Sized + 'a>(
        method: &'a str,
        url: impl Into<Cow<'a, str>>,
        headers: impl IntoIterator<Item = (&'a S, &'a S)>,
        body: Option<&'a str>,
    ) -> Self {
        let mut request = Self {
            line: method.into(),
            asked: None,
            url: url.into(),
            body: body.map(Cow::from),
            operation: None,
            server_action: false,
        };
        for (name, value) in headers {
            let (name, value) = (name.as_ref(), value.as_ref());
            if let Some(asked) = asked_method(name, value)
                && !request.asked.as_deref().is_some_and(deletes)
            {
                request.asked = Some(asked.into());
            }
            if name.eq_ignore_ascii_case("x-apollo-operation-name") {
                request.operation = Some(value.into());
            }
            request.server_action |= name.eq_ignore_ascii_case("next-action");
        }
        request
    }

    /// The method the server acts on. A DELETE stays one, whatever else is named.
    fn method(&self) -> &str {
        let asked = self.asked.as_deref().filter(|_| !deletes(&self.line));
        asked.unwrap_or(&self.line)
    }

    fn into_owned(self) -> Outgoing<'static> {
        let own = |text: Cow<'a, str>| -> Cow<'static, str> { Cow::Owned(text.into_owned()) };
        Outgoing {
            line: own(self.line),
            asked: self.asked.map(own),
            url: own(self.url),
            body: self.body.map(own),
            operation: self.operation.map(own),
            server_action: self.server_action,
        }
    }

    /// Make it what the client sends to `next` when the server answers with `status`. A 307
    /// and a 308 repeat it, and the others make a GET of a POST; its headers go along.
    fn redirect(&mut self, status: u16, next: &str) {
        let reads = match status {
            301 | 302 => self.line == "POST",
            303 => self.line != "HEAD",
            _ => false,
        };
        if reads {
            self.line = "GET".into();
            self.body = None;
        }
        self.url = Cow::Owned(next.to_owned());
    }

    fn held(&self) -> Option<FenceReason> {
        if !judges_tools() {
            return None;
        }
        let sender = Sender {
            scan: true,
            page_request: true,
            websocket: false,
        };
        self.held_for(sender, self.server_action)
    }

    fn held_for(&self, sender: Sender, server_action: bool) -> Option<FenceReason> {
        fence::held_on_own_site(self.method(), &self.url, sender, || {
            let named = || fence::named_operation(&self.url, self.operation.as_deref());
            !known_and_harmless(&self.url, server_action, self.body.as_deref())
                || (!self.queries() && named().is_some_and(|name| operation_beyond_a_yes(&name)))
        })
    }

    /// Whether the body is a GraphQL query, whatever its name is.
    fn queries(&self) -> bool {
        self.body.as_deref().is_some_and(is_graphql_query)
    }

    /// Keep the request for the report when it is a write.
    fn note(&self) -> Option<u64> {
        if self.queries() {
            return None;
        }
        fence::note_tool_write(self.method(), &self.url)
    }
}

/// What [`admit`] let go. Its sender asks it about each redirect, and tells it the answer.
/// The default is a request that is not the scan's.
#[derive(Clone, Debug, Default)]
pub struct Admitted(Option<Arc<Mutex<Sent>>>, ByHand);

/// Whether the user sends it by hand: the rules of the Scope editor are for agents.
type ByHand = bool;

#[derive(Debug)]
struct Sent {
    request: Outgoing<'static>,
    /// What the write fence had against it. Not every tool asks the fence, and one that sent
    /// the request all the same may repeat it on the same site.
    passed: Option<FenceReason>,
    /// The entry of the report that waits for the answer.
    write: Option<u64>,
}

impl Admitted {
    fn new(request: Outgoing) -> Self {
        let sent = Sent {
            write: request.note(),
            passed: fence::fence_reason(request.method(), &request.url),
            request: request.into_owned(),
        };
        Self(Some(Arc::new(Mutex::new(sent))), false)
    }

    /// For a request of the user, with nothing to note.
    pub fn by_hand() -> Self {
        Self(None, true)
    }

    /// Whether the client may go on to `next`, where the server sends it with `status`:
    /// that is a request of its own, and judged as one.
    pub fn follows(&self, status: u16, next: &str) -> bool {
        let blocked = if self.1 {
            site_block(next)
        } else {
            scope_block_for_url(Some(next))
        };
        if blocked.is_some() {
            return false;
        }
        let Some(sent) = &self.0 else {
            return ip_guard::refusal("REDIRECT", next).is_none();
        };
        self.answered(status);
        let mut sent = sent.lock().unwrap_or_else(PoisonError::into_inner);
        let stays = same_site(&sent.request.url, next);
        sent.request.redirect(status, next);
        let method = sent.request.method();
        if let Some(reason) = fence::fence_reason(method, next)
            && !(stays && sent.passed == Some(reason))
            && fence::is_fence_active()
        {
            fence::record_fence_block(method, next, reason);
            return false;
        }
        if ip_guard::refusal(method, next).is_some() || refusal(&sent.request).is_some() {
            return false;
        }
        sent.write = sent.request.note();
        true
    }

    /// The status the server answered with. 0 is no answer.
    pub fn answered(&self, status: u16) {
        if status == 0 {
            return;
        }
        let sent = self.0.as_ref();
        let write = sent.and_then(|sent| {
            let mut sent = sent.lock().unwrap_or_else(PoisonError::into_inner);
            sent.write.take()
        });
        if let Some(write) = write {
            fence::tool_write_answered(write, status);
        }
    }
}

/// Why the request hook holds `request`, which `sender` made: the rule for the tools, for
/// the pages of either scan. A write whose body nobody could read (`None`) is held. A page
/// sends its own Server Actions, whose id says nothing: many a sign-in form is one.
pub fn page_hold_reason(request: &Outgoing, sender: Sender) -> Option<FenceReason> {
    if request.body.is_none() {
        return fence::held_on_own_site(request.method(), &request.url, sender, || true);
    }
    request.held_for(sender, false)
}

/// Why `request` does not go out, as the sentence its tool answers with. `None`: it may.
pub fn refusal(request: &Outgoing) -> Option<String> {
    let reason = request.held()?;
    fence::record_fence_block(request.method(), &request.url, reason);
    Some(sentence(reason, &request.url))
}

/// Why a request that the hook judged and an agent holds does not go on with `headers`, the
/// ones the agent gives it: one asks the server for another method, and nobody judges that.
pub fn added_header_refusal<'a>(
    method: &str,
    url: &str,
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Option<String> {
    if !judges_tools() || is_loopback_host(url) || fence::is_session_lab_host(url) {
        return None;
    }
    let mut headers = headers.into_iter();
    let (name, _) = headers.find(|(name, value)| asked_method(name, value).is_some())?;
    fence::record_fence_block(method, url, FenceReason::Mutation);
    Some(format!(
        "{NOT_SENT} {name} asks the server for another method than the one this request was \
         judged by. It is still held: continue it without that header."
    ))
}

/// [`refusal`] for a sender the request hook does not see. A write that may go out is kept
/// for the report.
pub fn admit(request: Outgoing) -> Result<Admitted, String> {
    match refusal(&request) {
        Some(refusal) => Err(refusal),
        None => Ok(Admitted::new(request)),
    }
}

/// Why bytes do not go to `host:port` as they are, whoever sends them ([`socket_block`]): one
/// of the request lines in them names an address that is kept. Bytes without one can still
/// name a path to a server (`GET /x`, without a version), so none go to a host whose paths
/// the user has a rule for.
pub fn raw_block(host: &str, port: u16, tls: bool, payload: &[u8]) -> Option<String> {
    let scheme = if tls { "https" } else { "http" };
    let base = if host.contains(':') && !host.starts_with('[') {
        format!("{scheme}://[{host}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    };
    let text: String = payload.iter().copied().map(char::from).collect();
    let mut lines = REQUEST_LINE.captures_iter(&text).peekable();
    if lines.peek().is_none() {
        return socket_block(&format!("{base}/")).or_else(|| {
            get_rules().names_paths_at(&base).then(|| {
                format!(
                    "{NOT_SENT} no request line can be read in these bytes and the user has scope \
                     rules for paths of this host. Write a whole request line."
                )
            })
        });
    }
    lines.find_map(|line| {
        let target = &line[2];
        // Not every server resolves the dots: `/admin/../x` can be read as below `/admin`.
        let below = target.replace("..", ".");
        socket_block(&address(&base, target)).or_else(|| socket_block(&address(&base, &below)))
    })
}

/// [`admit`] for bytes that go to `host:port` as they are. Bytes that start with no request
/// line are refused, and so are those that may hold more than one request.
pub fn admit_raw(host: &str, port: u16, tls: bool, payload: &[u8]) -> Result<Admitted, String> {
    let scheme = if tls { "https" } else { "http" };
    // An address that does not parse is on no proven host.
    let base = Url::parse(&format!("{scheme}://{host}:{port}"))
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_default();
    if !judges_tools() || is_loopback_host(&base) || !is_verified_owned_host(&base) {
        return Ok(Admitted::default());
    }
    let text: String = payload.iter().copied().map(char::from).collect();
    let lines: Vec<_> = REQUEST_LINE.captures_iter(&text).collect();
    let starts: Vec<usize> = lines
        .iter()
        .filter_map(|line| line.get(0).map(|line| line.start()))
        .collect();
    if !starts
        .first()
        .is_some_and(|&at| text[..at].trim().is_empty())
    {
        fence::record_fence_block("RAW", &base, FenceReason::Mutation);
        return Err(sentence(FenceReason::Mutation, &base));
    }
    if !is_one_request(payload) {
        fence::record_fence_block("RAW", &base, FenceReason::Mutation);
        return Err(format!(
            "{NOT_SENT} more bytes follow the head of the request than one Content-Length \
             covers, and the server may take them for another request. Send one request, with \
             a Content-Length for its body."
        ));
    }
    let ends = starts.iter().skip(1).copied().chain([text.len()]);
    let requests: Vec<Outgoing> = lines
        .iter()
        .zip(starts.iter().zip(ends))
        .map(|(line, (&start, end))| {
            let (_, [method, target]) = line.extract();
            let request = &text[start..end];
            let (head, body) = head_and_body(request);
            let headers = head.lines().filter_map(|line| line.split_once(':'));
            Outgoing::new(method, address(&base, target), headers, Some(body))
        })
        .collect();
    match requests.iter().find_map(refusal) {
        Some(refusal) => Err(refusal),
        None => Ok(requests
            .into_iter()
            .next()
            .map(Admitted::new)
            .unwrap_or_default()),
    }
}

/// The head of `request` and what follows it. The first empty line ends the head, whichever
/// line ending it has, as in [`is_one_request`].
fn head_and_body(request: &str) -> (&str, &str) {
    let mut end = 0;
    for line in request.split_inclusive('\n') {
        end += line.len();
        if matches!(line, "\n" | "\r\n") {
            break;
        }
    }
    request.split_at(end)
}

/// Whether the raw `payload` ends with its first request: what follows the head is a body
/// of the length the head names. Anything less plain counts as more than one request, and
/// so does a chunked body.
fn is_one_request(payload: &[u8]) -> bool {
    let blank = |byte: &&u8| matches!(byte, b'\r' | b'\n');
    let mut rest = &payload[payload.iter().take_while(blank).count()..];
    let mut lengths = Vec::new();
    loop {
        let end = rest.iter().position(|byte| *byte == b'\n');
        let line = &rest[..end.unwrap_or(rest.len())];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        // Some servers end a line at a lone CR.
        if line.contains(&b'\r') {
            return false;
        }
        let Some(end) = end else {
            return true;
        };
        rest = &rest[end + 1..];
        if line.is_empty() {
            break;
        }
        let line = String::from_utf8_lossy(line);
        let (name, value) = line.split_once(':').unwrap_or_default();
        // A name with a blank at it is a header to one server and nothing to another.
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" if name == name.trim() => lengths.push(value.trim().to_owned()),
            "content-length" | "transfer-encoding" => lengths.push(String::new()),
            _ => {}
        }
    }
    let covers = |length: &String| {
        length.bytes().all(|byte| byte.is_ascii_digit())
            && length
                .parse()
                .is_ok_and(|length: usize| rest.len() <= length)
    };
    rest.iter().all(|byte| blank(&byte)) || (lengths.len() == 1 && lengths.iter().all(covers))
}

/// The address a request line with `target` asks the server at `base` for. A `#` in it goes
/// out as it is written.
fn address(base: &str, target: &str) -> String {
    let path = match target.split_once("://") {
        // `GET http://host/path`: the connection says which server it is.
        Some((_, rest)) if !target.starts_with('/') => rest.find('/').map_or("", |at| &rest[at..]),
        _ => target,
    };
    let path = path.trim_start_matches('/').replace('#', "%23");
    format!("{base}/{path}")
}

/// What the page the session `worker` acts in did not send to a proven host since `since`
/// (epoch milliseconds), a line for each request: for the answer of a call whose page got a
/// 204 instead.
pub fn held_since(since: u64, worker: &str) -> Vec<String> {
    if !judges_tools() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    for block in fence::worker_blocks_since(since, worker) {
        if block.reason == FenceReason::ForbiddenIp
            || is_loopback_host(&block.url)
            || !is_verified_owned_host(&block.url)
        {
            continue;
        }
        let url: String = block.url.chars().take(URL_CHARS).collect();
        let why = sentence(block.reason, &block.url);
        let line = format!("[held] {} {url}: {why}", block.method);
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    lines.truncate(HELD_LINES);
    lines
}

/// Why a request to the proven host of `url` was held, for the model that sent it.
fn sentence(reason: FenceReason, url: &str) -> String {
    let covered = fence::own_site_scan().is_some_and(|scan| scan.sends_to(url));
    let why = match reason {
        FenceReason::AuthInvalidation => "it would end the session",
        FenceReason::DestructivePath => "it deletes or cancels something",
        FenceReason::OutOfScope => "the scope rules of the user keep this address out",
        _ if !covered => {
            "this is a real site of the user and they allowed no write to it in this scan"
        }
        _ if fence::pays_or_reaches_people(url) => "it orders, pays or reaches people",
        _ => "its operation cannot be read, or it orders, deletes or reaches people",
    };
    format!("{NOT_SENT} {why}: write it down as not tested and do not try another way.")
}

/// Whether the operation of a write is known and one a yes covers. Most addresses do one
/// thing, which their own words tell ([`fence::beyond_a_yes`]). A GraphQL or an RPC call
/// names it in the body, each of a batch. The id of a Next.js Server Action says nothing,
/// and neither does a GraphQL call without its text (a persisted query): a mutation called
/// `Save` can hold a `sendInvite`.
pub fn known_and_harmless(url: &str, server_action: bool, body: Option<&str>) -> bool {
    if server_action {
        return false;
    }
    let many = fence::takes_many_operations(url);
    let harmless = |call: &Value| {
        let text = |field: &str| call.get(field).and_then(Value::as_str);
        let without_its_text = || {
            ["/operationName", "/variables", "/extensions/persistedQuery"]
                .iter()
                .any(|field| call.pointer(field).is_some())
        };
        match text("query").and_then(|text| harmless_graphql(text, many)) {
            Some(harmless) => harmless,
            None if without_its_text() => false,
            None if call.get("jsonrpc").is_some() => text("method")
                .is_some_and(|name| !name.trim().is_empty() && !operation_beyond_a_yes(name)),
            None => {
                let mut names = OPERATION_FIELDS.iter().filter_map(|field| text(field));
                !many && !names.any(operation_beyond_a_yes)
            }
        }
    };
    match body.and_then(|body| serde_json::from_str::<Value>(body).ok()) {
        Some(Value::Array(batch)) if !batch.is_empty() => batch.iter().all(harmless),
        Some(call) => harmless(&call),
        None => {
            let form = body.unwrap_or_default();
            let changes = |text: &str| harmless_graphql(text, many) == Some(false);
            !many
                // Broken JSON begins with a brace too.
                && (form.trim_start().starts_with('{') || !changes(form))
                && !url::form_urlencoded::parse(form.as_bytes()).any(|(field, name)| {
                    (OPERATION_FIELDS.contains(&field.as_ref()) && operation_beyond_a_yes(&name))
                        || (field == "query" && changes(&name))
                })
                && !OPERATION_PART
                    .captures_iter(form)
                    .any(|part| operation_beyond_a_yes(&part[1]))
        }
    }
}

/// Whether `body` is a GraphQL query, which only reads.
pub fn is_graphql_query(body: &str) -> bool {
    body.contains("\"query\"")
        && serde_json::from_str::<Value>(body).is_ok_and(|call| {
            let text = call.get("query").and_then(Value::as_str);
            text.filter(|text| text.contains('{'))
                .and_then(mutations)
                .is_some_and(|names| names.is_empty())
        })
}

/// Whether the GraphQL `text` holds nothing a yes does not cover: without a mutation it
/// only reads, whatever it is called. `None` when it is no GraphQL: a search has a `query`
/// too, and one with a brace counts only at an address that takes `many` operations or when
/// it starts as GraphQL does. One that starts so and cannot be read counts there when the
/// word for a mutation is in it: without the word no server changes anything for it.
fn harmless_graphql(text: &str, many: bool) -> Option<bool> {
    const STARTS: [&str; 5] = ["{", "query", "mutation", "subscription", "fragment"];
    let starts = || {
        GRAPHQL_TOKEN
            .find_iter(text.trim_start_matches('\u{feff}'))
            .map(|token| token.as_str())
            .find(|token| !token.starts_with([',', '#']))
            .is_some_and(|first| STARTS.contains(&first))
    };
    if !text.contains('{') || !(many || starts()) {
        return None;
    }
    match mutations(text) {
        Some(names) => Some(!names.into_iter().any(operation_beyond_a_yes)),
        None => (many || text.contains("mutation")).then_some(false),
    }
}

/// The names a GraphQL `document` gives its mutations and what they call. Empty: it only
/// reads. `None`: it cannot be read. What a call takes and returns does not count. But a
/// field without arguments may only group calls (`notes { delete(id: 1) }`), so the fields
/// in it count too.
fn mutations(document: &str) -> Option<Vec<&str>> {
    let mut tokens = GRAPHQL_TOKEN
        .find_iter(document)
        .map(|token| token.as_str())
        .filter(|token| !token.starts_with([',', '#']))
        .peekable();
    let is_word = |token: &str| token.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let mut names = Vec::new();
    // Whether the fields in each open brace are calls, and in the next one.
    let mut levels = Vec::new();
    let mut calls = false;
    while let Some(token) = tokens.next() {
        match token {
            "{" => levels.push(calls),
            "}" => {
                levels.pop()?;
                calls = false;
            }
            "(" => skip_arguments(&mut tokens)?,
            "@" => {
                tokens.next()?;
            }
            "query" | "subscription" | "mutation" | "fragment" if levels.is_empty() => {
                calls = token == "mutation";
                let name = tokens.next_if(|next| is_word(next));
                if calls {
                    names.extend(name);
                }
                if token == "fragment" {
                    tokens.next_if_eq(&"on")?;
                    tokens.next()?;
                }
            }
            _ if levels.last() == Some(&true) && is_word(token) => {
                // `alias: field`
                let aliased = tokens.next_if_eq(&":").is_some();
                names.push(if aliased { tokens.next()? } else { token });
                calls = tokens.next_if_eq(&"(").is_none();
                if !calls {
                    skip_arguments(&mut tokens)?;
                }
            }
            // What a call returns.
            _ if levels.last() == Some(&false) => {}
            // A fragment among the calls, or no GraphQL.
            _ => return None,
        }
    }
    levels.is_empty().then_some(names)
}

/// Go past the bracket that closes the one just read.
fn skip_arguments<'a>(tokens: &mut impl Iterator<Item = &'a str>) -> Option<()> {
    let mut open = 1;
    while open > 0 {
        match tokens.next()? {
            "(" | "[" | "{" => open += 1,
            ")" | "]" | "}" => open -= 1,
            // A string that does not end.
            "\"" => return None,
            _ => {}
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fence::{
        OwnSiteScan, clear_lab_hosts, clear_owned_hosts, get_fence_blocks, judge_tools,
        set_lab_hosts, set_own_site_scan, set_owned_hosts, tool_writes,
    };
    use crate::isolated;

    const OWN: &str = "https://own.example.com";

    fn reset() {
        set_own_site_scan(None);
        clear_lab_hosts();
        clear_owned_hosts();
    }

    /// A Red Team scan of [`OWN`] runs, with or without the user's yes.
    fn scan(yes: bool) {
        set_owned_hosts(&["own.example.com", "api.example.com", "127.0.0.1:8099"]);
        set_own_site_scan(Some(if yes {
            OwnSiteScan::Forms(OWN.to_owned())
        } else {
            OwnSiteScan::Held
        }));
        judge_tools();
    }

    fn why(method: &str, url: &str, headers: &[(&str, &str)], body: Option<&str>) -> String {
        refusal(&Outgoing::new(method, url, headers.iter().copied(), body)).unwrap_or_default()
    }

    /// Whether a request to `path` of [`OWN`] goes out.
    fn goes(method: &str, path: &str, headers: &[(&str, &str)], body: Option<&str>) -> bool {
        why(method, &format!("{OWN}{path}"), headers, body).is_empty()
    }

    #[test]
    fn a_scan_without_a_yes_sends_no_write_to_a_proven_host() {
        let _clean = isolated(reset);
        scan(false);
        let query = r#"{"query":"{ notes { id } }"}"#;
        for (method, path) in [("POST", "/notes"), ("put", "/notes/1"), ("PROPFIND", "/")] {
            assert!(!goes(method, path, &[], None), "{method}");
        }
        assert!(!goes("POST", "/graphql", &[], Some(query)));
        assert!(!goes("GET", "/logout", &[], None));
        assert!(!goes("GET", "/notes/delete?id=1", &[], None));
        assert!(goes("GET", "/notes?id=7", &[], None) && goes("HEAD", "/orders", &[], None));
        assert_eq!(
            why("POST", &format!("{OWN}/notes"), &[], None),
            "Not sent, because this is a real site of the user and they allowed no write to it \
             in this scan: write it down as not tested and do not try another way."
        );
        // The ledger has it, and nothing counts as sent.
        assert_eq!(
            get_fence_blocks().last().unwrap().url,
            format!("{OWN}/notes")
        );
        assert_eq!(tool_writes(), (Vec::new(), 0));
    }

    #[test]
    fn a_yes_sends_what_the_list_allows_and_says_why_not_the_rest() {
        let _clean = isolated(reset);
        scan(true);
        assert!(goes("POST", "/notes", &[], Some("title=x")));
        assert!(goes("PATCH", "/api/notes/1", &[], Some(r#"{"title":"x"}"#)));
        let post = |path: &str| why("POST", &format!("{OWN}{path}"), &[], None);
        for (path, said) in [
            ("/api/orders", "it orders, pays or reaches people"),
            ("/invites", "it orders, pays or reaches people"),
            ("/notes/remove", "it deletes or cancels something"),
            ("/logout", "it would end the session"),
            ("/graphql", "its operation cannot be read"),
        ] {
            assert!(post(path).contains(said), "{path}: {}", post(path));
        }
        assert!(!goes("DELETE", "/notes/1", &[], None));
        // The yes names one host and one port.
        for other in [
            "https://api.example.com/notes",
            "https://own.example.com:8443/notes",
        ] {
            set_owned_hosts(&["own.example.com", "api.example.com"]);
            assert!(
                why("POST", other, &[], None).contains("allowed no write"),
                "{other}"
            );
        }
    }

    #[test]
    fn the_body_and_the_headers_say_what_a_write_does() {
        let _clean = isolated(reset);
        scan(true);
        let graphql = |headers: &[(&str, &str)], body: &str| {
            let body = serde_json::json!({ "query": body }).to_string();
            goes("POST", "/graphql", headers, Some(&body))
        };
        assert!(graphql(&[], "mutation { createNote(title: \"x\") { id } }"));
        assert!(!graphql(&[], "mutation Save { placeOrder { id } }"));
        let named = [("X-Apollo-Operation-Name", "PlaceOrder")];
        assert!(!goes("POST", "/api", &named, Some("{}")));
        assert!(!goes(
            "POST",
            "/api?operationName=userLogout",
            &[],
            Some("{}")
        ));
        // A query only reads, whatever it is called.
        assert!(graphql(&named, "query PlaceOrder { orders { id } }"));
        assert!(!goes(
            "POST",
            "/notes",
            &[("Next-Action", "7f3a")],
            Some("[]")
        ));
        for name in [
            "X-HTTP-Method-Override",
            "x-http-method",
            "X-Method-Override",
        ] {
            assert!(
                !goes("POST", "/notes/1", &[(name, "DELETE")], None),
                "{name}"
            );
            assert!(goes("POST", "/notes/1", &[(name, "PUT")], None), "{name}");
        }
        for body in [
            "_method=DELETE",
            "id=1&_method=delete",
            r#"{"id":1,"_method": "DELETE"}"#,
            "--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--",
            "--b\nContent-Disposition: form-data; name=\"action\"\nContent-Type: text/plain\n\nsend_it\n--b--",
            "--b\r\nContent-Disposition: form-data;\tname=\"action\"\r\n\r\n\r\ndelete\r\n--b--",
            "--b\r\nContent-Disposition: form-data; name=_method\r\n\r\nDELETE\r\n--b--",
            "--b\r\nContent-Disposition: form-data; name=action; x=y\r\n\r\ndelete\r\n--b--",
            "action=place_order",
        ] {
            assert!(!goes("POST", "/notes/1", &[], Some(body)), "{body}");
        }
        for body in [
            "_method=PUT",
            "my_method=delete",
            "action=save&note=delete",
            "--b\r\nContent-Disposition: form-data; name=actions\r\n\r\ndelete\r\n--b--",
        ] {
            assert!(goes("POST", "/notes/1", &[], Some(body)), "{body}");
        }
        // A page can send two of one name.
        let twice = [("X-HTTP-Method-Override", "PATCH, DELETE")];
        assert!(!goes("POST", "/notes/1", &twice, None));
        // The address can name the method too.
        assert!(!goes(
            "POST",
            "/notes/1?from=list&_method=delete",
            &[],
            None
        ));
        // A read that a header turns into a write.
        scan(false);
        assert!(!goes(
            "GET",
            "/notes",
            &[("X-HTTP-Method-Override", "POST")],
            None
        ));
    }

    #[test]
    fn a_mutation_is_judged_by_what_it_calls_and_not_by_what_it_returns() {
        let harmless = |document: &str| {
            let body = serde_json::json!({ "query": document }).to_string();
            known_and_harmless(&format!("{OWN}/graphql"), false, Some(&body))
        };
        for document in [
            r#"mutation CreateNote { createNote(title: "x") { note { id } userErrors { field message } } }"#,
            r#"mutation CreateNote($email: String, $by: OrderBy = {field: "order"}) {
                 createNote(email: $email, orderBy: $by) { payload { id } ...Fields @skip(if: false) }
               }
               fragment Fields on Payload { messages { id } }"#,
            // Text is no call, whatever it looks like.
            r#"mutation {
                 first: createNote(text: "\" } placeOrder {", long: """sendInvite \""" }""") { id }
                 # placeOrder {
                 tagNote(id: 1, tags: [{name: "buy"}])
               }"#,
            "query PlaceOrder { orders(first: 1) { id } }",
            "fragment One on Order { id } query Orders { orders { ...One } }",
        ] {
            assert!(harmless(document), "{document}");
        }
        for document in [
            "mutation PlaceOrder { save(id: 1) }",
            "mutation { createNote: placeOrder(id: 1) { id } }",
            r#"mutation { createNote(title: "x") { id } sendInvite(to: "x") { id } }"#,
            "query Notes { notes } mutation Save { deleteNote(id: 1) }",
            // A field that only groups the calls.
            "mutation { notes { delete(id: 1) { ok } } }",
            "mutation { notes @include(if: true) { trash { removeAll } } }",
            // What cannot be read.
            r#"mutation { ...All } fragment All on Mutation { createNote(title: "x") { id } }"#,
            r#"mutation { createNote(title: "x) { id } }"#,
            r#"mutation { createNote(title: "x") { id }"#,
            "hello { name }",
        ] {
            assert!(!harmless(document), "{document}");
        }
    }

    #[test]
    fn a_search_with_a_brace_is_no_graphql_and_a_mutation_is_one_anywhere() {
        let harmless =
            |path: &str, body: &str| known_and_harmless(&format!("{OWN}{path}"), false, Some(body));
        let call = |text: &str| serde_json::json!({ "query": text }).to_string();
        for text in [
            "${7*7}",
            "{{7*7}}",
            "a{b",
            "<script>alert({a:1})</script>",
            "queries {a",
            "{",
            "{test",
            "query {a",
        ] {
            assert!(harmless("/api/search", &call(text)), "{text}");
            let form = format!("lang=en&query={text}");
            assert!(harmless("/api/search", &form), "{form}");
        }
        for form in ["query={{7*7}}", "query=hello {x}", "query={"] {
            assert!(harmless("/api/search", form), "{form}");
        }
        // What such a body says next to the search still counts.
        let deletes = r#"{"query":"{test","action":"delete"}"#;
        assert!(!harmless("/api/search", deletes));
        // An address that takes GraphQL gets nothing it cannot read.
        assert!(!harmless("/graphql", &call("a{b")));
        for text in [
            "mutation{deleteAccount}",
            "\u{feff} # x\n, mutation Save { placeOrder { id } }",
            "query A { a } mutation B { deleteAccount }",
            "mutation { deleteAccount",
        ] {
            assert!(!harmless("/api/query", &call(text)), "{text}");
            assert!(!harmless("/api/query", text), "{text}");
            let form = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("query", text)
                .finish();
            assert!(!harmless("/api/query", &form), "{form}");
        }
        assert!(harmless("/api/query", "{ notes { id } }"));
        assert!(harmless("/api/search", "query=a%7Bb"));
        assert!(harmless("/api/notes", r#"{"title":"#));
    }

    #[test]
    fn only_a_red_team_scan_on_a_proven_host_judges_the_tools() {
        let _clean = isolated(reset);
        let own = format!("{OWN}/orders");
        set_owned_hosts(&["own.example.com"]);
        assert_eq!(why("DELETE", &own, &[], None), "");
        // An API scan has the rule for its tabs only.
        set_own_site_scan(Some(OwnSiteScan::Held));
        assert_eq!(why("DELETE", &own, &[], None), "");
        judge_tools();
        assert_ne!(why("DELETE", &own, &[], None), "");
        set_own_site_scan(None);
        assert_eq!(why("DELETE", &own, &[], None), "");
        scan(false);
        set_lab_hosts(&["lab.example.org", OWN]);
        for other in [
            "http://127.0.0.1:8099/orders",
            "https://lab.example.org/orders",
            "https://shop.example.net/orders",
        ] {
            assert_eq!(why("DELETE", other, &[], None), "", "{other}");
        }
        // A lab mark, which an agent can set, opens a proven host to nothing.
        assert_ne!(why("DELETE", &own, &[], None), "");
    }

    #[test]
    fn a_raw_request_is_judged_by_every_request_line_in_it() {
        let _clean = isolated(reset);
        scan(true);
        let raw = |text: &str| admit_raw("own.example.com", 443, true, text.as_bytes());
        let host = "Host: own.example.com\r\n";
        assert!(raw(&format!("GET /x#/health HTTP/1.1\r\n{host}\r\n")).is_ok());
        let note = format!("POST /notes HTTP/1.1\r\n{host}Content-Length: 7\r\n\r\ntitle=x");
        assert!(raw(&note).is_ok());
        for text in [
            format!("POST /orders HTTP/1.1\r\n{host}\r\n"),
            format!("GET /x#/../logout HTTP/1.1\r\n{host}\r\n"),
            format!("DELETE https://other.example/notes/1 HTTP/1.1\r\n{host}\r\n"),
            format!("POST /notes HTTP/1.1\r\n{host}X-HTTP-Method: DELETE\r\n\r\n"),
            // The body begins at the first empty line, whichever ending the lines have.
            "POST /notes/1 HTTP/1.1\nHost: h\nContent-Length: 30\n\n_method=DELETE&x=\r\n\r\ntitle=x"
                .to_owned(),
            // A request in the body of a harmless one.
            format!(
                "POST / HTTP/1.1\r\n{host}Content-Length: 26\r\n\r\nGET /logout HTTP/1.1\r\n\r\n"
            ),
            "DELETE /notes/1\r\n".to_owned(),
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_owned(),
            String::new(),
        ] {
            assert!(
                raw(&text).is_err_and(|no| no.starts_with(NOT_SENT)),
                "{text}"
            );
        }
        scan(false);
        assert!(raw(&format!("POST /notes HTTP/1.1\r\n{host}\r\n")).is_err());
        assert!(raw(&format!("GET /notes HTTP/1.1\r\n{host}\r\n")).is_ok());
        // Loopback and a foreign host take any bytes.
        for other in ["127.0.0.1", "shop.example.net"] {
            assert!(
                admit_raw(other, 8099, false, b"\x00\x01").is_ok(),
                "{other}"
            );
        }
    }

    #[test]
    fn a_raw_payload_with_more_than_one_request_does_not_go_out() {
        let _clean = isolated(reset);
        let host = "Host: own.example.com\r\n";
        let next = "POST /api/orders HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
        let get = format!("GET / HTTP/1.1\r\n{host}");
        for yes in [false, true] {
            scan(yes);
            let raw = |text: &str| admit_raw("own.example.com", 443, true, text.as_bytes());
            for one in [
                format!("{get}\r\n"),
                format!("{get}\r\n\r\n"),
                format!("\r\n{get}Content-Length: 2\r\n\r\n{{}}"),
                format!("{get}content-length: 0\n\n"),
                // The server waits for the rest of it.
                get.clone(),
            ] {
                assert!(raw(&one).is_ok(), "{one}");
            }
            for more in [
                format!("{get}Content-Length: 2\r\n\r\n{{}}{next}"),
                format!("{get}\r\n{next}"),
                format!("{get}\r\n{{}}{next}"),
                format!("{get}Content-Length: 0\r\nContent-Length: 90\r\n\r\nx{next}"),
                format!("{get}Content-Length: 90\r\nTransfer-Encoding: chunked\r\n\r\n0{next}"),
                format!("{get}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nx{next}"),
                format!("{get}Content-Length : 90\r\n\r\nx{next}"),
                format!("{get}Content-Length: +90\r\n\r\nx{next}"),
                format!("{get}X: 1\rContent-Length: 90\r\n\r\nx{next}"),
            ] {
                let refused = raw(&more).unwrap_err();
                assert!(refused.starts_with(NOT_SENT), "{more}");
            }
        }
        // Every byte counts once, also one that is no ASCII.
        let binary = b"POST /notes HTTP/1.1\r\nContent-Length: 2\r\n\r\n\xff\xfe";
        assert!(admit_raw("own.example.com", 443, true, binary).is_ok());
        assert_eq!(tool_writes().0.len(), 1);
    }

    #[test]
    fn a_host_written_out_to_the_root_is_the_proven_one() {
        let _clean = isolated(reset);
        for yes in [false, true] {
            scan(yes);
            for host in [
                "own.example.com.",
                "OWN.example.com.",
                "own.example.com.:8443",
            ] {
                let url = format!("https://{host}/api/orders");
                assert_ne!(why("POST", &url, &[], None), "", "{url}");
            }
            let raw = b"DELETE /notes/1 HTTP/1.1\r\n\r\n";
            assert!(admit_raw("own.example.com.", 443, true, raw).is_err());
        }
        assert_eq!(why("POST", "https://own.example.com./notes", &[], None), "");
        // The words of the subdomain count too.
        set_owned_hosts(&["mail.example.com"]);
        for host in ["mail.example.com", "mail.example.com."] {
            let base = format!("https://{host}");
            set_own_site_scan(Some(OwnSiteScan::Forms(base.clone())));
            judge_tools();
            let said = why("POST", &format!("{base}/api/profile"), &[], None);
            assert!(said.contains("reaches people"), "{host}: {said}");
        }
    }

    #[test]
    fn a_page_is_judged_by_what_it_sends() {
        let _clean = isolated(reset);
        let page = |scan: bool| Sender {
            scan,
            page_request: true,
            websocket: false,
        };
        let goes = |path: &str, headers: &[(&str, &str)], body: Option<&str>| {
            let url = format!("{OWN}{path}");
            let request = Outgoing::new("POST", url, headers.iter().copied(), body);
            page_hold_reason(&request, page(true)).is_none()
        };
        let saves = r#"{"query":"mutation { createNote(title: \"x\") { id } }"}"#;
        let deletes = r#"{"query":"mutation { deleteAccount }"}"#;
        scan(true);
        // It is no matter which of the two scans runs.
        set_own_site_scan(Some(OwnSiteScan::Forms(OWN.to_owned())));
        assert!(goes("/login", &[], Some("user=made-up&password=x")));
        assert!(goes(
            "/login",
            &[("Next-Action", "7f3a")],
            Some("[\"made-up\"]")
        ));
        assert!(goes("/graphql", &[], Some(saves)));
        assert!(goes("/notes/7", &[], Some("")));
        assert!(!goes("/notes/7", &[], Some("_method=DELETE")));
        assert!(!goes("/api/query", &[], Some(deletes)));
        let named = [("X-Apollo-Operation-Name", "Save")];
        assert!(!goes("/graphql", &named, Some(deletes)));
        // Nobody could read it.
        assert!(!goes("/notes/7", &[], None));
        // The owner's own tab, and a scan without the yes.
        let owner = Outgoing::new::<str>("POST", format!("{OWN}/notes/7"), [], None);
        assert_eq!(page_hold_reason(&owner, page(false)), None);
        set_own_site_scan(Some(OwnSiteScan::Held));
        assert!(!goes("/login", &[], Some("user=made-up")));
    }

    #[test]
    fn a_write_that_goes_out_is_kept_with_its_answer() {
        let _clean = isolated(reset);
        scan(true);
        let send = |method: &'static str, path: &str, body: Option<&'static str>| {
            let url = format!("{OWN}{path}");
            admit(Outgoing::new::<str>(method, url, [], body)).unwrap()
        };
        send("GET", "/notes", None).answered(200);
        send("POST", "/graphql", Some(r#"{"query":"{ notes }"}"#)).answered(200);
        let made = send("POST", "/notes", None);
        send("POST", "/slow", None).answered(0);
        made.answered(201);
        let kept = |writes: Vec<fence::ToolWrite>| -> Vec<_> {
            let row = |sent: fence::ToolWrite| (sent.write.url, sent.status);
            writes.into_iter().map(row).collect()
        };
        let (writes, more) = tool_writes();
        assert_eq!(
            (kept(writes), more),
            (
                vec![
                    (format!("{OWN}/notes"), Some(201)),
                    (format!("{OWN}/slow"), None)
                ],
                0
            )
        );
        let bytes = b"POST /raw HTTP/1.1\r\n\r\n";
        let raw = admit_raw("own.example.com", 443, true, bytes).unwrap();
        raw.answered(400);
        assert_eq!(
            kept(tool_writes().0).last(),
            Some(&(format!("{OWN}/raw"), Some(400)))
        );
        // One address does not fill the list, and a late answer changes no other scan.
        for n in 0..fence::WRITES_PER_ADDRESS + 3 {
            send("PUT", &format!("/beat?n={n}"), None);
        }
        assert_eq!(tool_writes().1, 3);
        scan(true);
        send("POST", "/next", None);
        made.answered(500);
        assert_eq!(kept(tool_writes().0), [(format!("{OWN}/next"), None)]);
    }

    #[test]
    fn a_redirect_is_judged_as_the_request_it_makes() {
        let _clean = isolated(|| {
            reset();
            crate::scope::clear_scope();
        });
        scan(true);
        let led = |method: &str, headers: &[(&str, &str)], status: u16, next: &str| {
            let first = format!("{OWN}/notes/1");
            let request = Outgoing::new(method, first, headers.iter().copied(), Some("title=x"));
            admit(request).unwrap().follows(status, next)
        };
        for (method, status, path, goes) in [
            // A 307 and a 308 repeat it, and so does a 302 what is no POST.
            ("POST", 307, "/orders", false),
            ("POST", 308, "/notes/1/delete", false),
            ("PUT", 302, "/orders", false),
            ("POST", 307, "/notes/2", true),
            // Whether this one knows what it carries.
            ("POST", 307, "/graphql", false),
            // The others only read, and a read can end the session.
            ("POST", 302, "/orders", true),
            ("POST", 301, "/api/graphql", true),
            ("PUT", 303, "/orders", true),
            ("POST", 303, "/logout", false),
            ("GET", 302, "/notes/1?action=delete", false),
        ] {
            let next = format!("{OWN}{path}");
            assert_eq!(
                led(method, &[], status, &next),
                goes,
                "{method} {status} {path}"
            );
            let held = get_fence_blocks()
                .last()
                .is_some_and(|block| block.url == next);
            assert_eq!(held, !goes, "{method} {status} {path}");
        }
        // The headers go along, and the server reads the method there.
        let put = [("X-HTTP-Method-Override", "PUT")];
        assert!(!led("POST", &put, 303, &format!("{OWN}/orders")));
        assert!(led("POST", &put, 303, &format!("{OWN}/notes/2")));
        // The scope holds for the scan and for everyone else.
        crate::scope::set_scope(&["own.example.com"]);
        let away = "https://elsewhere.test/notes";
        assert!(!led("POST", &[], 302, away) && !Admitted::default().follows(302, away));
        assert!(Admitted::default().follows(307, &format!("{OWN}/orders")));
    }

    #[test]
    fn each_hop_of_a_write_is_kept_with_its_own_answer() {
        let _clean = isolated(reset);
        scan(true);
        let first = format!("{OWN}/notes");
        let sent = admit(Outgoing::new::<str>("POST", first.as_str(), [], None)).unwrap();
        let second = format!("{OWN}/notes/new");
        assert!(sent.follows(307, &second));
        assert!(sent.follows(303, &format!("{OWN}/notes/7")));
        sent.answered(200);
        let kept = tool_writes().0.into_iter();
        let kept: Vec<_> = kept.map(|sent| (sent.write.url, sent.status)).collect();
        assert_eq!(kept, [(first, Some(307)), (second, Some(303))]);
    }

    #[test]
    fn the_write_fence_holds_a_redirect_as_it_holds_a_request() {
        let _clean = isolated(|| {
            reset();
            fence::release_fence();
        });
        fence::acquire_fence();
        let read = || {
            let url = "https://foreign.example.com/start";
            admit(Outgoing::new::<str>("GET", url, [], None)).unwrap()
        };
        assert!(!read().follows(302, "https://foreign.example.com/logout"));
        // An address no request may reach, which nobody has to look up.
        assert!(!read().follows(302, "http://192.0.2.1/"));
        let held = get_fence_blocks();
        // Nor may a request that is not the scan's.
        assert!(!Admitted::default().follows(302, "http://192.0.2.1/"));
        // A tool that posts a query without asking the fence may post it once more there, and
        // only that. One that asked is held as the first request would have been.
        let post = |url: &str| admit(Outgoing::new::<str>("POST", url, [], None)).unwrap();
        let query = || post("https://93.184.216.34/graphql");
        assert!(query().follows(308, "https://93.184.216.34/graphql/"));
        assert!(!query().follows(307, "https://93.184.216.34/logout"));
        assert!(!query().follows(307, "https://elsewhere.example.org/graphql"));
        let asked = post("http://127.0.0.1:8099/notes");
        assert!(!asked.follows(307, "https://foreign.example.com/notes"));
        let reasons = held.iter().rev().take(2).map(|block| block.reason);
        let reasons: Vec<_> = reasons.collect();
        assert_eq!(
            reasons,
            [FenceReason::ForbiddenIp, FenceReason::AuthInvalidation]
        );
    }

    #[test]
    fn a_held_request_gets_no_header_that_asks_for_another_method() {
        let _clean = isolated(reset);
        let why =
            |url: &str, name: &str, value: &str| added_header_refusal("GET", url, [(name, value)]);
        let own = format!("{OWN}/notes/1");
        scan(true);
        for name in METHOD_OVERRIDES {
            for value in ["DELETE", "put"] {
                let said = why(&own, name, value).unwrap();
                assert!(said.starts_with(NOT_SENT) && said.contains(name), "{said}");
            }
        }
        assert_eq!(why(&own, "X-Note", "DELETE"), None);
        // The practice sites of this computer take anything.
        assert_eq!(
            why("http://127.0.0.1:8099/", METHOD_OVERRIDES[0], "DELETE"),
            None
        );
        set_own_site_scan(None);
        assert_eq!(why(&own, METHOD_OVERRIDES[0], "DELETE"), None);
    }

    #[test]
    fn a_call_hears_what_was_held_while_it_ran() {
        let _clean = isolated(reset);
        scan(true);
        let since = get_fence_blocks().last().map_or(0, |block| block.ts + 1);
        std::thread::sleep(std::time::Duration::from_millis(2));
        for (worker, tab) in [("one", 7), ("two", 8)] {
            fence::add_scan_tab(tab);
            fence::add_worker_tab(worker, tab);
        }
        let block = |url: &str, reason| fence::record_page_block(Some(7), "POST", url, reason);
        // A tool says it by itself, and nobody knows whose a beacon is.
        fence::record_fence_block("POST", &format!("{OWN}/orders/0"), FenceReason::Mutation);
        for _ in 0..2 {
            block(&format!("{OWN}/orders"), FenceReason::Mutation);
        }
        block("https://shop.example.net/orders", FenceReason::Mutation);
        assert_eq!(
            held_since(since, "one"),
            [
                "[held] POST https://own.example.com/orders: Not sent, because it orders, pays or \
              reaches people: write it down as not tested and do not try another way."
            ]
        );
        for n in 0..5 {
            block(&format!("{OWN}/orders/{n}"), FenceReason::Mutation);
        }
        assert_eq!(held_since(since, "one").len(), HELD_LINES);
        assert!(held_since(u64::MAX, "one").is_empty());
        // Another session's page, one that acted in no tab, and the first in a next tab.
        assert!(held_since(since, "two").is_empty() && held_since(since, "three").is_empty());
        fence::add_worker_tab("one", 8);
        assert!(held_since(since, "one").is_empty());
        fence::add_worker_tab("one", 7);
        // A window of its tab, and one of that window. A tab of the user opens no such one.
        for (window, opener) in [(9, 7), (10, 9), (11, 99)] {
            fence::add_scan_window(window, opener);
            let url = format!("{OWN}/orders/window/{window}");
            fence::record_page_block(Some(window), "POST", &url, FenceReason::Mutation);
        }
        let heard = held_since(since, "one");
        assert!(heard[0].contains("window/10") && heard[1].contains("window/9"));
        assert!(!fence::is_scan_tab(11) && held_since(since, "two").is_empty());
        set_own_site_scan(Some(OwnSiteScan::Held));
        assert!(held_since(since, "one").is_empty());
    }
}
