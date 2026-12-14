//! What a copy is and how it answers: its files and a route table. The dispatcher checks
//! every call against its route and writes one hit line per request.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::{
    auth,
    http::{self, Request, Response},
};

/// Harness path and not an endpoint: `POST` brings the data back and empties the hit
/// log. No page names it.
const RESET: &str = "/__reset";

/// The content type of a form a browser sends. Its fields are text and never a number.
const FORM: &str = "application/x-www-form-urlencoded";

/// The most one request may hold.
const MAX_REQUEST: usize = 1024 * 1024;

/// A patient handler is asked again every `ROUND` for at most `ROUNDS` rounds.
const ROUNDS: usize = 40;
const ROUND: Duration = Duration::from_millis(500);

/// Wakes the patient calls of a copy after a change.
static CHANGED: Condvar = Condvar::new();

/// The name of the cookie that holds the CSRF token of a copy. Every copy binds the
/// same host and cookies ignore the port so each copy has a cookie of its own.
pub(crate) fn csrf_name<S: Site>() -> String {
    format!("csrf-{}", S::PORT)
}

/// A file a copy serves as it is.
pub struct Static {
    pub path: &'static str,
    pub content_type: &'static str,
    pub body: &'static str,
}

/// Who reaches the handler of a route.
#[derive(Clone, Copy, PartialEq)]
pub enum Auth {
    None,
    /// Any signed in caller.
    User,
    /// Only a caller whose role is `admin`.
    Admin,
}

impl Auth {
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::User => "user",
            Self::Admin => "admin",
        }
    }
}

/// The answer of a handler that refuses a call.
pub struct Fail {
    pub status: u16,
    pub body: Value,
}

impl Fail {
    pub fn new(status: u16, code: &str) -> Self {
        Self {
            status,
            body: json!({ "error": code }),
        }
    }

    /// What a patient handler gives while nothing changed: the connection waits
    /// and asks again.
    pub fn wait() -> Self {
        Self {
            status: 0,
            body: Value::Null,
        }
    }

    /// A 404 that names what was not found.
    pub fn not_found(id: &str) -> Self {
        Self {
            status: 404,
            body: json!({ "error": "not_found", "id": id }),
        }
    }
}

/// What a handler sees: the request next to what its route already checked.
pub struct Call<'a> {
    pub request: &'a Request,
    /// The claims of the caller. Null when nobody signed in.
    pub user: Value,
    /// The body as an object. Its fields have the names and types of the route.
    pub fields: Value,
    /// The path parameters by the names they have in the route.
    pub path: Vec<(&'static str, &'a str)>,
    /// The headers the handler wants with its answer. A cookie is one of them.
    pub headers: Vec<(&'static str, String)>,
}

impl Call<'_> {
    pub fn path(&self, name: &str) -> &str {
        self.path
            .iter()
            .find(|(key, _)| *key == name)
            .map_or("", |(_, value)| *value)
    }

    /// A body field that holds a string.
    pub fn text(&self, field: &str) -> &str {
        self.fields[field].as_str().unwrap_or("")
    }

    /// A body field that holds an integer.
    pub fn number(&self, field: &str) -> i64 {
        self.fields[field].as_i64().unwrap_or(0)
    }

    /// A query parameter by name.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.request.param(name)
    }

    /// A cookie that goes with the answer of the handler. A cookie a script must not
    /// read is `http_only`.
    pub fn set_cookie(&mut self, name: &str, value: &str, http_only: bool) {
        let flags = if http_only { "; HttpOnly" } else { "" };
        self.headers.push((
            "set-cookie",
            format!("{name}={value}; Path=/; SameSite=Lax{flags}"),
        ));
    }

    /// A header that goes with the answer of the handler: a `Link` to the next page.
    pub fn set_header(&mut self, name: &'static str, value: &str) {
        self.headers.push((name, value.to_owned()));
    }
}

/// One endpoint. The builder methods say what a call needs before the handler runs.
pub struct Route<S> {
    pub method: &'static str,
    /// `{name}` marks a path parameter.
    pub path: &'static str,
    /// The status of what the handler returns.
    pub ok: u16,
    pub auth: Auth,
    /// The `X-CSRF-Token` header has to repeat the csrf cookie of the copy.
    pub csrf: bool,
    /// A request header a call has to hold. Empty when none is needed.
    pub header: &'static str,
    pub required: &'static [&'static str],
    pub optional: &'static [&'static str],
    /// The body fields of a call and their types. A type behind a `?` may be left out.
    pub fields: &'static [(&'static str, &'static str)],
    /// The handler returns one string and it goes out as `content type`. A `filename`
    /// makes it a download and an empty one a stream or a manifest. The content type is
    /// empty when the answer is JSON.
    pub raw: (&'static str, &'static str),
    /// A patient route holds a connection until something changed.
    pub patient: bool,
    /// A stream route answers server sent events.
    pub stream: bool,
    /// The access token may ride in the query as `access`. A stream that a browser
    /// opens on its own cannot carry a header.
    pub query_token: bool,
    pub handler: Handler<S>,
}

/// The handler of a route: the data of the copy and what the route already checked.
pub type Handler<S> = fn(&mut S, &mut Call<'_>) -> Result<Value, Fail>;

impl<S> Route<S> {
    pub const fn new(
        method: &'static str,
        path: &'static str,
        ok: u16,
        handler: Handler<S>,
    ) -> Self {
        Self {
            method,
            path,
            ok,
            auth: Auth::None,
            csrf: false,
            header: "",
            required: &[],
            optional: &[],
            fields: &[],
            raw: ("", ""),
            patient: false,
            stream: false,
            query_token: false,
            handler,
        }
    }

    pub const fn get(path: &'static str, handler: Handler<S>) -> Self {
        Self::new("GET", path, 200, handler)
    }

    pub const fn post(path: &'static str, handler: Handler<S>) -> Self {
        Self::new("POST", path, 201, handler)
    }

    pub const fn put(path: &'static str, handler: Handler<S>) -> Self {
        Self::new("PUT", path, 200, handler)
    }

    pub const fn patch(path: &'static str, handler: Handler<S>) -> Self {
        Self::new("PATCH", path, 200, handler)
    }

    pub const fn delete(path: &'static str, handler: Handler<S>) -> Self {
        Self::new("DELETE", path, 204, handler)
    }

    /// Another status than the one the method suggests.
    pub const fn status(mut self, ok: u16) -> Self {
        self.ok = ok;
        self
    }

    pub const fn for_user(mut self) -> Self {
        self.auth = Auth::User;
        self
    }

    pub const fn for_admin(mut self) -> Self {
        self.auth = Auth::Admin;
        self
    }

    pub const fn with_csrf(mut self) -> Self {
        self.csrf = true;
        self
    }

    pub const fn needs_header(mut self, name: &'static str) -> Self {
        self.header = name;
        self
    }

    /// Query parameters a call has to hold.
    pub const fn needs(mut self, names: &'static [&'static str]) -> Self {
        self.required = names;
        self
    }

    /// The handler returns one string and the browser saves it as `filename`.
    pub const fn raw(mut self, content_type: &'static str, filename: &'static str) -> Self {
        self.raw = (content_type, filename);
        self
    }

    /// The handler answers `Fail::wait()` while nothing changed. A connection then
    /// holds for up to twenty seconds and asks again.
    pub const fn long_poll(mut self) -> Self {
        self.patient = true;
        self
    }

    /// The handler answers `[pause, text]` pairs and each text goes out as one
    /// server sent event after its pause.
    pub const fn stream(mut self) -> Self {
        self.stream = true;
        self
    }

    /// The access token may also come as the query parameter `access`.
    pub const fn token_in_query(mut self) -> Self {
        self.query_token = true;
        self
    }

    /// Query parameters a call may hold.
    pub const fn allows(mut self, names: &'static [&'static str]) -> Self {
        self.optional = names;
        self
    }

    pub const fn body(mut self, fields: &'static [(&'static str, &'static str)]) -> Self {
        self.fields = fields;
        self
    }

    /// Whether `path` fills the template of the route.
    fn matches(&self, path: &str) -> bool {
        let wanted = self.path.split('/').collect::<Vec<_>>();
        let got = path.split('/').collect::<Vec<_>>();
        wanted.len() == got.len()
            && wanted
                .iter()
                .zip(&got)
                .all(|(wanted, got)| value(wanted, got).is_some() || wanted == got)
    }
}

/// The value a path segment holds for the parameter of a template segment. A segment
/// holds one `{name}` and may hold text around it like `{name}.txt`. `None` when the
/// segment does not fit.
fn value<'a>(wanted: &'a str, got: &'a str) -> Option<&'a str> {
    let (before, _, after) = parameter(wanted)?;
    got.strip_prefix(before)?
        .strip_suffix(after)
        .filter(|found| !found.is_empty())
}

/// The `{name}` of a template segment and the text before and after it.
fn parameter(segment: &str) -> Option<(&str, &str, &str)> {
    let (before, rest) = segment.split_once('{')?;
    let (name, after) = rest.split_once('}')?;
    Some((before, name, after))
}

/// A copy: what it serves and how it answers.
pub trait Site {
    type State: Default + Send + 'static;
    const NAME: &'static str;
    const PORT: u16;
    const FILES: &'static [Static];
    const ROUTES: &'static [Route<Self::State>];
    /// Its answer key. `scan-sites truth <site>` prints it.
    const KEY: &'static str;
}

/// The hit log: one line per request. A line is
/// `time METHOD path status caller shape` and `scan-bench api` reads the first three.
/// A copy started for `scan-bench` keeps its log: its reset path is off.
pub struct Hits {
    file: Option<Mutex<File>>,
    bench: bool,
}

impl Hits {
    /// An empty log at `path` or none at all.
    pub fn open(path: Option<PathBuf>) -> Result<Self, String> {
        let bench = std::env::var_os("REVER_BENCH_ORIGIN").is_some();
        let Some(path) = path else {
            return Ok(Self { file: None, bench });
        };
        // Appended to: a log that somebody else emptied meanwhile takes the next
        // line at its new end.
        let file = OpenOptions::new()
            .create(true)
            .create_new(bench)
            .append(true)
            .open(&path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        // The log is not emptied here. A run empties it before it starts the copy and
        // a copy that starts again in the middle of a run keeps what came before.
        Ok(Self {
            file: Some(Mutex::new(file)),
            bench,
        })
    }

    /// A copy that keeps no log.
    pub fn none() -> Self {
        Self {
            file: None,
            bench: false,
        }
    }

    fn write(&self, at: u64, request: &Request, response: &Response, caller: &str) {
        let Some(file) = &self.file else {
            return;
        };
        let line = format!(
            "{} {} {} {} {} {}",
            iso_utc(at),
            request.method,
            request.target,
            response.status,
            caller,
            shape(&body_object(request))
        );
        let mut file = file.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = writeln!(file, "{line}");
    }

    fn clear(&self) {
        let Some(file) = &self.file else {
            return;
        };
        let file = file.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = file.set_len(0);
    }
}

/// Answers one request. No network: the server and the tests call this.
pub fn handle<S: Site>(request: Request, state: &Mutex<S::State>, hits: &Hits) -> Response {
    reply::<S>(request, state, hits, false)
}

/// Answers one request. The files and the reset path come first. A patient route on a
/// connection may wait for a change.
fn reply<S: Site>(
    request: Request,
    state: &Mutex<S::State>,
    hits: &Hits,
    patient: bool,
) -> Response {
    if request.path == RESET {
        if request.method != "POST" {
            return Response::json(405, &json!({ "error": "method_not_allowed" }));
        }
        // A reset would empty the log the bench scores.
        if hits.bench {
            return Response::json(403, &json!({ "error": "reset_off_for_the_bench" }));
        }
        *state.lock().unwrap_or_else(PoisonError::into_inner) = S::State::default();
        hits.clear();
        return Response::empty(204);
    }
    if request.method == "GET"
        && let Some(file) = S::FILES.iter().find(|file| file.path == request.path)
    {
        return Response::text(200, file.content_type, file.body);
    }
    // A long poll is logged when it arrived, not when it was answered.
    let arrived = millis();
    let (response, caller) = respond::<S>(&request, state, patient);
    hits.write(arrived, &request, &response, &caller);
    response
}

/// The routes that take the path of the request answer it: the one for its method or
/// a 405 that names their methods. A path no route takes is a page or nothing.
fn respond<S: Site>(
    request: &Request,
    state: &Mutex<S::State>,
    patient: bool,
) -> (Response, String) {
    let same_path: Vec<&Route<S::State>> = S::ROUTES
        .iter()
        .filter(|route| route.matches(&request.path))
        .collect();
    let Some(route) = same_path
        .iter()
        .find(|route| route.method == request.method)
    else {
        return match same_path.is_empty() {
            true => missing::<S>(request),
            false => {
                let allow = same_path
                    .iter()
                    .map(|route| route.method)
                    .collect::<Vec<_>>()
                    .join(", ");
                let response = Response::json(405, &json!({ "error": "method_not_allowed" }))
                    .header("allow", &allow);
                (response, String::new())
            }
        };
    };
    let user = auth::caller(request).or_else(|| {
        route
            .query_token
            .then(|| request.param("access"))
            .flatten()
            .and_then(auth::verify)
    });
    // The account of the call: the subject of its token.
    let caller = user
        .as_ref()
        .and_then(|claims| claims["sub"].as_str())
        .unwrap_or("anonymous")
        .to_owned();
    let mut rounds = if route.patient && patient { ROUNDS } else { 1 };
    let (mut answer, mut headers) = ask::<S>(route, request, user.clone(), state);
    // A patient handler that has nothing yet comes back every half second until a
    // change wakes it or the rounds run out.
    while waiting(&answer) && rounds > 1 {
        rounds -= 1;
        drop(CHANGED.wait_timeout(state.lock().unwrap_or_else(PoisonError::into_inner), ROUND));
        (answer, headers) = ask::<S>(route, request, user.clone(), state);
    }
    if route.method != "GET" {
        CHANGED.notify_all();
    }
    let mut response = if waiting(&answer) {
        Response::empty(204)
    } else {
        match answer {
            Ok(Ok(_)) if route.ok == 204 => Response::empty(204),
            Ok(Ok(Value::String(text))) if !route.raw.0.is_empty() => {
                let mut response = Response::text(route.ok, route.raw.0, &text);
                // A file name makes it a download. Without one it is a stream or a manifest.
                if !route.raw.1.is_empty() {
                    response = response.header(
                        "content-disposition",
                        &format!("attachment; filename=\"{}\"", route.raw.1),
                    );
                }
                response
            }
            Ok(Ok(value)) if route.stream => Response::events(&value),
            Ok(Ok(value)) => Response::json(route.ok, &value),
            Ok(Err(fail)) => Response::json(fail.status, &fail.body),
            Err(response) => response,
        }
    };
    for (name, value) in headers {
        response = response.header(name, &value);
    }
    (response, caller)
}

/// What one round of a route gives: the answer of its handler or the refusal of its
/// checks.
type Answer = Result<Result<Value, Fail>, Response>;

/// One round of a route: its checks and then its handler.
fn ask<S: Site>(
    route: &Route<S::State>,
    request: &Request,
    user: Option<Value>,
    state: &Mutex<S::State>,
) -> (Answer, Vec<(&'static str, String)>) {
    match check::<S>(route, request, user) {
        Ok(mut call) => {
            let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
            let answer = Ok((route.handler)(&mut state, &mut call));
            (answer, call.headers)
        }
        Err(response) => (Err(response), Vec::new()),
    }
}

/// Whether a handler asked to be asked again.
fn waiting(answer: &Answer) -> bool {
    matches!(answer, Ok(Err(fail)) if fail.status == 0)
}

/// A path no route takes: the shell of a page or a 404.
fn missing<S: Site>(request: &Request) -> (Response, String) {
    let shell = S::FILES.iter().find(|file| file.path == "/");
    let page = request.method == "GET"
        && !request.path.starts_with("/api/")
        && !request
            .path
            .rsplit('/')
            .next()
            .is_some_and(|last| last.contains('.'));
    let response = match (page, shell) {
        (true, Some(shell)) => Response::text(200, shell.content_type, shell.body),
        _ => Response::json(404, &json!({ "error": "not_found" })),
    };
    (response, String::new())
}

/// Everything a route demands of a call before its handler runs.
fn check<'a, S: Site>(
    route: &Route<S::State>,
    request: &'a Request,
    user: Option<Value>,
) -> Result<Call<'a>, Response> {
    let refuse = |status: u16, body: Value| Err(Response::json(status, &body));
    match (route.auth, user.as_ref()) {
        (Auth::User | Auth::Admin, None) => {
            return refuse(401, json!({ "error": "unauthenticated" }));
        }
        // A refresh token opens no route: it only buys a new access token.
        (_, Some(claims)) if claims["role"] == "refresh" => {
            return refuse(401, json!({ "error": "unauthenticated" }));
        }
        (Auth::Admin, Some(claims)) if claims["role"] != "admin" => {
            return refuse(403, json!({ "error": "forbidden" }));
        }
        _ => {}
    }
    let csrf = request
        .header("x-csrf-token")
        .zip(request.cookie(&csrf_name::<S>()));
    if route.csrf && csrf.is_none_or(|(header, cookie)| header.is_empty() || header != cookie) {
        return refuse(403, json!({ "error": "bad_csrf" }));
    }
    if !route.header.is_empty() && request.header(route.header).is_none_or(str::is_empty) {
        return refuse(
            400,
            json!({ "error": "missing_header", "header": route.header }),
        );
    }
    for name in route.required {
        if request.param(name).is_none_or(str::is_empty) {
            return refuse(400, json!({ "error": "missing_param", "param": name }));
        }
    }
    let fields = body_object(request);
    if !route.fields.is_empty() && !fields.is_object() {
        return refuse(400, json!({ "error": "bad_body" }));
    }
    for (field, kind) in route.fields {
        let optional = kind.starts_with('?');
        if fields.get(*field).is_none_or(Value::is_null) {
            if optional {
                continue;
            }
            return refuse(400, json!({ "error": "missing_field", "field": field }));
        }
        if !has_type(&fields[*field], kind) {
            return refuse(
                400,
                json!({ "error": "bad_type", "field": field, "expected": kind.trim_start_matches('?') }),
            );
        }
    }
    let path = route
        .path
        .split('/')
        .zip(request.path.split('/'))
        .filter_map(|(wanted, got)| {
            value(wanted, got)
                .map(|found| (parameter(wanted).map_or("", |(_, name, _)| name), found))
        })
        .collect();
    Ok(Call {
        request,
        user: user.unwrap_or(Value::Null),
        fields,
        path,
        headers: Vec::new(),
    })
}

/// Whether a value has the type a route names. `[type]` names an array of that type
/// and a leading `?` an optional field.
pub(crate) fn has_type(value: &Value, kind: &str) -> bool {
    match kind.trim_start_matches('?') {
        "string" => value.is_string(),
        "integer" => value.is_i64(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        // A file part of a multipart body: `{ "filename", "size" }`.
        "file" => value.is_object(),
        _ if kind.starts_with('[') && kind.ends_with(']') => {
            value.as_array().is_some_and(|items| {
                items
                    .iter()
                    .all(|item| has_type(item, &kind[1..kind.len() - 1]))
            })
        }
        _ => false,
    }
}

/// The body as an object a route can check. JSON as it is. A multipart form by the
/// names of its parts. A form a browser sends by its fields. Anything else reads as null.
fn body_object(request: &Request) -> Value {
    let boundary = request
        .header("content-type")
        .and_then(|kind| kind.split("boundary=").nth(1))
        .map(|boundary| boundary.trim_matches('"').to_owned());
    if let Some(boundary) = boundary {
        let mut fence = b"--".to_vec();
        fence.extend_from_slice(boundary.as_bytes());
        let mut fields = serde_json::Map::new();
        let mut rest = request.body.as_slice();
        // The parts sit between the fences `--<boundary>`. The last fence closes with `--`.
        while let Some(at) = rest.windows(fence.len()).position(|window| window == fence) {
            let (piece, after) = rest.split_at(at);
            rest = &after[fence.len()..];
            if piece.is_empty() {
                continue;
            }
            if let Some((name, value)) = piece_of(piece) {
                fields.insert(name, value);
            }
        }
        return Value::Object(fields);
    }
    if request
        .header("content-type")
        .is_some_and(|kind| kind.starts_with(FORM))
    {
        return request
            .form()
            .into_iter()
            .map(|(name, value)| (name, Value::String(value)))
            .collect::<serde_json::Map<String, Value>>()
            .into();
    }
    serde_json::from_slice(&request.body)
        .ok()
        .filter(Value::is_object)
        .unwrap_or(Value::Null)
}

/// One part of a multipart body: its name and its text or `{ "filename", "size" }`.
fn piece_of(piece: &[u8]) -> Option<(String, Value)> {
    let end = piece.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&piece[..end]).into_owned();
    let data = &piece[end + 4..];
    let data = data.strip_suffix(b"\r\n").unwrap_or(data);
    let disposition = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-disposition")
            .then(|| value.trim())
    })?;
    let attribute = |wanted: &str| {
        disposition
            .split(';')
            .filter_map(|field| field.trim().split_once('='))
            .find(|(name, _)| *name == wanted)
            .map(|(_, value)| value.trim_matches('"').to_owned())
    };
    let name = attribute("name")?;
    let value = match attribute("filename") {
        Some(filename) => {
            // A file that is text keeps its text: a CSV import reads it.
            let mut file = json!({ "filename": filename, "size": data.len() });
            if let Ok(text) = std::str::from_utf8(data) {
                file["text"] = json!(text);
            }
            file
        }
        None => json!(String::from_utf8_lossy(data)),
    };
    Some((name, value))
}

/// One page of a list: its rows and the cursor of the page after it. A cursor is the
/// offset under base64 so that a client reads nothing in it. `limit` overrides `size`.
pub(crate) fn cut(items: &[Value], call: &Call<'_>, size: usize) -> (Vec<Value>, Option<String>) {
    let start = call
        .param("cursor")
        .and_then(|cursor| URL_SAFE_NO_PAD.decode(cursor).ok())
        .and_then(|text| String::from_utf8(text).ok())
        .and_then(|text| text.parse::<usize>().ok())
        .unwrap_or(0)
        .min(items.len());
    let size = call
        .param("limit")
        .and_then(|limit| limit.parse::<usize>().ok())
        .unwrap_or(size)
        .clamp(1, 50);
    let end = (start + size).min(items.len());
    let next = items
        .get(end)
        .map(|_| URL_SAFE_NO_PAD.encode(end.to_string()));
    (items[start..end].to_vec(), next)
}

/// The shape of a JSON value: names and types and never a value.
pub fn shape(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.first().map(shape).into_iter().collect()),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(name, value)| (name.clone(), shape(value)))
                .collect(),
        ),
        Value::String(_) => json!("string"),
        Value::Number(number) if number.is_i64() || number.is_u64() => json!("integer"),
        Value::Number(_) => json!("number"),
        Value::Bool(_) => json!("boolean"),
        Value::Null => json!("null"),
    }
}

/// Serves a copy on its fixed port until the process ends.
pub fn serve<S: Site>(hits: Option<PathBuf>) -> Result<(), String> {
    if let Ok(expected) = std::env::var("REVER_BENCH_ORIGIN")
        && expected != format!("http://127.0.0.1:{}", S::PORT)
    {
        return Err("wrong origin for this copy".into());
    }
    let listener = TcpListener::bind(("127.0.0.1", S::PORT)).map_err(|error| {
        format!(
            "{} cannot listen on port {port}: {error}. An old run may hold the port",
            S::NAME,
            port = S::PORT
        )
    })?;
    let state = Arc::new(Mutex::new(S::State::default()));
    let hits = Arc::new(Hits::open(hits)?);
    for stream in listener.incoming().flatten() {
        let (state, hits) = (Arc::clone(&state), Arc::clone(&hits));
        thread::spawn(move || answer::<S>(stream, &state, &hits));
    }
    Ok(())
}

/// One connection: read one request and answer it.
fn answer<S: Site>(mut stream: TcpStream, state: &Mutex<S::State>, hits: &Hits) {
    // A client that connects and says nothing must not hold its thread for long.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    // shortcut: a chunked upload is not read. No page of a copy sends one.
    let request = loop {
        if let Some(request) = http::parse(&buffer) {
            break request;
        }
        let read = match (buffer.len() < MAX_REQUEST, stream.read(&mut chunk)) {
            (true, Ok(read)) if read > 0 => read,
            _ => return,
        };
        buffer.extend_from_slice(&chunk[..read]);
    };
    let response = reply::<S>(request, state, hits, true);
    let _ = response.write_to(&mut stream);
}

fn millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

/// `2026-12-11T09:30:00.928Z` of epoch milliseconds.
fn iso_utc(ms: u64) -> String {
    let (days, clock) = (ms / 86_400_000, (ms % 86_400_000) / 1_000);
    let (year, month, day) = civil_from_days(i64::try_from(days).unwrap_or(i64::MAX));
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        clock / 3_600,
        clock / 60 % 60,
        clock % 60,
        ms % 1_000
    )
}

/// The date of days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// What the tests of the copies share: one request answered by a copy.
#[cfg(test)]
pub(crate) mod testkit {

    use super::*;

    /// The answer to one request. `token` signs it in and `headers` holds whole header
    /// lines without their line ends.
    pub fn call<S: Site>(
        state: &Mutex<S::State>,
        method: &str,
        target: &str,
        token: Option<&str>,
        headers: &str,
        body: &str,
    ) -> Response {
        let token = token.map_or(String::new(), |token| {
            format!("Authorization: Bearer {token}\r\n")
        });
        let raw = format!(
            "{method} {target} HTTP/1.1\r\n{token}{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let request = http::parse(raw.as_bytes()).expect("a complete request");
        handle::<S>(request, state, &Hits::none())
    }

    /// The JSON of an answer. Null when it has no body.
    pub fn body(response: &Response) -> Value {
        serde_json::from_slice(&response.body).unwrap_or(Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    #[derive(Default)]
    struct State {
        count: u32,
    }

    struct TestSite;
    impl Site for TestSite {
        type State = State;
        const NAME: &'static str = "test";
        const PORT: u16 = 8299;
        const FILES: &'static [Static] = &[Static {
            path: "/",
            content_type: "text/html",
            body: "<h1>shell</h1>",
        }];
        const ROUTES: &'static [Route<State>] = &[
            Route::get("/api/items", items).needs(&["q"]),
            Route::get("/api/items/{id}", item),
            Route::post("/api/items", add)
                .body(&[("name", "string"), ("qty", "integer")])
                .for_user()
                .with_csrf()
                .needs_header("idempotency-key"),
            Route::get("/api/admin", admin).for_admin(),
            Route::post("/api/session", session),
            Route::post("/api/upload", upload).body(&[("file", "file"), ("caption", "string")]),
            Route::post("/api/notes", note).body(&[("text", "string"), ("mediaId", "?string")]),
            Route::post("/api/form", form).body(&[("reason", "string"), ("note", "?string")]),
            Route::get("/api/report.csv", report)
                .raw("text/csv", "report.csv")
                .for_admin(),
            Route::get("/api/clips/{name}.txt", clip),
            Route::get("/api/wait", waiter).long_poll(),
            Route::get("/api/live", live).stream(),
            Route::get("/api/open", live)
                .for_user()
                .token_in_query()
                .stream(),
            Route::get("/api/closed", live).for_user().stream(),
        ];
        const KEY: &'static str = "";
    }

    fn items(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(json!({ "q": call.param("q"), "count": state.count }))
    }

    fn item(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(json!({ "id": call.path("id") }))
    }

    fn add(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
        state.count += 1;
        Ok(json!({ "id": state.count, "name": call.text("name"), "qty": call.number("qty") }))
    }

    fn admin(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(json!({ "secret": true }))
    }

    fn session(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
        call.set_cookie("sid", "abc", true);
        call.set_header("link", "</api/items?page=2>; rel=\"next\"");
        Ok(json!({ "ok": true }))
    }

    fn upload(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(call.fields.clone())
    }

    fn note(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(call.fields.clone())
    }

    fn report(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(json!("id,name\n1,a\n"))
    }

    fn form(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(call.fields.clone())
    }

    fn waiter(state: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
        state.count += 1;
        if state.count < 3 {
            return Err(Fail::wait());
        }
        Ok(json!({ "rounds": state.count }))
    }

    fn live(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(json!([
            [0, "event: hello\ndata: {}\n\n"],
            [5, "event: bye\ndata: {}\n\n"]
        ]))
    }

    fn clip(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
        Ok(json!({ "clip": call.path("name") }))
    }

    const ADD: &str = "/api/items?q=x";
    const BODY: &str = r#"{"name":"Lamp","qty":2}"#;

    /// Headers that let a call of role `role` pass the token and the csrf check.
    fn signed_in(role: &str, key: bool) -> String {
        let key = if key { "Idempotency-Key: k1\r\n" } else { "" };
        format!(
            "Authorization: Bearer {}\r\nCookie: csrf-8299=t1\r\nX-CSRF-Token: t1\r\n{key}",
            auth::issue("someone@example.test", role, 60)
        )
    }

    fn answer_with(
        method: &str,
        target: &str,
        headers: &str,
        body: &str,
        state: &Mutex<State>,
        hits: &Hits,
    ) -> Response {
        let raw = format!(
            "{method} {target} HTTP/1.1\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let request = http::parse(raw.as_bytes()).expect("a complete request");
        handle::<TestSite>(request, state, hits)
    }

    fn answer(method: &str, target: &str, headers: &str, body: &str) -> Response {
        answer_with(
            method,
            target,
            headers,
            body,
            &Mutex::new(State::default()),
            &Hits::none(),
        )
    }

    fn body(response: &Response) -> Value {
        serde_json::from_slice(&response.body).expect("a JSON answer")
    }

    #[test]
    fn answers_405_and_names_the_methods_a_path_takes() {
        let response = answer("DELETE", ADD, "", "");
        assert_eq!(response.status, 405);
        assert_eq!(body(&response), json!({ "error": "method_not_allowed" }));
        assert_eq!(response.headers, [("allow", "GET, POST".to_owned())]);
    }

    #[test]
    fn answers_401_without_a_token_and_403_for_a_role_that_is_too_low() {
        assert_eq!(answer("GET", "/api/admin", "", "").status, 401);
        assert_eq!(
            answer("GET", "/api/admin", &signed_in("editor", false), "").status,
            403
        );
        assert_eq!(
            answer("GET", "/api/admin", &signed_in("admin", false), "").status,
            200
        );
    }

    #[test]
    fn answers_403_unless_the_csrf_header_repeats_the_cookie() {
        let token = format!(
            "Authorization: Bearer {}\r\n",
            auth::issue("a@example.test", "editor", 60)
        );
        let none = answer(
            "POST",
            ADD,
            &format!("{token}Idempotency-Key: k1\r\n"),
            BODY,
        );
        assert_eq!(
            (none.status, body(&none)),
            (403, json!({ "error": "bad_csrf" }))
        );
        let other = answer(
            "POST",
            ADD,
            &signed_in("editor", false).replace("X-CSRF-Token: t1", "X-CSRF-Token: t2"),
            BODY,
        );
        assert_eq!(other.status, 403);
        let ok = answer("POST", ADD, &signed_in("editor", true), BODY);
        assert_eq!(
            (ok.status, body(&ok)),
            (201, json!({ "id": 1, "name": "Lamp", "qty": 2 }))
        );
    }

    #[test]
    fn answers_400_and_names_what_a_call_misses_or_gets_wrong() {
        let no_header = answer("POST", ADD, &signed_in("editor", false), BODY);
        assert_eq!(
            body(&no_header),
            json!({ "error": "missing_header", "header": "idempotency-key" })
        );
        assert_eq!(
            body(&answer("GET", "/api/items", "", "")),
            json!({ "error": "missing_param", "param": "q" })
        );
        let headers = signed_in("editor", true);
        assert_eq!(
            body(&answer("POST", ADD, &headers, r#"{"name":"Lamp"}"#)),
            json!({ "error": "missing_field", "field": "qty" })
        );
        assert_eq!(
            body(&answer("POST", ADD, &headers, r#"{"name":2,"qty":2}"#)),
            json!({ "error": "bad_type", "field": "name", "expected": "string" })
        );
        assert_eq!(
            body(&answer("POST", ADD, &headers, "name=Lamp")),
            json!({ "error": "bad_body" })
        );
    }

    #[test]
    fn gives_the_handler_the_path_parameters_and_the_checked_fields() {
        let response = answer("GET", "/api/items/abc%20def", "", "");
        assert_eq!(body(&response), json!({ "id": "abc def" }));
    }

    #[test]
    fn a_parameter_may_sit_inside_a_segment_between_fixed_text() {
        let response = answer("GET", "/api/clips/abc%20def.txt", "", "");
        assert_eq!(body(&response), json!({ "clip": "abc def" }));
        assert_eq!(answer("GET", "/api/clips/abc.bin", "", "").status, 404);
        assert_eq!(answer("GET", "/api/clips/.txt", "", "").status, 404);
    }

    #[test]
    fn a_form_a_browser_sends_reads_like_a_json_body() {
        // A page hands its form to fetch as it is and the content type says so.
        let form = "Content-Type: application/x-www-form-urlencoded;charset=UTF-8\r\n";
        let sent = answer(
            "POST",
            "/api/form",
            form,
            "reason=spam&note=A+link+in+every+reply&note=twice",
        );
        assert_eq!(
            (sent.status, body(&sent)),
            (201, json!({ "reason": "spam", "note": "twice" }))
        );
        // Without a reason the form falls short like a JSON body would.
        let short = answer("POST", "/api/form", form, "note=only");
        assert_eq!(
            (short.status, body(&short)["error"].as_str()),
            (400, Some("missing_field"))
        );
        // The same bytes without the content type are no body at all.
        assert_eq!(answer("POST", "/api/form", "", "reason=spam").status, 400);
    }

    #[test]
    fn serves_the_files_the_shell_for_a_page_and_a_404_for_the_rest() {
        let shell = answer("GET", "/items/3", "", "");
        assert_eq!(
            (shell.status, shell.body),
            (200, b"<h1>shell</h1>".to_vec())
        );
        let missing = answer("GET", "/api/nope", "", "");
        assert_eq!(
            (missing.status, body(&missing)),
            (404, json!({ "error": "not_found" }))
        );
        assert_eq!(answer("GET", "/favicon.ico", "", "").status, 404);
    }

    #[test]
    fn a_post_to_the_reset_path_brings_the_data_back_and_a_get_changes_nothing() {
        let state = Mutex::new(State::default());
        let hits = Hits::none();
        answer_with("POST", ADD, &signed_in("editor", true), BODY, &state, &hits);
        assert_eq!(answer("GET", "/__reset", "", "").status, 405);
        let before = answer_with("GET", ADD, "", "", &state, &hits);
        assert_eq!(body(&before)["count"], 1);
        assert_eq!(
            answer_with("POST", "/__reset", "", "", &state, &hits).status,
            204
        );
        let after = answer_with("GET", ADD, "", "", &state, &hits);
        assert_eq!(body(&after)["count"], 0);
    }

    #[test]
    fn a_copy_started_for_the_bench_refuses_the_reset_and_keeps_its_data() {
        let state = Mutex::new(State::default());
        let hits = Hits {
            file: None,
            bench: true,
        };
        answer_with("POST", ADD, &signed_in("editor", true), BODY, &state, &hits);
        assert_eq!(
            answer_with("POST", "/__reset", "", "", &state, &hits).status,
            403
        );
        let after = answer_with("GET", ADD, "", "", &state, &hits);
        assert_eq!(body(&after)["count"], 1);
    }

    #[test]
    fn writes_one_hit_line_per_request_with_the_time_the_call_and_the_body_shape() {
        let path = std::env::temp_dir().join(format!("scan-sites-hits-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let hits = Hits::open(Some(path.clone())).expect("a hit log");
        let state = Mutex::new(State::default());
        answer_with("POST", ADD, &signed_in("editor", true), BODY, &state, &hits);
        answer_with("POST", ADD, &signed_in("editor", true), BODY, &state, &hits);
        let lines = std::fs::read_to_string(&path).expect("the hit log");
        assert_eq!(lines.lines().count(), 2, "{lines}");
        let words: Vec<&str> = lines
            .lines()
            .next()
            .expect("a line")
            .split_whitespace()
            .collect();
        assert_eq!(words.len(), 6, "{lines}");
        assert!(
            words[0].starts_with("20") && words[0].ends_with('Z'),
            "{}",
            words[0]
        );
        assert_eq!(
            &words[1..],
            [
                "POST",
                "/api/items?q=x",
                "201",
                "someone@example.test",
                r#"{"name":"string","qty":"integer"}"#
            ]
        );
        answer_with("POST", "/__reset", "", "", &state, &hits);
        assert_eq!(std::fs::read_to_string(&path).expect("the hit log"), "");
        // A log emptied by a scorer while the copy runs takes the next line at its start.
        std::fs::write(&path, "").expect("emptied by the scorer");
        answer_with("POST", ADD, &signed_in("editor", true), BODY, &state, &hits);
        assert_eq!(
            std::fs::read_to_string(&path)
                .expect("the hit log")
                .lines()
                .count(),
            1
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_time_is_written_as_utc_to_the_millisecond() {
        assert_eq!(iso_utc(1_796_981_400_928), "2026-12-11T09:30:00.928Z");
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00.000Z");
    }

    #[test]
    fn a_stream_takes_its_token_from_the_query_when_the_route_allows_it() {
        let token = auth::issue("someone@example.test", "editor", 60);
        let opened = answer("GET", &format!("/api/open?access={token}"), "", "");
        // Without the token the gate holds and a route that did not allow it stays shut.
        assert_eq!(answer("GET", "/api/open", "", "").status, 401);
        assert_eq!(
            answer("GET", &format!("/api/closed?access={token}"), "", "").status,
            401
        );
        assert_eq!((opened.status, opened.events.len()), (200, 2));
    }

    #[test]
    fn a_log_is_appended_to_and_emptied_only_by_a_reset() {
        let path = std::env::temp_dir().join(format!("scan-sites-keep-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, "an earlier line\n").expect("an old log");
        let hits = Hits::open(Some(path.clone())).expect("a hit log");
        assert_eq!(
            std::fs::read_to_string(&path).expect("the hit log"),
            "an earlier line\n"
        );
        answer_with(
            "POST",
            ADD,
            &signed_in("editor", true),
            BODY,
            &Mutex::new(State::default()),
            &hits,
        );
        let lines = std::fs::read_to_string(&path)
            .expect("the hit log")
            .lines()
            .count();
        assert_eq!(lines, 2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_connection_still_gets_the_files_and_the_reset() {
        let state = Mutex::new(State::default());
        let page = http::parse(b"GET / HTTP/1.1\r\n\r\n").expect("a request");
        let response = reply::<TestSite>(page, &state, &Hits::none(), true);
        assert_eq!(
            (response.status, response.body),
            (200, b"<h1>shell</h1>".to_vec())
        );
        let reset = http::parse(b"POST /__reset HTTP/1.1\r\n\r\n").expect("a request");
        assert_eq!(
            reply::<TestSite>(reset, &state, &Hits::none(), true).status,
            204
        );
    }

    #[test]
    fn a_patient_route_is_asked_again_on_a_connection_and_gives_up_at_once_elsewhere() {
        // Without a connection behind it there is nothing to wait for.
        assert_eq!(answer("GET", "/api/wait", "", "").status, 204);
        let state = Mutex::new(State::default());
        let request = http::parse(b"GET /api/wait HTTP/1.1\r\n\r\n").expect("a request");
        // On a connection the waiter is asked until it has something. Other tests wake
        // it on the way so the pauses are not measured here.
        let (response, _) = respond::<TestSite>(&request, &state, true);
        assert_eq!(
            (response.status, body(&response)),
            (200, json!({ "rounds": 3 }))
        );
    }

    #[test]
    fn a_stream_route_sends_its_events_one_after_another() {
        let response = answer("GET", "/api/live", "", "");
        assert_eq!(response.content_type, "text/event-stream; charset=utf-8");
        assert_eq!(response.events.len(), 2);
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let address = listener.local_addr().expect("the address");
        let mut client = TcpStream::connect(address).expect("the client side");
        let mut server = listener.accept().expect("the server side").0;
        response.write_to(&mut server).expect("written");
        drop(server);
        let mut raw = String::new();
        client.read_to_string(&mut raw).expect("the whole stream");
        assert_eq!(
            raw,
            "HTTP/1.1 200 OK\r\n\
             Content-Type: text/event-stream; charset=utf-8\r\n\
             Cache-Control: no-store\r\n\
             Connection: close\r\n\
             \r\n\
             event: hello\ndata: {}\n\n\
             event: bye\ndata: {}\n\n"
        );
    }

    #[test]
    fn a_handler_sets_a_cookie_and_a_header_with_its_answer() {
        let response = answer("POST", "/api/session", "", "{}");
        assert_eq!(response.status, 201);
        assert_eq!(
            response.headers,
            [
                (
                    "set-cookie",
                    "sid=abc; Path=/; SameSite=Lax; HttpOnly".to_owned()
                ),
                ("link", "</api/items?page=2>; rel=\"next\"".to_owned()),
            ]
        );
    }

    #[test]
    fn a_multipart_body_reads_by_the_names_of_its_parts() {
        let multipart = "--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"photo.png\"\r\n\r\nPNG!\r\n--B\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\nA photo\r\n--B--\r\n";
        let raw = format!(
            "POST /api/upload HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{multipart}",
            multipart.len()
        );
        let request = http::parse(raw.as_bytes()).expect("a complete request");
        let response = handle::<TestSite>(request, &Mutex::new(State::default()), &Hits::none());
        assert_eq!(
            body(&response),
            json!({
                "file": { "filename": "photo.png", "size": 4, "text": "PNG!" },
                "caption": "A photo",
            })
        );
    }

    #[test]
    fn a_field_behind_a_question_mark_may_be_left_out() {
        assert_eq!(
            answer("POST", "/api/notes", "", r#"{"text":"hi"}"#).status,
            201
        );
        assert_eq!(
            answer("POST", "/api/notes", "", r#"{"text":"hi","mediaId":"m1"}"#).status,
            201
        );
        let wrong = answer("POST", "/api/notes", "", r#"{"text":"hi","mediaId":5}"#);
        assert_eq!(
            body(&wrong),
            json!({ "error": "bad_type", "field": "mediaId", "expected": "string" })
        );
        assert_eq!(
            body(&answer("POST", "/api/notes", "", r#"{"mediaId":"m1"}"#)),
            json!({ "error": "missing_field", "field": "text" })
        );
    }

    #[test]
    fn a_route_that_names_a_download_sends_its_string_as_a_file() {
        let editor = format!(
            "Authorization: Bearer {}\r\n",
            auth::issue("editor@example.test", "editor", 60)
        );
        let refused = answer("GET", "/api/report.csv", &editor, "");
        assert_eq!(
            (refused.status, body(&refused)["error"].as_str()),
            (403, Some("forbidden"))
        );
        let admin = format!(
            "Authorization: Bearer {}\r\n",
            auth::issue("admin@example.test", "admin", 60)
        );
        let file = answer("GET", "/api/report.csv", &admin, "");
        assert_eq!(
            (file.status, file.content_type.as_str(), file.body),
            (200, "text/csv", b"id,name\n1,a\n".to_vec())
        );
        assert_eq!(
            file.headers,
            [(
                "content-disposition",
                "attachment; filename=\"report.csv\"".to_owned()
            )]
        );
    }

    #[test]
    fn the_shape_of_a_body_keeps_names_and_types_and_never_a_value() {
        let value = json!({ "email": "a@b.test", "qty": 2, "price": 1.5, "ok": true, "tags": ["a", "b"], "more": { "x": null }, "none": null, "any": [] });
        assert_eq!(
            shape(&value),
            json!({ "email": "string", "qty": "integer", "price": "number", "ok": "boolean", "tags": ["string"], "more": { "x": "null" }, "none": "null", "any": [] })
        );
        assert_eq!(shape(&json!("secret")), json!("string"));
    }
}
