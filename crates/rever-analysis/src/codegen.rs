//! Turns a captured request into runnable
//! python / curl / typescript, with credentials masked by default.

use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use rever_core::secret_scan::{is_sign_in_key, mask};
use rever_core::traffic::{Headers, StoredRequest};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::{
    array_index, decode_uri_component, encode_uri_component, js_trim, json_parse, json_string,
    json_stringify,
};

/// A string record in the order a JavaScript object would enumerate it.
pub type Record = IndexMap<String, String>;

// Neutral intermediate form for a captured request, shared by every language
// emitter (python / curl / typescript) and reused by recipe/openapi codegen.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BodyType {
    Json,
    Form,
    Text,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestIR {
    pub method: String,
    pub url: String,
    pub headers: Record,
    /// By name, for the languages that keep cookies in a dictionary: one of each name.
    pub cookies: Record,
    /// Every cookie in the order it was sent: its name and value, or its text alone when it
    /// has no `=`. The cookies of two paths may share a name.
    #[serde(skip)]
    pub cookie_pairs: Vec<(String, Option<String>)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub body_type: BodyType,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodegenInput<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub request_headers: Option<&'a Headers>,
    pub request_post_data: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CodegenLang {
    Python,
    Curl,
    Typescript,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PythonLibrary {
    #[default]
    Requests,
    Httpx,
}

#[derive(Clone, Copy, Debug)]
pub struct CodegenOptions {
    pub lang: CodegenLang,
    /// Default true.
    pub mask_secrets: Option<bool>,
    /// Default requests.
    pub python_library: Option<PythonLibrary>,
}

// Header names whose values are credentials and should be masked by default.
// The `i` flag folds ASCII letters only, as it does in JavaScript for these.
static SENSITIVE_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        "^(?i-u:authorization|cookie|proxy-authorization|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token)$",
    )
    .expect("the pattern is a constant")
});
// Cookie / query-param / body-field names that look like credentials or
// session material.
static SENSITIVE_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        "(?i-u:token|session|sid|auth|secret|key|jwt|csrf|xsrf|pass(word|wd)?|pwd|credential)",
    )
    .expect("the pattern is a constant")
});

/// Sets `rec[key] = value` the way a JavaScript object keeps its keys: array
/// indices first in numeric order, the rest in insertion order.
fn set(rec: &mut Record, key: String, value: String) {
    let Some(index) = array_index(&key).filter(|_| !rec.contains_key(&key)) else {
        rec.insert(key, value);
        return;
    };
    let at = rec
        .keys()
        .position(|k| array_index(k).is_none_or(|other| other > index))
        .unwrap_or(rec.len());
    rec.shift_insert(at, key, value);
}

fn header_value<'a>(headers: &'a Record, name: &str) -> Option<&'a str> {
    let lc = name.to_lowercase();
    headers
        .iter()
        .find(|(k, _)| k.to_lowercase() == lc)
        .map(|(_, v)| v.as_str())
}

fn detect_body_type(headers: &Record, body: Option<&str>) -> BodyType {
    if body.is_none() {
        return BodyType::None;
    }
    let ct = header_value(headers, "content-type")
        .unwrap_or("")
        .to_lowercase();
    if ct.contains("json") {
        return BodyType::Json;
    }
    if ct.contains("x-www-form-urlencoded") {
        return BodyType::Form;
    }
    BodyType::Text
}

pub fn build_request_ir(input: &CodegenInput) -> RequestIR {
    let mut headers = Record::new();
    let mut cookie_header = "";
    for (k, v) in input.request_headers.into_iter().flatten() {
        if k.to_lowercase() == "cookie" {
            cookie_header = v;
            continue;
        }
        // `:authority` and its like are the request line of HTTP/2, no headers.
        if k.starts_with(':') {
            continue;
        }
        // The capture joins the values of a repeated header with a line break.
        set(&mut headers, k.clone(), v.replace('\n', ", "));
    }
    let cookie_pairs: Vec<(String, Option<String>)> = cookie_header
        .split([';', '\n'])
        .map(js_trim)
        .filter(|cookie| !cookie.is_empty())
        .map(|cookie| match cookie.split_once('=') {
            Some((name, value)) => (js_trim(name).to_owned(), Some(js_trim(value).to_owned())),
            None => (cookie.to_owned(), None),
        })
        .collect();
    let mut cookies = Record::new();
    for (name, value) in &cookie_pairs {
        if let Some(value) = value {
            set(&mut cookies, name.clone(), value.clone());
        }
    }
    let method = if input.method.is_empty() {
        "GET"
    } else {
        input.method
    };
    RequestIR {
        method: method.to_uppercase(),
        url: input.url.to_owned(),
        body_type: detect_body_type(&headers, input.request_post_data),
        headers,
        cookies,
        cookie_pairs,
        body: input.request_post_data.map(str::to_owned),
    }
}

fn sensitive_field(name: &str) -> bool {
    SENSITIVE_FIELD_RE.is_match(name)
}

fn mask_named(name: &str, value: &str, secret: impl Fn(&str) -> bool) -> String {
    if secret(name) {
        mask(value)
    } else {
        value.to_owned()
    }
}

fn mask_record(rec: &Record, secret: impl Fn(&str) -> bool) -> Record {
    rec.iter()
        .map(|(k, v)| (k.clone(), mask_named(k, v, &secret)))
        .collect()
}

fn mask_url(url: &str) -> String {
    let Ok(mut u) = Url::parse(url) else {
        return url.to_owned();
    };
    let original: Vec<(String, String)> = u.query_pairs().into_owned().collect();
    let mut params = original.clone();
    let mut changed = false;
    for (k, v) in &original {
        if !SENSITIVE_FIELD_RE.is_match(k) {
            continue;
        }
        // URLSearchParams.set: the first pair of that name takes the value,
        // later pairs of the same name go.
        let mut first = true;
        params.retain_mut(|(name, value)| {
            if name != k {
                return true;
            }
            if first {
                *value = mask(v);
            }
            std::mem::take(&mut first)
        });
        changed = true;
    }
    if !changed {
        return url.to_owned();
    }
    u.query_pairs_mut().clear().extend_pairs(params);
    u.into()
}

/// The value with sensitive string fields masked, and whether any was.
fn mask_json_value(v: Value) -> (Value, bool) {
    match v {
        Value::Array(items) => {
            let mut changed = false;
            let items = items
                .into_iter()
                .map(|x| {
                    let (value, c) = mask_json_value(x);
                    changed |= c;
                    value
                })
                .collect();
            (Value::Array(items), changed)
        }
        Value::Object(map) => {
            let mut changed = false;
            let map = map
                .into_iter()
                .map(|(k, x)| {
                    let (value, c) = match x {
                        Value::String(s) if SENSITIVE_FIELD_RE.is_match(&k) => {
                            (Value::String(mask(&s)), true)
                        }
                        other => mask_json_value(other),
                    };
                    changed |= c;
                    (k, value)
                })
                .collect();
            (Value::Object(map), changed)
        }
        other => (other, false),
    }
}

fn mask_body(ir: &RequestIR) -> Option<String> {
    let body = ir.body.as_deref()?;
    let masked = match ir.body_type {
        BodyType::Json => json_parse(body).and_then(|parsed| {
            let (value, changed) = mask_json_value(parsed);
            // Re-serialize only when something was masked, so untouched bodies keep
            // their exact bytes.
            changed.then(|| json_stringify(&value))
        }),
        // Only the masked values are written anew, every other part stays as it was sent.
        BodyType::Form => Some(
            body.split('&')
                .map(|part| {
                    let (k, v) = part.split_once('=').unwrap_or((part, ""));
                    let decoded =
                        |text: &str| decode_uri_component(text).unwrap_or_else(|| text.to_owned());
                    if v.is_empty() || !SENSITIVE_FIELD_RE.is_match(&decoded(k)) {
                        return part.to_owned();
                    }
                    format!("{k}={}", encode_uri_component(&mask(&decoded(v))))
                })
                .collect::<Vec<_>>()
                .join("&"),
        ),
        BodyType::Text | BodyType::None => None,
    };
    Some(masked.unwrap_or_else(|| body.to_owned()))
}

// Credential-bearing parts of the request (headers, cookies, query params,
// JSON/form body fields) with their values masked. Plain-text bodies are left
// as-is — there's no structure to find a secret in.
fn apply_mask(ir: &RequestIR, on: bool) -> RequestIR {
    if !on {
        return ir.clone();
    }
    RequestIR {
        method: ir.method.clone(),
        url: mask_url(&ir.url),
        headers: mask_record(&ir.headers, |name| {
            SENSITIVE_HEADER_RE.is_match(name) || is_sign_in_key(name)
        }),
        cookies: mask_record(&ir.cookies, sensitive_field),
        cookie_pairs: ir
            .cookie_pairs
            .iter()
            .map(|(k, v)| match v {
                Some(v) => (k.clone(), Some(mask_named(k, v, sensitive_field))),
                // Nothing names it, so it may be a secret.
                None => (mask(k), None),
            })
            .collect(),
        body: mask_body(ir),
        body_type: ir.body_type,
    }
}

/// The fields of a form body as a dictionary, which Python encodes again. `None` when that
/// would send something else: a name that is there twice, a `+` for a space, a part that
/// cannot be decoded.
fn form_record(body: &str) -> Option<Record> {
    if body.contains('+') {
        return None;
    }
    let mut out = Record::new();
    for part in body.split('&').filter(|part| !part.is_empty()) {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let k = decode_uri_component(k)?;
        if out.contains_key(&k) {
            return None;
        }
        set(&mut out, k, decode_uri_component(v)?);
    }
    Some(out)
}

/// `JSON.stringify(v, null, indent)` of a string record.
fn pretty(v: &Record, indent: &str) -> String {
    if v.is_empty() {
        return "{}".into();
    }
    let lines: Vec<String> = v
        .iter()
        .map(|(k, v)| format!("{indent}{}: {}", json_string(k), json_string(v)))
        .collect();
    format!("{{\n{}\n}}", lines.join(",\n"))
}

// A JSON object of string values is already a valid Python dict literal.
fn py_dict(v: &Record) -> String {
    pretty(v, "    ")
}

/// One word of a shell line that is read back as `v`, in a script and pasted. Nothing in
/// it is expanded, so captured values like `$(…)` or backticks stay literal when the user
/// runs the command. Plain quotes, which every shell knows, hold line breaks too.
///
/// Any other control character does not survive a paste: zsh turns a carriage return into
/// a line break, and bash completes a file name at a tab even inside of quotes. Such a
/// value is spelled in the `$'…'` of bash and zsh, with bytes and not `\u`, which the bash
/// of macOS does not know. That bash also takes a `!` there for its history once a quote
/// came before it, so both are spelled as well.
fn shq(v: &str) -> String {
    if !v.contains(|c: char| c.is_control() && c != '\n') {
        return format!("'{}'", v.replace('\'', r"'\''"));
    }
    let mut word = String::from("$'");
    for c in v.chars() {
        match c {
            '\\' => word.push_str(r"\\"),
            '\n' => word.push_str(r"\n"),
            '\r' => word.push_str(r"\r"),
            '\t' => word.push_str(r"\t"),
            c if c.is_control() || matches!(c, '\'' | '!') => {
                for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                    word.push_str(&format!(r"\x{byte:02x}"));
                }
            }
            c => word.push(c),
        }
    }
    word.push('\'');
    word
}

/// The `Cookie` header with every cookie, as the browser sent it.
fn cookie_string(cookies: &[(String, Option<String>)]) -> String {
    cookies
        .iter()
        .map(|(name, value)| match value {
            Some(value) => format!("{name}={value}"),
            None => name.clone(),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Whether this header asks for a compressed answer. The browser reads more encodings than
/// curl, requests and httpx do, and each of them asks for its own when it is left out: the
/// curl of macOS fails at an answer in brotli, requests hands it over unread.
fn asks_compressed(name: &str, value: &str) -> bool {
    let value = value.trim();
    name.eq_ignore_ascii_case("accept-encoding")
        && !value.is_empty()
        && !value.eq_ignore_ascii_case("identity")
}

/// Whether this header is the length of the body, which a client counts by itself. The
/// length 0 of a request without a body stays: curl leaves it out and some servers insist.
fn is_body_length(name: &str, body: Option<&str>) -> bool {
    body.is_some() && name.eq_ignore_ascii_case("content-length")
}

/// Why no code sends a captured request again as it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoReplay {
    /// A script in a page's own HTML. The capture lists it, but only the page was asked for.
    InlineScript,
    /// The capture has only a part of the body, or none of it.
    BodyCut,
    /// The body is no text, and the capture of another tool or of an older Rever, which
    /// keeps it as text, has lost bytes of it.
    BodyNotText,
    /// The body is no text, and only the curl line can hold its bytes.
    BodyBinary,
    /// The body has a NUL, which no argument of a command holds.
    BodyNul,
}

impl NoReplay {
    /// What an agent is told.
    pub fn sentence(self) -> &'static str {
        match self {
            NoReplay::InlineScript => {
                "This is a script inside a page and no request of its own. Export the request of the page."
            }
            NoReplay::BodyCut => {
                "The capture does not hold the whole body of this request, so no code can send it again."
            }
            NoReplay::BodyNotText => {
                "The body of this request is not text and the capture has lost bytes of it, so no code can send it again."
            }
            NoReplay::BodyBinary => {
                "The body of this request is not text, and only the curl command here can send it. Ask for curl."
            }
            NoReplay::BodyNul => {
                "The body of this request has a NUL byte, which a curl command cannot hold. Ask for python or typescript."
            }
        }
    }
}

/// Why code in `lang` would send something else than what `row` is the capture of.
pub fn no_replay(row: &StoredRequest, lang: CodegenLang) -> Option<NoReplay> {
    if row.url.contains("#inline-script-") {
        return Some(NoReplay::InlineScript);
    }
    if row.request_post_data_truncated == Some(true) {
        return Some(NoReplay::BodyCut);
    }
    let binary = row.request_post_data_base64 == Some(true);
    if binary && lang != CodegenLang::Curl {
        return Some(NoReplay::BodyBinary);
    }
    let body = row.request_post_data.as_deref();
    if lang == CodegenLang::Curl && body.is_some_and(|body| body.contains('\0')) {
        return Some(NoReplay::BodyNul);
    }
    // A body that was read as UTF-8 has U+FFFD for what was none. The length does not
    // tell: three lost bytes may make one of these, which has three too.
    if body.is_some_and(|body| body.contains('\u{fffd}')) {
        return Some(NoReplay::BodyNotText);
    }
    (row.body_left_out() || row.body_by_its_length().is_ne()).then_some(NoReplay::BodyCut)
}

pub fn emit_python(raw: &RequestIR, mask_secrets: bool, library: PythonLibrary) -> String {
    let (lib, client_class) = match library {
        PythonLibrary::Httpx => ("httpx", "httpx.Client"),
        PythonLibrary::Requests => ("requests", "requests.Session"),
    };
    let mut ir = apply_mask(raw, mask_secrets);
    let body = ir.body.as_deref();
    ir.headers
        .retain(|k, v| !asks_compressed(k, v) && !is_body_length(k, body));
    // A dictionary holds one cookie of a name. The header holds them all.
    if ir.cookies.len() != ir.cookie_pairs.len() {
        ir.cookies.clear();
        ir.headers
            .insert("Cookie".into(), cookie_string(&ir.cookie_pairs));
    }
    let method = ir.method.to_lowercase();
    let mut lines = vec![
        format!("import {lib}"),
        String::new(),
        format!("s = {client_class}()"),
    ];
    if !ir.headers.is_empty() {
        lines.push(format!("s.headers.update({})", py_dict(&ir.headers)));
    }
    if !ir.cookies.is_empty() {
        lines.push(format!("s.cookies.update({})", py_dict(&ir.cookies)));
    }

    let mut call = format!("resp = s.{method}({}", json_string(&ir.url));
    if let Some(body) = &ir.body {
        let form = match ir.body_type {
            BodyType::Form => form_record(body),
            _ => None,
        };
        // Else the exact text; Content-Type comes from the captured headers.
        let data = form.map_or_else(|| json_string(body), |form| py_dict(&form));
        lines.push(format!("data = {data}"));
        call.push_str(", data=data");
    }
    call.push(')');
    lines.push(call);
    lines.push("print(resp.status_code, resp.text[:500])".into());
    lines.join("\n")
}

pub fn emit_curl(raw: &RequestIR, mask_secrets: bool) -> String {
    // --data-raw: plain --data would read a file when the body starts with "@".
    curl_line(raw, mask_secrets, |body| {
        format!("  --data-raw {}", shq(body))
    })
}

/// The curl line of a request whose body is no text: `request_post_data` is the base64 of
/// its bytes. They reach curl through a pipe, since no argument can hold a NUL.
pub fn binary_curl(input: &CodegenInput, mask_secrets: bool) -> String {
    let ir = build_request_ir(input);
    let line = curl_line(&ir, mask_secrets, |_| "  --data-binary @-".to_owned());
    let base64 = shq(input.request_post_data.unwrap_or_default());
    format!("printf %s {base64} | base64 --decode | {line}")
}

/// `body` writes the option that carries the body.
fn curl_line(raw: &RequestIR, mask_secrets: bool, body: impl Fn(&str) -> String) -> String {
    let ir = apply_mask(raw, mask_secrets);
    let plain = !ir.method.is_empty() && ir.method.bytes().all(|b| b.is_ascii_uppercase());
    let method = if plain {
        ir.method.clone()
    } else {
        shq(&ir.method)
    };
    // The engine escapes these three when it sends, after the capture.
    let url = ir.url.replace('|', "%7C");
    let url = url.replace('{', "%7B").replace('}', "%7D");
    let mut parts = vec![format!("curl -X {method} {}", shq(&url))];
    let mut compressed = false;
    for (k, v) in &ir.headers {
        if asks_compressed(k, v) {
            compressed = true;
            continue;
        }
        if is_body_length(k, ir.body.as_deref()) {
            continue;
        }
        // `name:` with nothing after it takes a header out of the request, `name;` sends
        // it empty.
        let header = if v.trim().is_empty() {
            format!("{k};")
        } else {
            format!("{k}: {v}")
        };
        parts.push(format!("  -H {}", shq(&header)));
    }
    let cookie_str = cookie_string(&ir.cookie_pairs);
    if cookie_str.contains('=') {
        parts.push(format!("  -b {}", shq(&cookie_str)));
    } else if !cookie_str.is_empty() {
        // `-b` takes a text without a `=` for the name of a file.
        parts.push(format!("  -H {}", shq(&format!("cookie: {cookie_str}"))));
    }
    if let Some(sent) = &ir.body {
        parts.push(body(sent));
    }
    for (needed, option) in [
        (compressed, "  --compressed"),
        // curl calls a body a form unless its type is taken out.
        (
            ir.body.is_some() && header_value(&ir.headers, "content-type").is_none(),
            "  -H 'content-type:'",
        ),
        // curl reads brackets as a pattern of many addresses.
        (url.contains(['[', ']']), "  --globoff"),
        // Without it curl waits for the body a HEAD never gets.
        (ir.method == "HEAD", "  --head"),
    ] {
        if needed {
            parts.push(option.into());
        }
    }
    parts.join(" \\\n")
}

pub fn emit_typescript(raw: &RequestIR, mask_secrets: bool) -> String {
    let ir = apply_mask(raw, mask_secrets);
    let mut headers = ir.headers.clone();
    let cookie_str = cookie_string(&ir.cookie_pairs);
    if !cookie_str.is_empty() {
        headers.insert("Cookie".into(), cookie_str);
    }
    let mut lines = vec![
        format!("const res = await fetch({}, {{", json_string(&ir.url)),
        format!("  method: {},", json_string(&ir.method)),
        format!(
            "  headers: {},",
            pretty(&headers, "  ").replace('\n', "\n  ")
        ),
        format!(
            "  credentials: 'include'{}",
            if ir.body.is_some() { "," } else { "" }
        ),
    ];
    if let Some(body) = &ir.body {
        lines.push(format!("  body: {}", json_string(body)));
    }
    lines.push("})".into());
    lines.push("console.log(res.status, await res.text())".into());
    lines.join("\n")
}

pub fn generate_code(input: &CodegenInput, opts: &CodegenOptions) -> String {
    let ir = build_request_ir(input);
    let mask_secrets = opts.mask_secrets.unwrap_or(true);
    match opts.lang {
        CodegenLang::Curl => emit_curl(&ir, mask_secrets),
        CodegenLang::Typescript => emit_typescript(&ir, mask_secrets),
        CodegenLang::Python => {
            emit_python(&ir, mask_secrets, opts.python_library.unwrap_or_default())
        }
    }
}

#[cfg(test)]
mod tests {
    use rever_core::traffic::HOOK_ID;

    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn json_post_headers() -> Headers {
        headers(&[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer supersecrettoken1234567890"),
            ("Cookie", "SESSIONID=abcdef1234567890; theme=dark"),
        ])
    }

    fn json_post(headers: &Headers) -> CodegenInput<'_> {
        CodegenInput {
            method: "post",
            url: "https://api.example.com/v3/order",
            request_headers: Some(headers),
            request_post_data: Some(r#"{"item":"x","qty":2}"#),
        }
    }

    fn opts(lang: CodegenLang) -> CodegenOptions {
        CodegenOptions {
            lang,
            mask_secrets: None,
            python_library: None,
        }
    }

    fn raw(lang: CodegenLang) -> CodegenOptions {
        CodegenOptions {
            mask_secrets: Some(false),
            ..opts(lang)
        }
    }

    const JSON: &[(&str, &str)] = &[("content-type", "application/json")];
    const FORM: &[(&str, &str)] = &[("content-type", "application/x-www-form-urlencoded")];

    fn post<'a>(url: &'a str, headers: &'a Headers, body: &'a str) -> CodegenInput<'a> {
        CodegenInput {
            method: "POST",
            url,
            request_headers: Some(headers),
            request_post_data: Some(body),
        }
    }

    // ── buildRequestIR ──────────────────────────────────────────────────────

    #[test]
    fn splits_out_cookie_header_and_uppercases_method() {
        let h = json_post_headers();
        let ir = build_request_ir(&json_post(&h));
        assert_eq!(ir.method, "POST");
        assert_eq!(ir.headers.get("Cookie"), None);
        assert_eq!(
            ir.cookies.get("SESSIONID").map(String::as_str),
            Some("abcdef1234567890")
        );
        assert_eq!(ir.cookies.get("theme").map(String::as_str), Some("dark"));
    }

    #[test]
    fn determines_body_type_from_content_type() {
        let h = json_post_headers();
        assert_eq!(build_request_ir(&json_post(&h)).body_type, BodyType::Json);
        let form = headers(FORM);
        assert_eq!(
            build_request_ir(&post("u", &form, "a=1&b=2")).body_type,
            BodyType::Form
        );
    }

    // ── generateCode masking ────────────────────────────────────────────────

    #[test]
    fn masks_sensitive_headers_and_cookies_by_default() {
        let h = json_post_headers();
        let py = generate_code(&json_post(&h), &opts(CodegenLang::Python));
        assert!(!py.contains("supersecrettoken1234567890"));
        assert!(!py.contains("abcdef1234567890"));
        assert!(py.contains("Bear…7890")); // masked authorization value
    }

    #[test]
    fn masks_a_sign_in_key_header_by_default() {
        let h = headers(&[
            ("Ocp-Apim-Subscription-Key", "plainwordone"),
            ("X-Auth-Key", "plainwordtwo"),
        ]);
        let curl = generate_code(&json_post(&h), &opts(CodegenLang::Curl));
        assert!(
            curl.to_lowercase().contains("ocp-apim-subscription-key")
                && !curl.contains("plainword"),
            "{curl}"
        );
    }

    #[test]
    fn mask_secrets_false_outputs_raw_values() {
        let h = json_post_headers();
        let py = generate_code(&json_post(&h), &raw(CodegenLang::Python));
        assert!(py.contains("supersecrettoken1234567890"));
    }

    #[test]
    fn masks_token_params_in_url_query() {
        let c = generate_code(
            &CodegenInput {
                method: "GET",
                url: "https://x.io/a?access_token=querysecret123456789&page=2",
                ..CodegenInput::default()
            },
            &opts(CodegenLang::Curl),
        );
        assert!(!c.contains("querysecret123456789"));
        assert!(c.contains("page=2"));
    }

    #[test]
    fn masks_password_and_token_fields_in_json_body() {
        let h = headers(JSON);
        let py = generate_code(
            &post(
                "https://x.io/login",
                &h,
                r#"{"user":"me","password":"hunter2hunter2","nested":{"refresh_token":"rt-0123456789abcdef"}}"#,
            ),
            &opts(CodegenLang::Python),
        );
        assert!(!py.contains("hunter2hunter2"));
        assert!(!py.contains("rt-0123456789abcdef"));
        assert!(py.contains("me"));
    }

    #[test]
    fn masks_sensitive_fields_in_form_body() {
        let h = headers(FORM);
        let c = generate_code(
            &post("https://x.io/login", &h, "user=me&passwd=formsecret999"),
            &opts(CodegenLang::Curl),
        );
        assert!(!c.contains("formsecret999"));
        assert!(c.contains("user=me"));
    }

    #[test]
    fn keeps_non_sensitive_cookie_headers() {
        let h = json_post_headers();
        let py = generate_code(&json_post(&h), &opts(CodegenLang::Python));
        assert!(py.contains("dark")); // theme cookie not masked
    }

    // ── generateCode languages ──────────────────────────────────────────────

    #[test]
    fn python_sends_json_body_as_data_not_as_form() {
        let h = json_post_headers();
        let py = generate_code(&json_post(&h), &raw(CodegenLang::Python));
        assert!(py.contains("import requests"));
        assert!(py.contains(r#"data = "{\"item\":\"x\",\"qty\":2}""#));
        assert!(py.contains("resp = s.post("));
    }

    #[test]
    fn parses_form_body_into_python_dict() {
        let h = headers(FORM);
        let py = generate_code(
            &post("https://x.io/login", &h, "user=me&pw=secret"),
            &raw(CodegenLang::Python),
        );
        assert!(py.contains(r#""user": "me""#));
        assert!(py.contains(r#""pw": "secret""#));
    }

    #[test]
    fn curl_output() {
        let h = json_post_headers();
        let c = generate_code(&json_post(&h), &raw(CodegenLang::Curl));
        assert!(c.contains("curl -X POST"));
        assert!(c.contains("-H 'Content-Type: application/json'"));
        assert!(c.contains("-b 'SESSIONID=abcdef1234567890; theme=dark'"));
        assert!(c.contains(r#"--data-raw '{"item":"x","qty":2}'"#));
    }

    #[test]
    fn curl_single_quotes_values_so_command_substitution_and_backticks_never_run() {
        let h = headers(&[("x-note", "it's `whoami`")]);
        let c = generate_code(
            &post(
                "https://x.io/a?q=$(id)",
                &h,
                r#"{"u":"$(touch /tmp/pwned)"}"#,
            ),
            &raw(CodegenLang::Curl),
        );
        assert!(c.contains("'https://x.io/a?q=$(id)'"));
        assert!(c.contains(r"-H 'x-note: it'\''s `whoami`'"));
        assert!(c.contains(r#"--data-raw '{"u":"$(touch /tmp/pwned)"}'"#));
    }

    #[test]
    fn python_does_not_turn_true_inside_strings_into_python_booleans() {
        let h = headers(&[("x-note", "a: true, b: null")]);
        let py = generate_code(
            &CodegenInput {
                method: "GET",
                url: "https://x.io/",
                request_headers: Some(&h),
                request_post_data: None,
            },
            &raw(CodegenLang::Python),
        );
        assert!(py.contains(r#""x-note": "a: true, b: null""#));
    }

    #[test]
    fn typescript_output() {
        let h = json_post_headers();
        let ts = generate_code(&json_post(&h), &raw(CodegenLang::Typescript));
        assert!(ts.contains("await fetch("));
        assert!(ts.contains(r#"method: "POST""#));
        assert!(ts.contains("credentials: 'include'"));
        assert!(ts.contains("body:"));
    }

    // ── not in the TypeScript suite: whole outputs, checked against the TypeScript ──

    #[test]
    fn full_python_output_matches_typescript() {
        let h = json_post_headers();
        assert_eq!(
            generate_code(&json_post(&h), &opts(CodegenLang::Python)),
            r#"import requests

s = requests.Session()
s.headers.update({
    "Content-Type": "application/json",
    "Authorization": "Bear…7890 (33 chars)"
})
s.cookies.update({
    "SESSIONID": "abcd…7890 (16 chars)",
    "theme": "dark"
})
data = "{\"item\":\"x\",\"qty\":2}"
resp = s.post("https://api.example.com/v3/order", data=data)
print(resp.status_code, resp.text[:500])"#
        );
        let httpx = generate_code(
            &json_post(&h),
            &CodegenOptions {
                python_library: Some(PythonLibrary::Httpx),
                ..raw(CodegenLang::Python)
            },
        );
        assert!(httpx.starts_with("import httpx\n\ns = httpx.Client()\n"));
        assert!(httpx.contains(r#""Authorization": "Bearer supersecrettoken1234567890""#));
    }

    #[test]
    fn full_curl_output_matches_typescript() {
        let h = json_post_headers();
        assert_eq!(
            generate_code(&json_post(&h), &opts(CodegenLang::Curl)),
            r#"curl -X POST 'https://api.example.com/v3/order' \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bear…7890 (33 chars)' \
  -b 'SESSIONID=abcd…7890 (16 chars); theme=dark' \
  --data-raw '{"item":"x","qty":2}'"#
        );
    }

    #[test]
    fn full_typescript_output_matches_typescript() {
        let h = json_post_headers();
        assert_eq!(
            generate_code(&json_post(&h), &opts(CodegenLang::Typescript)),
            r#"const res = await fetch("https://api.example.com/v3/order", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "Authorization": "Bear…7890 (33 chars)",
    "Cookie": "SESSIONID=abcd…7890 (16 chars); theme=dark"
  },
  credentials: 'include',
  body: "{\"item\":\"x\",\"qty\":2}"
})
console.log(res.status, await res.text())"#
        );
        let h = headers(&[
            ("X-Api-Key", "abcdefghijklmnopqrstuvwxyz"),
            ("accept", "*/*"),
        ]);
        let put = CodegenInput {
            method: "put",
            url: "https://x.io/",
            request_headers: Some(&h),
            request_post_data: Some("line1\nline2 \"q\""),
        };
        assert_eq!(
            generate_code(&put, &opts(CodegenLang::Typescript)),
            r#"const res = await fetch("https://x.io/", {
  method: "PUT",
  headers: {
    "X-Api-Key": "abcd…wxyz (26 chars)",
    "accept": "*/*"
  },
  credentials: 'include',
  body: "line1\nline2 \"q\""
})
console.log(res.status, await res.text())"#
        );
    }

    #[test]
    fn request_without_headers_or_body_is_output_as_get() {
        let bare = CodegenInput {
            url: "https://x.io/",
            ..CodegenInput::default()
        };
        assert_eq!(
            generate_code(&bare, &opts(CodegenLang::Python)),
            "import requests\n\ns = requests.Session()\nresp = s.get(\"https://x.io/\")\nprint(resp.status_code, resp.text[:500])"
        );
        assert_eq!(
            generate_code(&bare, &opts(CodegenLang::Typescript)),
            "const res = await fetch(\"https://x.io/\", {\n  method: \"GET\",\n  headers: {},\n  credentials: 'include'\n})\nconsole.log(res.status, await res.text())"
        );
        assert_eq!(
            generate_code(&bare, &opts(CodegenLang::Curl)),
            "curl -X GET 'https://x.io/'"
        );
    }

    #[test]
    fn ir_serializes_with_camel_case_fields() {
        let h = json_post_headers();
        assert_eq!(
            serde_json::to_string(&build_request_ir(&json_post(&h))).unwrap(),
            concat!(
                r#"{"method":"POST","url":"https://api.example.com/v3/order","#,
                r#""headers":{"Content-Type":"application/json","Authorization":"Bearer supersecrettoken1234567890"},"#,
                r#""cookies":{"SESSIONID":"abcdef1234567890","theme":"dark"},"#,
                r#""body":"{\"item\":\"x\",\"qty\":2}","bodyType":"json"}"#
            )
        );
    }

    #[test]
    fn cookies_follow_javascript_object_order_and_same_name_overwrites() {
        let h = headers(&[("cookie", "a=1; noeq; b = x=y ;a=2; 3=c; 1=d")]);
        let ir = build_request_ir(&CodegenInput {
            method: "GET",
            url: "u",
            request_headers: Some(&h),
            request_post_data: None,
        });
        assert_eq!(
            serde_json::to_string(&ir).unwrap(),
            r#"{"method":"GET","url":"u","headers":{},"cookies":{"1":"d","3":"c","a":"2","b":"x=y"},"bodyType":"none"}"#
        );
    }

    #[test]
    fn merges_same_named_query_params_and_masks_the_last_value() {
        let c = generate_code(
            &CodegenInput {
                method: "GET",
                url: "https://x.io/a?access_token=querysecret123456789&page=2&q=a b&access_token=zzzzzzzzzzzzzzzzzz&k=short",
                ..CodegenInput::default()
            },
            &opts(CodegenLang::Curl),
        );
        assert_eq!(
            c,
            "curl -X GET 'https://x.io/a?access_token=zzzz%E2%80%A6zzzz+%2818+chars%29&page=2&q=a+b&k=short'"
        );
    }

    #[test]
    fn keeps_url_and_json_body_byte_for_byte_when_nothing_to_mask() {
        let h = headers(JSON);
        let c = generate_code(
            &post(
                "https://x.io/login?q=a b",
                &h,
                r#"{"user": "me",  "n":1.0}"#,
            ),
            &opts(CodegenLang::Curl),
        );
        assert_eq!(
            c,
            "curl -X POST 'https://x.io/login?q=a b' \\\n  -H 'content-type: application/json' \\\n  --data-raw '{\"user\": \"me\",  \"n\":1.0}'"
        );
        // Not JSON despite the content type: left alone.
        let broken = generate_code(
            &post("https://x.io/", &h, r#"{"password": oops"#),
            &opts(CodegenLang::Curl),
        );
        assert!(broken.ends_with(r#"--data-raw '{"password": oops'"#));
    }

    #[test]
    fn reserializes_masked_json_body_like_javascript() {
        let h = headers(JSON);
        let c = generate_code(
            &post(
                "https://x.io/login",
                &h,
                r#"{"user":"me", "n":1.0,"password":"hunter2hunter2","nested":{"refresh_token":"rt-0123456789abcdef","7":true,"list":[{"apiKey":"k-123456789012"},{"apiKey":5}]}}"#,
            ),
            &opts(CodegenLang::Curl),
        );
        assert!(c.ends_with(
            r#"--data-raw '{"user":"me","n":1,"password":"hunt…ter2 (14 chars)","nested":{"7":true,"refresh_token":"rt-0…cdef (19 chars)","list":[{"apiKey":"k-12…9012 (14 chars)"},{"apiKey":5}]}}'"#
        ));
    }

    #[test]
    fn writes_numbers_in_masked_json_body_as_javascript_does() {
        // Expected text is the TypeScript's output for the same body.
        let h = headers(JSON);
        let c = generate_code(
            &post(
                "https://x.io/",
                &h,
                r#"{"password":"hunter2hunter2","id":12345678901234567890,"a":1e21,"b":0.000001,"c":1e-7,"d":1.5e300,"e":123456789012345680000,"f":-0,"g":1e16,"h":9007199254740993,"i":0.12345678901234567,"j":-1e20,"k":1.0e5,"l":37.566535012345678,"m":0.00001234,"n":-0.0000012}"#,
            ),
            &opts(CodegenLang::Curl),
        );
        assert!(
            c.ends_with(
                r#"--data-raw '{"password":"hunt…ter2 (14 chars)","id":12345678901234567000,"a":1e+21,"b":0.000001,"c":1e-7,"d":1.5e+300,"e":123456789012345680000,"f":0,"g":10000000000000000,"h":9007199254740992,"i":0.12345678901234566,"j":-100000000000000000000,"k":100000,"l":37.566535012345675,"m":0.00001234,"n":-0.0000012}'"#
            ),
            "{c}"
        );
    }

    #[test]
    fn a_masked_form_keeps_its_other_fields_as_they_were_sent() {
        let h = headers(FORM);
        let c = generate_code(
            &post(
                "https://x.io/login",
                &h,
                "user=me+you&passwd=formsecret999&x=%zz&empty&=v&a%20b=c%26d",
            ),
            &opts(CodegenLang::Curl),
        );
        assert!(c.ends_with(
            "--data-raw 'user=me+you&passwd=form%E2%80%A6t999%20(13%20chars)&x=%zz&empty&=v&a%20b=c%26d'"
        ));
        // Nothing sensitive: the form body keeps its exact bytes.
        let plain = generate_code(
            &post("https://x.io/", &h, "user=me+you&x=%zz"),
            &opts(CodegenLang::Curl),
        );
        assert!(plain.ends_with("--data-raw 'user=me+you&x=%zz'"));
    }

    #[test]
    fn python_dict_for_form_body_holds_decoded_values_in_object_order() {
        let h = headers(FORM);
        let py = generate_code(
            &post(
                "https://x.io/login",
                &h,
                "user=me%2Byou&2=b&empty&1=a&a%20b=c%26d",
            ),
            &raw(CodegenLang::Python),
        );
        assert!(py.contains(
            "data = {\n    \"1\": \"a\",\n    \"2\": \"b\",\n    \"user\": \"me+you\",\n    \"empty\": \"\",\n    \"a b\": \"c&d\"\n}\n"
        ));
    }

    #[test]
    fn safely_outputs_non_uppercase_method_and_unparsable_url() {
        let c = generate_code(
            &CodegenInput {
                method: "m-search",
                url: "not a url?token=abcdefghijklmnop",
                request_headers: None,
                request_post_data: Some("plain @text"),
            },
            &opts(CodegenLang::Curl),
        );
        assert_eq!(
            c,
            "curl -X 'M-SEARCH' 'not a url?token=abcdefghijklmnop' \\\n  --data-raw 'plain @text' \\\n  -H 'content-type:'"
        );
    }

    #[test]
    fn matches_sensitive_names_case_insensitively() {
        assert!(SENSITIVE_HEADER_RE.is_match("AUTHORIZATION"));
        assert!(SENSITIVE_HEADER_RE.is_match("x-csrf-token"));
        // Anchored: a header that merely contains a sensitive name is not masked.
        assert!(!SENSITIVE_HEADER_RE.is_match("x-authorization-hint"));
        assert!(SENSITIVE_FIELD_RE.is_match("userPassWd"));
        assert!(SENSITIVE_FIELD_RE.is_match("PHPSESSID"));
        assert!(!SENSITIVE_FIELD_RE.is_match("theme"));
    }

    #[test]
    fn no_language_loses_a_cookie() {
        let cookies = "sid=1; theme=dark; sid=2; seen";
        let h = headers(&[("accept", "*/*"), ("cookie", cookies)]);
        let request = CodegenInput {
            url: "https://x.io/",
            request_headers: Some(&h),
            ..CodegenInput::default()
        };
        let whole = [
            CodegenLang::Python,
            CodegenLang::Typescript,
            CodegenLang::Curl,
        ];
        for lang in whole {
            let code = generate_code(&request, &raw(lang));
            assert!(code.contains(cookies), "{code}");
        }
        // The text of the one without a name may be a secret.
        for lang in whole {
            let code = generate_code(&request, &opts(lang));
            assert!(
                code.contains("sid=****; theme=dark; sid=****; ****"),
                "{code}"
            );
        }
        // As a file name `-b` would read it from the disk.
        let h = headers(&[("cookie", "seen")]);
        let request = CodegenInput {
            request_headers: Some(&h),
            ..request
        };
        assert_eq!(
            generate_code(&request, &raw(CodegenLang::Curl)),
            "curl -X GET 'https://x.io/' \\\n  -H 'cookie: seen'"
        );
    }

    #[test]
    fn a_form_field_that_is_sent_twice_stays_twice() {
        let h = headers(FORM);
        let request = post("https://x.io/", &h, "ids=1&ids=2&passwd=formsecret999");
        let py = generate_code(&request, &raw(CodegenLang::Python));
        assert!(
            py.contains(r#"data = "ids=1&ids=2&passwd=formsecret999""#),
            "{py}"
        );
        for lang in [CodegenLang::Python, CodegenLang::Curl] {
            let code = generate_code(&request, &opts(lang));
            assert!(code.contains("ids=1&ids=2&passwd=form"), "{code}");
            assert!(!code.contains("formsecret999"), "{code}");
        }
    }

    #[test]
    fn python_sends_a_form_it_cannot_encode_again_as_it_was() {
        let h = headers(FORM);
        for body in ["q=hello+world", "x=%zz&a=1", "ids=1&ids=2"] {
            let request = post("https://x.io/", &h, body);
            let py = generate_code(&request, &raw(CodegenLang::Python));
            assert!(py.contains(&format!("data = \"{body}\"\n")), "{py}");
        }
    }

    #[test]
    fn only_a_request_that_is_there_whole_is_sent_again() {
        let row = |id: &str, method: &str, body: Option<&str>, h: &[(&str, &str)]| StoredRequest {
            request_id: id.to_owned(),
            method: method.to_owned(),
            request_post_data: body.map(str::to_owned),
            request_headers: Some(headers(h)),
            ..StoredRequest::default()
        };
        let typed = [("content-type", "application/json")];
        let check = |row: &StoredRequest| no_replay(row, CodegenLang::Python);
        // A rule answered it: the capture never saw a body.
        let held = format!("{HOOK_ID}4");
        assert_eq!(
            check(&row(&held, "POST", None, &typed)),
            Some(NoReplay::BodyCut)
        );
        assert_eq!(check(&row(&held, "GET", None, &typed)), None);
        // The fence held it, and the engine read that there is none.
        let fenced = StoredRequest {
            status: Some(204),
            ..row(&held, "DELETE", None, &typed)
        };
        assert_eq!(check(&fenced), None);
        // It went out: its length says whether the body is whole.
        assert_eq!(check(&row("9", "DELETE", None, &typed)), None);
        let long = [("content-length", "4")];
        assert_eq!(
            check(&row("9", "POST", Some("a"), &long)),
            Some(NoReplay::BodyCut)
        );
        // Lost bytes, whatever the length says: F0 9F 98 41 is as long as its text here.
        let whole = [("content-length", "4")];
        for h in [&whole[..], &[("content-length", "2")], &[]] {
            let lost = row("9", "POST", Some("\u{fffd}A"), h);
            assert_eq!(check(&lost), Some(NoReplay::BodyNotText));
        }
    }

    #[test]
    fn python_asks_for_the_encodings_its_library_reads() {
        let h = headers(&[
            ("accept-encoding", "gzip, deflate, br, zstd"),
            ("content-length", "1"),
            ("content-type", "text/plain"),
            (":authority", "x.io"),
            ("x-tag", "1\n2"),
        ]);
        let py = generate_code(&post("https://x.io/", &h, "x"), &raw(CodegenLang::Python));
        let kept = "s.headers.update({\n    \"content-type\": \"text/plain\",\n    \"x-tag\": \"1, 2\"\n})";
        assert!(py.contains(kept), "{py}");
    }

    // ── the curl line in a real shell ───────────────────────────────────────

    /// `ok`, compressed by gzip.
    const GZIP_OK: &[u8] =
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xcb\xcf\x06\x00\x47\xdd\xdc\x79\x02\x00\x00\x00";

    /// Take one request and answer it with `ok`, compressed when curl asks for that. Gives
    /// the lines of its head and its body.
    fn take_one(listener: &std::net::TcpListener) -> (Vec<String>, String) {
        use std::io::{Read, Write};
        let (mut stream, _) = listener.accept().unwrap();
        let (mut arrived, mut chunk) = (Vec::new(), [0; 4096]);
        loop {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0, "curl hung up");
            arrived.extend_from_slice(&chunk[..read]);
            let text = String::from_utf8_lossy(&arrived);
            let Some((head, body)) = text.split_once("\r\n\r\n") else {
                continue;
            };
            let lines: Vec<String> = head.split("\r\n").map(str::to_owned).collect();
            let lower: Vec<String> = lines.iter().map(|line| line.to_lowercase()).collect();
            let length = lower
                .iter()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |length| length.parse().unwrap());
            if body.len() < length {
                continue;
            }
            let zipped = lower
                .iter()
                .any(|line| line.starts_with("accept-encoding: ") && line.contains("gzip"));
            let (encoding, answer) = if zipped {
                ("Content-Encoding: gzip\r\n", GZIP_OK)
            } else {
                ("", &b"ok"[..])
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\n{encoding}Content-Length: {}\r\nConnection: close\r\n\r\n",
                answer.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(answer).unwrap();
            return (lines, body.to_owned());
        }
    }

    /// [`run_in`] for the two shells a line is pasted into.
    fn run_in_shells(pairs: &[(&str, &str)], body: Option<&str>) -> Vec<(Vec<String>, String)> {
        run_in(&["/bin/bash", "/bin/zsh"], pairs, body)
    }

    /// Run the curl line of a request in `shells`, as far as they are there, against a
    /// local server. Gives what arrived from each. curl has to read the answer.
    fn run_in(
        shells: &[&str],
        pairs: &[(&str, &str)],
        body: Option<&str>,
    ) -> Vec<(Vec<String>, String)> {
        let shells = shells
            .iter()
            .filter(|shell| std::path::Path::new(shell).exists());
        let mut arrived = Vec::new();
        for shell in shells {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/x", listener.local_addr().unwrap());
            let request_headers = headers(pairs);
            let request = CodegenInput {
                method: if body.is_some() { "POST" } else { "GET" },
                url: &url,
                request_headers: Some(&request_headers),
                request_post_data: body,
            };
            let line = generate_code(&request, &raw(CodegenLang::Curl));
            // What a paste changes: of all control characters only a line break may be there.
            let changed = |c: char| c.is_control() && c != '\n';
            assert!(!line.contains(changed), "{line}");
            let server = std::thread::spawn(move || take_one(&listener));
            // The settings of whoever runs the tests stay out of it: `-q` for curl, `-f` for
            // zsh and `BASH_ENV` for bash.
            let line = line.replacen("curl ", "curl -q -sS --max-time 20 ", 1);
            let output = std::process::Command::new(shell)
                .args([if shell.ends_with("zsh") { "-fc" } else { "-c" }, &line])
                .env_remove("BASH_ENV")
                .env("NO_PROXY", "*")
                .output()
                .unwrap();
            assert!(output.status.success(), "{shell}: {line}\n{output:?}");
            assert_eq!(output.stdout, b"ok", "{shell}: {line}");
            arrived.push(server.join().unwrap());
        }
        assert!(!arrived.is_empty(), "no shell to run the line in");
        arrived
    }

    #[test]
    #[cfg_attr(windows, ignore = "Windows has no shell in /bin")]
    fn curl_sends_an_upload_with_its_carriage_returns_from_a_shell() {
        let body = "--b1\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n\
            it's !new $HOME `id` \\n 100%\u{85}\u{7f}\r\n--b1\r\n\
            Content-Disposition: form-data; name=\"file\"; filename=\"a.csv\"\r\n\
            Content-Type: text/csv\r\n\r\nid\tname\n1\t\u{d55c}!\n\r\n--b1--\r\n";
        let kind = "multipart/form-data; boundary=b1";
        for (head, sent) in run_in_shells(&[("content-type", kind)], Some(body)) {
            assert_eq!(sent, body);
            assert!(head.contains(&format!("content-type: {kind}")), "{head:?}");
        }
    }

    #[test]
    #[cfg_attr(windows, ignore = "Windows has no shell in /bin")]
    fn a_body_of_several_lines_runs_in_a_shell_that_knows_only_plain_quotes() {
        let body = "{\n  \"a\": \"it's !new $HOME\"\n}";
        for (_, sent) in run_in(&["/bin/sh", "/bin/dash", "/bin/zsh"], &[], Some(body)) {
            assert_eq!(sent, body);
        }
    }

    #[test]
    #[cfg_attr(windows, ignore = "Windows has no shell in /bin")]
    fn curl_sends_both_cookies_of_one_name_from_a_shell() {
        let cookies = "sid=of-the-site; theme=dark; sid=of-the-app";
        for (head, _) in run_in_shells(&[("cookie", cookies)], None) {
            assert!(head.contains(&format!("Cookie: {cookies}")), "{head:?}");
        }
        // Both values are masked when the line is made to be shared.
        let secrets = headers(&[("cookie", "sid=abcdef1234567890; sid=zyxwvu0987654321")]);
        let shared = CodegenInput {
            url: "https://x.io/",
            request_headers: Some(&secrets),
            ..CodegenInput::default()
        };
        assert_eq!(
            generate_code(&shared, &opts(CodegenLang::Curl)),
            "curl -X GET 'https://x.io/' \\\n  -b 'sid=abcd…7890 (16 chars); sid=zyxw…4321 (16 chars)'"
        );
    }

    #[test]
    #[cfg_attr(windows, ignore = "Windows has no shell in /bin")]
    fn curl_sends_an_empty_header_empty_from_a_shell() {
        for (head, _) in run_in_shells(&[("x-empty", ""), ("accept", " "), ("x-full", "1")], None) {
            for line in ["x-empty:", "accept:", "x-full: 1"] {
                assert!(head.iter().any(|sent| sent == line), "{line} in {head:?}");
            }
        }
    }

    #[test]
    #[cfg_attr(windows, ignore = "Windows has no shell in /bin")]
    fn curl_asks_a_shell_for_encodings_it_can_read() {
        let browser = "gzip, deflate, br, zstd";
        for (head, _) in run_in_shells(&[("accept-encoding", browser)], None) {
            let asked: Vec<&String> = head
                .iter()
                .filter(|line| line.to_lowercase().starts_with("accept-encoding:"))
                .collect();
            assert_eq!(asked.len(), 1, "{head:?}");
            assert!(!asked[0].ends_with(browser), "{head:?}");
        }
        // Asked for as it is stored, as for a range of a file.
        for (head, _) in run_in_shells(&[("accept-encoding", "identity")], None) {
            assert!(
                head.contains(&"accept-encoding: identity".to_owned()),
                "{head:?}"
            );
        }
    }
}
