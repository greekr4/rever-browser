//! The request a machine check found something with, kept on its finding: later the app can
//! run that one check again without a scan ("Check again"), and [`Checked`] is what came of it.
//!
//! The findings file is no place for a login or for somebody's data. A request that signs
//! in with a header or holds something private is therefore not kept at all, and the finding
//! says that it needs a scan ([`NeedsScan`]).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use rever_analysis::endpoint_template::{is_id, template_path};
use rever_core::secret_scan::{
    is_secret_named_header, is_sensitive_header, mask_body_secrets, mask_url_secrets, redact,
};
use rever_core::traffic::{Headers, StoredRequest, mime_of};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::{Url, form_urlencoded};

use crate::findings::mask_pii;

/// The headers that are kept: what the server reads the body by and what it lets a page of
/// its own do. Everything else is left out, a header nobody knows may be a login.
const KEPT_HEADERS: [&str; 7] = [
    "accept",
    "accept-language",
    "content-type",
    "next-action",
    "origin",
    "user-agent",
    "x-requested-with",
];

/// The checks that can run again. The findings file names one as text, and no other tool is
/// started for it. Not among them: idor_probe takes a second login, jwt_probe and
/// oauth_probe judge the captured request itself, websocket_probe opens a socket, and
/// payload_probe gives no verdict.
pub const CHECKS: [&str; 17] = [
    "cache_poison_probe",
    "cmd_probe",
    "cors_probe",
    "crlf_test",
    "csrf_probe",
    "file_upload_probe",
    "graphql_probe",
    "host_header_probe",
    "http_smuggling_probe",
    "noauth_probe",
    "nosqli_probe",
    "open_redirect_probe",
    "race_probe",
    "sqli_probe",
    "ssrf_probe",
    "ssti_probe",
    "xxe_probe",
];

/// The longest body that is kept, in bytes: a finding stands in a file that is written whole.
const MAX_BODY: usize = 64 * 1024;

/// The longest answer that can be compared, in bytes: rever-tools-http reads no more of one.
pub const MAX_ANSWER: usize = 512 * 1024;

/// Why a finding of a machine check cannot be checked again without a scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NeedsScan {
    /// The check compares two logins.
    SecondLogin,
    /// The request signs in with a header, and the browser holds only cookies.
    SignIn,
    /// The request holds a secret or personal data.
    Private,
    /// The request or its answer was not captured whole, is too long or is no text, or the
    /// check is none of [`CHECKS`].
    NotKept,
}

/// What a machine check started from, and what was answered.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KeptRequest {
    pub tool: String,
    /// The parameter as the tool takes it, a form name still encoded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
    /// The check had fired. Without it there was only a candidate.
    pub hit: bool,
    pub method: String,
    pub url: String,
    pub headers: Headers,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub status: Option<u16>,
    pub answer: AnswerKind,
    /// The request carried a cookie. The cookie itself is not kept.
    pub signed_in: bool,
    /// The addresses a race check read for the effect of the call.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs_scan: Option<NeedsScan>,
}

impl KeptRequest {
    /// The captured request `row` that `tool` started from.
    pub fn of(row: &StoredRequest, tool: &str, param: Option<&str>) -> Self {
        let kept = Self {
            tool: tool.to_owned(),
            method: row.method.to_ascii_uppercase(),
            status: row.status,
            signed_in: headers_of(row)
                .any(|(name, value)| name.eq_ignore_ascii_case("cookie") && !value.is_empty()),
            needs_scan: needs_scan(row, tool),
            ..Self::default()
        };
        if kept.needs_scan.is_some() {
            return kept;
        }
        let empty = Headers::default();
        let answered = row.response_headers.as_ref().unwrap_or(&empty);
        let location = answered
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("location"));
        Self {
            param: param.map(str::to_owned),
            url: row.url.clone(),
            headers: headers_of(row)
                .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
                .filter(|(name, _)| KEPT_HEADERS.contains(&name.as_str()))
                .collect(),
            body: row.request_post_data.clone(),
            answer: AnswerKind::of(
                row.status.unwrap_or_default(),
                &mime_of(answered),
                location.map(|(_, to)| to.as_str()),
                row.response_body.as_deref().unwrap_or_default(),
            ),
            ..kept
        }
    }

    /// Nothing of the request but what it was for, and why it takes a scan.
    pub fn not_kept(tool: &str, why: NeedsScan) -> Self {
        Self {
            tool: tool.to_owned(),
            needs_scan: Some(why),
            ..Self::default()
        }
    }

    /// With what the check said: whether it fired (`hit`), and in the `result` of a race
    /// check the addresses it read.
    pub fn found(mut self, hit: bool, result: &str) -> Self {
        self.hit = hit;
        if self.tool == "race_probe" && self.needs_scan.is_none() {
            let result: Value = serde_json::from_str(result).unwrap_or_default();
            // The result names a read without its query, and that may be another page.
            if result["readsWithQuery"] != 0 {
                return Self::not_kept(&self.tool, NeedsScan::NotKept);
            }
            let read = result["read"].as_array().into_iter().flatten();
            self.reads = read
                .filter_map(|address| address.as_str()?.strip_prefix("GET "))
                .map(str::to_owned)
                .collect();
            if self.reads.iter().any(|path| is_private(path)) {
                return Self::not_kept(&self.tool, NeedsScan::Private);
            }
        }
        self
    }

    /// Whether checking again sends something that writes: the check does it whatever the
    /// request was, or the request itself is a write.
    pub fn writes(&self) -> bool {
        const WRITE: [&str; 4] = [
            "file_upload_probe",
            "http_smuggling_probe",
            "race_probe",
            "xxe_probe",
        ];
        WRITE.contains(&self.tool.as_str()) || !rever_scope::fence::is_read(&self.method)
    }
}

fn headers_of(row: &StoredRequest) -> impl Iterator<Item = (&String, &String)> {
    row.request_headers.iter().flatten()
}

fn needs_scan(row: &StoredRequest, tool: &str) -> Option<NeedsScan> {
    if tool == "idor_probe" {
        return Some(NeedsScan::SecondLogin);
    }
    let signs_in = |name: &str| {
        !name.eq_ignore_ascii_case("cookie")
            && (is_sensitive_header(name) || is_secret_named_header(name))
    };
    if headers_of(row).any(|(name, _)| signs_in(name)) {
        return Some(NeedsScan::SignIn);
    }
    let body = row.request_post_data.as_deref().unwrap_or_default();
    let long = |answer: &String| answer.len() > MAX_ANSWER;
    // Nobody can judge what a body holds that is no text, a picture for example.
    let cut = row.check_body_is_whole().is_err()
        || row.request_post_data_base64 == Some(true)
        || row.response_body.as_ref().is_some_and(long)
        || row.response_body_truncated == Some(true)
        || row.response_body_base64 == Some(true)
        || row.response_body_error.is_some();
    // A 304 says what the browser had, and a 101 is a socket.
    let answered = row
        .status
        .is_some_and(|status| ![0, 101, 304].contains(&status));
    if cut || !answered || body.len() > MAX_BODY || !CHECKS.contains(&tool) {
        return Some(NeedsScan::NotKept);
    }
    let masked = matches!(mask_url_secrets(&row.url), Cow::Owned(_))
        || matches!(mask_body_secrets(body), Cow::Owned(_));
    (masked || is_private(&row.url) || is_private(body)).then_some(NeedsScan::Private)
}

/// Whether `text` holds a secret or personal data, written as it is or as a form writes it.
fn is_private(text: &str) -> bool {
    let named = |text: &str| mask_pii(text) != text || redact(text) != text;
    named(text)
        || form_urlencoded::parse(text.as_bytes())
            .any(|(name, value)| named(&name) || named(&value))
}

/// How an answer looks: its media type and marks of what it has. The marks are hashes, so no
/// word of the answer is kept. The same request of the same signed-in user is answered in
/// the same way; a sign-in page and an error that come as a 200 are not.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AnswerKind {
    mime: String,
    holds: BTreeSet<String>,
}

impl AnswerKind {
    /// `mime` without its parameters. `location` is where a redirect goes.
    pub fn of(status: u16, mime: &str, location: Option<&str>, body: &str) -> Self {
        let parsed = serde_json::from_str::<Value>(body).ok();
        let holds = match (location, parsed) {
            (Some(to), _) if (300..400).contains(&status) => vec![format!("to {}", place_of(to))],
            _ if body.trim().is_empty() => vec!["empty".to_owned()],
            (_, Some(json)) => {
                // A bare value has no field to tell it by.
                let mut marks = match &json {
                    Value::Null => vec!["null".to_owned()],
                    Value::Bool(_) => vec!["bool".to_owned()],
                    Value::Number(_) => vec!["number".to_owned()],
                    Value::String(text) => vec![first_letters(text)],
                    Value::Array(_) | Value::Object(_) => Vec::new(),
                };
                marks_of_json("", &json, 0, &mut marks);
                marks
            }
            _ if is_html(mime, body) => marks_of_page(body),
            _ => vec![first_letters(body)],
        };
        Self {
            mime: mime.to_owned(),
            holds: holds.iter().map(|what| hash(what)).collect(),
        }
    }

    /// Whether this answer has all that the `kept` one had. It may have more.
    pub fn fits(&self, kept: &Self) -> bool {
        self.mime == kept.mime && self.holds.is_superset(&kept.holds)
    }
}

/// Whether an answer asks for a login. A 403 may as well be a rule against this one call.
pub fn asks_to_sign_in(status: u16, location: Option<&str>, body: &str) -> bool {
    static PLACE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)log[-_]?in|sign[-_]?in|/auth|/sso").expect("built-in pattern compiles")
    });
    match location {
        Some(to) if (300..400).contains(&status) => PLACE.is_match(&place_of(to)),
        _ => status == 401 || (status != 403 && PASSWORD_FIELD.is_match(body)),
    }
}

static PASSWORD_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<input[^>]*\btype\s*=\s*["']?password"#).expect("built-in pattern compiles")
});

fn is_html(mime: &str, body: &str) -> bool {
    let start = body.trim_start().get(..14).unwrap_or(body);
    mime.contains("html") || start.to_ascii_lowercase().starts_with("<!doctype html")
}

/// The mark of a text: its numbers differ from day to day, how it starts does not.
fn first_letters(text: &str) -> String {
    let letters = text.chars().filter(|c| c.is_alphabetic());
    format!("text {}", letters.take(40).collect::<String>())
}

/// The path of an address, its ids folded.
fn place_of(address: &str) -> String {
    let path = Url::parse(address).map_or_else(
        |_| {
            let end = address.find(['?', '#']).unwrap_or(address.len());
            address.get(..end).unwrap_or(address).to_owned()
        },
        |url| url.path().to_owned(),
    );
    template_path(&path)
}

/// The marks of `value`, which stands at `path`: that it is a list or an object and has
/// something in it, and what [`marks_of_fields`] says of an object. An API often puts its
/// answer under one name, so it looks into the objects in an object too.
fn marks_of_json(path: &str, value: &Value, depth: usize, marks: &mut Vec<String>) {
    const DEPTH: usize = 3;
    match value {
        // Its rows differ.
        Value::Array(items) => {
            marks.push(format!("list {path}"));
            if !items.is_empty() {
                marks.push(format!("rows {path}"));
            }
        }
        Value::Object(fields) => {
            marks.push(format!("object {path}"));
            marks.extend(marks_of_fields(path, fields));
            if depth < DEPTH {
                // A map by id has other fields tomorrow.
                for (name, value) in fields.iter().filter(|(name, _)| !is_id(name)).take(40) {
                    marks_of_json(&format!("{path}/{name}"), value, depth + 1, marks);
                }
            }
        }
        // A balance may be 0 today.
        Value::Number(_) => marks.push(format!("field {path}")),
        Value::String(text) if !text.is_empty() => marks.push(format!("field {path}")),
        Value::Bool(true) => marks.push(format!("field {path}")),
        Value::String(_) | Value::Bool(false) | Value::Null => (),
    }
}

fn plain_name(name: &str) -> String {
    name.replace(['_', '-'], "").to_ascii_lowercase()
}

/// Whether one of the `fields` of an answer tells of an error.
pub fn has_error(fields: &Map<String, Value>) -> bool {
    const ERROR: [&str; 5] = ["err", "error", "errormessage", "errors", "exception"];
    let nothing = [
        json!(null),
        json!(false),
        json!(0),
        json!(""),
        json!([]),
        json!({}),
    ];
    fields
        .iter()
        .any(|(name, value)| ERROR.contains(&plain_name(name).as_str()) && !nothing.contains(value))
}

/// What the fields that name a state say, and that there is no error.
fn marks_of_fields(path: &str, fields: &Map<String, Value>) -> Vec<String> {
    /// The answer to somebody who is signed out differs in these alone, in some APIs.
    const STATE: [&str; 12] = [
        "authenticated",
        "code",
        "errno",
        "errorcode",
        "isloggedin",
        "loggedin",
        "ok",
        "result",
        "resultcode",
        "status",
        "statuscode",
        "success",
    ];
    let mut marks: Vec<String> = fields
        .iter()
        .filter(|(name, value)| {
            STATE.contains(&plain_name(name).as_str()) && !value.is_object() && !value.is_array()
        })
        .map(|(name, value)| format!("state {path}/{name} {value}"))
        .collect();
    if !has_error(fields) {
        marks.push(format!("no error {path}"));
    }
    marks
}

/// The title of a page, and what tells one for a signed-in user from the other one.
fn marks_of_page(body: &str) -> Vec<String> {
    static TITLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("built-in pattern compiles")
    });
    static SIGN_OUT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:log|sign)[-_\s]?out|로그아웃").expect("built-in pattern compiles")
    });
    let mut marks = vec!["page".to_owned()];
    if let Some(title) = TITLE.captures(body).and_then(|found| found.get(1)) {
        // `Inbox (3)` is `Inbox (4)` later.
        let letters = title.as_str().chars().filter(|c| c.is_alphabetic());
        marks.push(format!("title {}", letters.collect::<String>()));
    }
    if !PASSWORD_FIELD.is_match(body) {
        marks.push("no password field".to_owned());
    }
    if SIGN_OUT.is_match(body) {
        marks.push("sign out".to_owned());
    }
    marks
}

/// FNV-1a.
fn hash(text: &str) -> String {
    let hash = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{hash:016x}")
}

/// What checking one finding again came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckResult {
    StillThere,
    /// The scan had found a sign that proves nothing, and the check found that sign again.
    SameSign,
    /// The unchanged request was answered as before, and the check found nothing.
    NotFound,
    // The others say why it could not be checked.
    SignedOut,
    Refused,
    Down,
    Moved,
    OtherAnswer,
    NotAllowed,
    Unclear,
}

impl CheckResult {
    /// For a report.
    fn words(self) -> &'static str {
        match self {
            Self::StillThere => "still there",
            Self::SameSign => "the same sign is still there",
            Self::NotFound => "not found this time",
            Self::SignedOut => "could not check, the login had ended",
            Self::Refused => "could not check, the server refused the unchanged request",
            Self::Down => "could not check, the server did not answer or had an error",
            Self::Moved => "could not check, the page was not there any more",
            Self::OtherAnswer => "could not check, the unchanged request had another answer",
            Self::NotAllowed => "could not check, a scan may not send this request there",
            Self::Unclear => "could not check, the check gave no clear result",
        }
    }
}

/// The last time a finding was checked again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checked {
    pub result: CheckResult,
    /// Epoch milliseconds.
    pub at: u64,
}

impl Checked {
    /// `not found this time (2026-12-24 10:12 UTC)`
    pub(crate) fn line(self) -> String {
        let at = rever_core::time::to_iso_string(self.at).unwrap_or_default();
        let minute = at.get(..16).unwrap_or(&at).replace('T', " ");
        format!("{} ({minute} UTC)", self.result.words())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Option<Headers> {
        let pairs = pairs
            .iter()
            .map(|(name, value)| ((*name).into(), (*value).into()));
        Some(pairs.collect())
    }

    /// A signed-in search that was answered with a list.
    fn row() -> StoredRequest {
        StoredRequest {
            url: "http://localhost:3000/api/items?q=tea".to_owned(),
            method: "get".to_owned(),
            status: Some(200),
            request_headers: headers(&[
                ("Cookie", "sid=SECRET-COOKIE"),
                ("Accept", "application/json"),
                ("X-Client", "SOMETHING"),
                ("Referer", "http://localhost:3000/home"),
            ]),
            response_headers: headers(&[("Content-Type", "application/json; charset=utf-8")]),
            response_body: Some(r#"{"items":[1],"user":"Kim"}"#.to_owned()),
            ..StoredRequest::default()
        }
    }

    fn needs(change: impl FnOnce(&mut StoredRequest)) -> Option<NeedsScan> {
        let mut row = row();
        change(&mut row);
        let kept = KeptRequest::of(&row, "sqli_probe", Some("q"));
        if kept.needs_scan.is_some() {
            assert_eq!((kept.url.as_str(), &kept.body), ("", &None));
            assert!(kept.headers.is_empty() && kept.param.is_none());
        }
        kept.needs_scan
    }

    #[test]
    fn a_kept_request_has_no_cookie_and_only_headers_that_are_known() {
        let kept = KeptRequest::of(&row(), "sqli_probe", Some("q"));
        assert_eq!((kept.signed_in, kept.needs_scan), (true, None));
        assert_eq!((kept.method.as_str(), kept.status), ("GET", Some(200)));
        assert_eq!(kept.headers.keys().collect::<Vec<_>>(), ["accept"]);
        let text = serde_json::to_string(&kept).unwrap();
        for word in [
            "SECRET-COOKIE",
            "SOMETHING",
            "ookie",
            "/home",
            "Kim",
            "items\"",
        ] {
            assert!(!text.contains(word), "{word} in {text}");
        }
        assert_eq!(serde_json::from_str::<KeptRequest>(&text).unwrap(), kept);
    }

    #[test]
    fn a_login_in_a_header_is_never_kept() {
        for name in [
            "Authorization",
            "X-Api-Key",
            "x-csrf-token",
            "X-Access-Token",
            "x-goog-api-key",
        ] {
            let with = |row: &mut StoredRequest| {
                let all = row.request_headers.get_or_insert_default();
                all.insert(name.to_owned(), "a-value".to_owned());
            };
            assert_eq!(needs(with), Some(NeedsScan::SignIn), "{name}");
        }
    }

    #[test]
    fn a_request_with_private_data_is_not_kept() {
        let urls = [
            "http://localhost:3000/u?mail=kim@example.com",
            "http://localhost:3000/u?mail=kim%40example.com",
            "http://localhost:3000/u?access_token=abcdefghijklmnop",
            "http://localhost:3000/u?phone=010-1234-5678",
        ];
        for url in urls {
            let with = |row: &mut StoredRequest| row.url = url.to_owned();
            assert_eq!(needs(with), Some(NeedsScan::Private), "{url}");
        }
        let bodies = [
            r#"{"password":"hunter22","q":"tea"}"#,
            "name=tea&pw=1&password=hunter22",
            "to=kim%40example.com",
            r#"{"phone":"01012345678"}"#,
        ];
        for body in bodies {
            let with = |row: &mut StoredRequest| row.request_post_data = Some(body.to_owned());
            assert_eq!(needs(with), Some(NeedsScan::Private), "{body}");
        }
        let plain = |row: &mut StoredRequest| row.request_post_data = Some("q=tea&n=2".to_owned());
        assert_eq!(needs(plain), None);
    }

    #[test]
    fn a_request_that_was_not_captured_whole_is_not_kept() {
        let changes: [fn(&mut StoredRequest); 9] = [
            |row| row.status = None,
            |row| row.status = Some(304),
            |row| row.response_body_truncated = Some(true),
            |row| row.request_post_data_truncated = Some(true),
            |row| row.request_post_data_base64 = Some(true),
            |row| {
                row.request_post_data = Some("q=t".to_owned());
                row.request_headers = headers(&[("content-length", "9")]);
            },
            |row| row.response_body_error = Some("released".to_owned()),
            |row| row.request_post_data = Some("a".repeat(MAX_BODY + 1)),
            |row| row.response_body = Some("a".repeat(MAX_ANSWER + 1)),
        ];
        for change in changes {
            assert_eq!(needs(change), Some(NeedsScan::NotKept));
        }
        let longest = |row: &mut StoredRequest| row.response_body = Some("a".repeat(MAX_ANSWER));
        assert_eq!(needs(longest), None);
        let of = |tool: &str| KeptRequest::of(&row(), tool, None).needs_scan;
        assert_eq!(of("idor_probe"), Some(NeedsScan::SecondLogin));
        for tool in ["oauth_probe", "jwt_probe", "websocket_probe"] {
            assert_eq!(of(tool), Some(NeedsScan::NotKept), "{tool}");
        }
        assert!(CHECKS.iter().all(|tool| of(tool).is_none()));
    }

    #[test]
    fn a_race_check_keeps_the_addresses_it_read_or_nothing() {
        let kept = |result: &str| KeptRequest::of(&row(), "race_probe", None).found(false, result);
        let plain = kept(r#"{"read":["GET /wallet"],"readsWithQuery":0}"#);
        assert_eq!(
            (plain.needs_scan, plain.reads),
            (None, vec!["/wallet".to_owned()])
        );
        for (result, why) in [
            (
                r#"{"read":["GET /wallet"],"readsWithQuery":1}"#,
                NeedsScan::NotKept,
            ),
            (
                r#"{"read":["GET /u/kim@example.com"],"readsWithQuery":0}"#,
                NeedsScan::Private,
            ),
        ] {
            assert_eq!(kept(result), KeptRequest::not_kept("race_probe", why));
        }
    }

    fn kind(mime: &str, body: &str) -> AnswerKind {
        AnswerKind::of(200, mime, None, body)
    }

    #[test]
    fn an_answer_fits_when_it_has_what_the_kept_one_had() {
        let json = |body| kind("application/json", body);
        let page = |body| kind("text/html", body);
        let fits = [
            (json(r#"{"balance":10}"#), json(r#"{"balance":0}"#)),
            (
                json(r#"{"items":[1]}"#),
                json(r#"{"items":[2,3],"next":4}"#),
            ),
            (json("[]"), json(r#"[{"id":1}]"#)),
            (
                json(r#"{"data":{"items":[],"next":null}}"#),
                json(r#"{"data":{"items":[{"id":1}],"next":2}}"#),
            ),
            (
                kind("text/plain", "3 notes of Kim"),
                kind("text/plain", "4 notes of Kim"),
            ),
            (json(r#"{"12":{"a":1}}"#), json(r#"{"13":{"a":1}}"#)),
            (json("null"), json("null")),
            (json("false"), json("true")),
            (json("0"), json("12")),
            (json(r#""3 notes""#), json(r#""4 notes""#)),
            (
                page("<title>Inbox (3)</title><a>Log out</a>"),
                page("<title>Inbox (4)</title><a>Log out</a>"),
            ),
        ];
        for (kept, now) in &fits {
            assert!(now.fits(kept), "{kept:?} {now:?}");
        }
        let differs = [
            // The signed-out answers of APIs that say 200 to everybody.
            (json(r#"{"user":{"id":1}}"#), json(r#"{"user":null}"#)),
            (json(r#"{"items":[1]}"#), json(r#"{"items":[]}"#)),
            (
                json(r#"{"code":0,"message":"ok"}"#),
                json(r#"{"code":401,"message":"sign in"}"#),
            ),
            (json(r#"{"a":1}"#), json(r#"{"a":1,"error":"expired"}"#)),
            (json("[1]"), json("[]")),
            (json(r#"{"a":1}"#), page("<title>Sign in</title>")),
            (json(r#"{"a":1}"#), json("")),
            (page("<title>Shop</title>"), page("<title>Error</title>")),
            // The same under a name, and where the kept answer had nothing in it.
            (
                json(r#"{"data":{"user":{"id":1}}}"#),
                json(r#"{"data":{"user":null}}"#),
            ),
            (
                json(r#"{"result":{"code":0}}"#),
                json(r#"{"result":{"code":401}}"#),
            ),
            (
                json(r#"{"data":{"a":1}}"#),
                json(r#"{"data":{"a":1,"error":"x"}}"#),
            ),
            (json(r#"{"items":[]}"#), json(r#"{"items":null}"#)),
            (json("[]"), json(r#"{"message":"sign in"}"#)),
            (json("{}"), json("[]")),
            (json(r#"{"err":0}"#), json(r#"{"err":401}"#)),
            (
                kind("text/plain", "Hello Kim"),
                kind("text/plain", "Sign in"),
            ),
            (
                page("<title>Shop</title><a>Log out</a>"),
                page("<title>Shop</title><a>Log in</a>"),
            ),
            (
                page("<title>Shop</title>"),
                page("<title>Shop</title><input name=p type='password'>"),
            ),
        ];
        for (kept, now) in &differs {
            assert!(!now.fits(kept), "{kept:?} {now:?}");
        }
    }

    #[test]
    fn a_bare_value_does_not_fit_the_answer_to_somebody_signed_out() {
        let json = |body| kind("application/json", body);
        for kept in ["null", "false", "true", "0", "\"\"", r#""Kim""#] {
            assert!(json(kept).fits(&json(kept)), "{kept}");
            for now in [r#"{"error":"sign in"}"#, "{}", "[]", r#""Sign in""#] {
                assert!(!json(now).fits(&json(kept)), "{kept} {now}");
            }
        }
        assert!(!json("null").fits(&json("false")));
    }

    #[test]
    fn a_redirect_fits_by_where_it_goes() {
        let to = |place: &str| AnswerKind::of(302, "", Some(place), "");
        assert!(to("http://localhost/orders/13?new=1").fits(&to("/orders/12")));
        assert!(!to("/login?next=/orders/12").fits(&to("/orders/12")));
        assert!(asks_to_sign_in(302, Some("/login?next=/a"), ""));
        assert!(asks_to_sign_in(200, None, r#"<input type="password">"#));
        assert!(asks_to_sign_in(401, None, ""));
        assert!(!asks_to_sign_in(500, None, ""));
        assert!(!asks_to_sign_in(403, None, r#"<input type="password">"#));
        assert!(!asks_to_sign_in(302, Some("/orders/12"), ""));
    }

    #[test]
    fn what_writes_is_known_before_it_is_sent() {
        let of = |tool: &str, method: &str| KeptRequest {
            tool: tool.to_owned(),
            method: method.to_owned(),
            ..KeptRequest::default()
        };
        assert!(!of("sqli_probe", "GET").writes());
        assert!(of("sqli_probe", "POST").writes());
        for tool in [
            "race_probe",
            "file_upload_probe",
            "xxe_probe",
            "http_smuggling_probe",
        ] {
            assert!(of(tool, "GET").writes(), "{tool}");
        }
    }
}
