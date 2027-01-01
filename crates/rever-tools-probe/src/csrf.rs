//! `csrf_probe` — decide whether a state-changing request is protected against
//! Cross-Site Request Forgery. Mostly OFFLINE, from the captured request and its
//! `Set-Cookie` responses:
//!
//!   1. No anti-CSRF token: a POST/PUT/PATCH/DELETE that carries session cookies
//!      but no `csrf`/`xsrf`/`_token`/`authenticity_token` field (body or query)
//!      and no `X-CSRF-Token` / `X-XSRF-Token` header.
//!   2. Session cookie `SameSite`: `Strict` defeats classic CSRF (no finding),
//!      `Lax` largely mitigates a cross-site POST (low), `None` or a missing
//!      attribute leaves the request exploitable (raises severity).
//!   3. A simple form POST (`application/x-www-form-urlencoded` or
//!      `multipart/form-data`) with cookies and no token is the classic CSRF case.
//!   4. Active confirm (optional, up to three requests): replay as the page of a
//!      stranger would send it, with a cross-site `Origin`, no `Referer` and without what
//!      the stranger cannot know ([`Secret`]): a value of random letters that the site gave,
//!      whatever its name is, and any header a form cannot send. Only when the server takes
//!      that like the whole request is CSRF confirmed (`vulnerable: true`), and when it
//!      refuses it, the token works and there is no finding. A call to an address that may
//!      only look something up (`/search`) stays a candidate. The sends
//!      go through [`rever_tools_http::send_fenced`], so the capture-not-send fence
//!      gates them exactly like `cors_probe`; off a loopback / lab target the
//!      state-changing request is recorded, not sent, and the verdict stays a
//!      candidate.
//!
//! Output carries a top-level `vulnerable` boolean (true only when confirmed).
//!
//! CSRF methodology adapted from Claude-BugHunter (CC-BY-4.0),
//! github.com/elementalsouls/Claude-BugHunter — our own Rust, their checklist:
//! state-changing request, session cookie, missing token, and no Origin/Referer
//! validation, with `SameSite` read as a first-class defense.

use std::collections::BTreeSet;
use std::sync::{LazyLock, PoisonError};
use std::time::Duration;

use regex::Regex;
use rever_analysis::endpoint_template::is_id;
use rever_analysis::unread::is_key;
use rever_cli_spec::cli_spec::{dangerous_intent, may_order};
use rever_core::secret_scan::name_words;
use rever_core::traffic::Headers;
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{RequestSpec, SendOutcome, build_request_spec, send_fenced};
use serde_json::{Value, json};
use url::Url;

use crate::args::{text, validate};
use crate::race::only_asks;
use crate::{pretty, schema};

const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// A crafted cross-site origin for the active confirm. A server that answers 2xx
/// with this `Origin` set and no `Referer` is not validating either.
const ATTACKER_ORIGIN: &str = "https://evil.example";

/// State-changing HTTP methods — the only ones a CSRF probe applies to; a plain
/// read (GET/HEAD) carries no side effect to forge.
pub fn is_state_changing(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    )
}

/// Whether the request body is a browser form (`application/x-www-form-urlencoded`
/// or `multipart/form-data`). A form can be submitted cross-site without a custom
/// header, so it is the classic CSRF shape; a JSON API that needs an
/// `application/json` content type (a non-simple request) is CSRF-resistant by the
/// preflight, so the matcher skips it.
pub fn is_form_content_type(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|value| {
        let lower = value.to_ascii_lowercase();
        lower.contains("application/x-www-form-urlencoded") || lower.contains("multipart/form-data")
    })
}

/// The narrow attach matcher the scan engine uses: a state-changing, form-style
/// request that carries cookies. Narrow by design — JSON APIs (which need a
/// custom content type and so are CSRF-resistant) and cookie-less requests are
/// left out.
pub fn is_csrf_candidate(method: &str, content_type: Option<&str>, has_cookie: bool) -> bool {
    is_state_changing(method) && has_cookie && is_form_content_type(content_type)
}

/// Whether a parameter name is an anti-CSRF token field.
fn is_token_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("csrf")
        || lower.contains("xsrf")
        || lower == "_token"
        || lower == "authenticity_token"
        || lower == "__requestverificationtoken"
}

/// Whether a header name is an anti-CSRF token header (`X-CSRF-Token`,
/// `X-XSRF-Token`, `X-CSRFToken`, …).
fn is_token_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("csrf") || lower.contains("xsrf")
}

/// The parameter names in a `key=value&…` string (query or form body).
fn param_names(pairs: &str) -> impl Iterator<Item = &str> {
    pairs
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split('=').next().unwrap_or(pair))
}

/// Whether the request carries an anti-CSRF token anywhere: a token field in the
/// URL query or the form body, or a token request header.
pub fn has_anti_csrf_token(url: &str, body: Option<&str>, headers: &Headers) -> bool {
    let query = url
        .split_once('?')
        .map(|(_, rest)| rest.split('#').next().unwrap_or(rest))
        .unwrap_or_default();
    if param_names(query).any(is_token_param) {
        return true;
    }
    if body.is_some_and(|body| param_names(body).any(is_token_param)) {
        return true;
    }
    headers.iter().any(|(name, _)| is_token_header(name))
}

/// Letters a value has at least that nobody guesses.
const UNGUESSABLE: usize = 16;

/// Whether nobody can guess `value`: a token of random letters, whatever the site calls it.
/// A word, a number and a date can be guessed.
fn is_unguessable(value: &str) -> bool {
    let parts = value.split(['.', '+', '/', '=', ':']);
    let mut parts = parts.filter(|part| part.len() >= UNGUESSABLE.min(value.len()));
    let mixed =
        value.bytes().any(|b| b.is_ascii_digit()) && value.bytes().any(|b| b.is_ascii_alphabetic());
    value.len() >= UNGUESSABLE
        && mixed
        && !value.contains("://")
        && !value.contains([' ', '@'])
        && parts.any(|part| is_key(part) || is_id(part))
}

/// What a request has that the page of a stranger cannot send along.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Secret {
    /// A field of the query.
    Query(String),
    /// A field of the body.
    Field(String),
    /// A header that no form sends.
    Header(String),
}

impl Secret {
    fn name(&self) -> &str {
        match self {
            Self::Query(name) | Self::Field(name) | Self::Header(name) => name,
        }
    }
}

/// The headers a browser sends with the form of any page.
const OF_ANY_FORM: [&str; 9] = [
    "accept",
    "accept-encoding",
    "accept-language",
    "cache-control",
    "connection",
    "content-length",
    "content-type",
    "cookie",
    "user-agent",
];

/// `name=value` as a browser reads it.
fn decoded(pair: &str) -> (String, String) {
    let mut pairs = url::form_urlencoded::parse(pair.as_bytes());
    pairs.next().map_or_else(Default::default, |(name, value)| {
        (name.into_owned(), value.into_owned())
    })
}

/// The fields of a multipart body that hold no file, each with the place of its value.
fn parts(body: &str) -> Vec<(String, std::ops::Range<usize>)> {
    static PART: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?s)Content-Disposition: form-data; name="([^"]*)"\r?\n\r?\n(.*?)\r?\n--"#)
            .expect("built-in pattern compiles")
    });
    let fields = PART.captures_iter(body);
    fields
        .filter_map(|found| Some((found[1].to_owned(), found.get(2)?.range())))
        .collect()
}

/// What the page of a stranger does not have of this request.
fn secrets_of(spec: &RequestSpec) -> Vec<Secret> {
    let secret = |(name, value): &(String, String)| is_token_param(name) || is_unguessable(value);
    let query = spec.url.split_once('?').map_or("", |(_, query)| query);
    let query = query.split(['&', '#']).map(decoded).filter(secret);
    let mut found: Vec<Secret> = query.map(|(name, _)| Secret::Query(name)).collect();
    let body = spec.body.as_deref().unwrap_or_default();
    if body.starts_with("--") {
        let fields = parts(body).into_iter();
        let fields = fields.map(|(name, value)| (name, body[value].to_owned()));
        found.extend(fields.filter(secret).map(|(name, _)| Secret::Field(name)));
    } else {
        let fields = body.split('&').map(decoded).filter(secret);
        found.extend(fields.map(|(name, _)| Secret::Field(name)));
    }
    let own = |name: &&String| {
        let name = name.to_ascii_lowercase();
        let by_the_browser = ["host", "origin", "referer"].contains(&name.as_str());
        !OF_ANY_FORM.contains(&name.as_str())
            && !by_the_browser
            && !name.starts_with("sec-")
            && !name.starts_with("upgrade")
    };
    found.extend(spec.headers.keys().filter(own).cloned().map(Secret::Header));
    found
}

/// `value` with other letters, so that only who checks it notices.
fn scrambled(value: &str) -> String {
    let turned = value.chars().rev().map(|c| match c {
        '0'..='8' | 'a'..='y' | 'A'..='Y' => char::from(c as u8 + 1),
        '9' => '0',
        'z' => 'a',
        'Z' => 'A',
        c => c,
    });
    turned.collect()
}

/// The request as the page of a stranger sends it: without the `secrets`, or with other
/// letters in their place when `scramble`.
fn forged(base: &RequestSpec, secrets: &[Secret], scramble: bool) -> RequestSpec {
    let mut spec = base.clone();
    let rewrite = |pairs: &str, is_secret: &dyn Fn(&str) -> bool| {
        let pairs = pairs.split('&').filter_map(|pair| {
            let (name, value) = decoded(pair);
            if !is_secret(&name) {
                return Some(pair.to_owned());
            }
            let raw = pair.split('=').next().unwrap_or(pair);
            scramble.then(|| format!("{raw}={}", scrambled(&value).replace(['+', '&', '%'], "")))
        });
        pairs.collect::<Vec<_>>().join("&")
    };
    let has = |secret: Secret| secrets.contains(&secret);
    if let Some((path, query)) = base.url.split_once('?') {
        let query = rewrite(query, &|name| has(Secret::Query(name.to_owned())));
        spec.url = if query.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{query}")
        };
    }
    if let Some(body) = &base.body {
        if body.starts_with("--") {
            // The part stays: its value is empty, or has other letters.
            let mut text = body.clone();
            for (name, value) in parts(body).into_iter().rev() {
                if has(Secret::Field(name)) {
                    let other = if scramble {
                        scrambled(&body[value.clone()])
                    } else {
                        String::new()
                    };
                    text.replace_range(value, &other);
                }
            }
            spec.body = Some(text);
        } else {
            spec.body = Some(rewrite(body, &|name| has(Secret::Field(name.to_owned()))));
        }
    }
    for secret in secrets {
        if let Secret::Header(name) = secret {
            drop_header(&mut spec, name);
        }
    }
    set_header(&mut spec, "Origin", ATTACKER_ORIGIN);
    drop_header(&mut spec, "Referer");
    spec
}

/// The words an answer shows, without its scripts, its tags and what changes at each call.
pub(crate) fn words(body: &str) -> BTreeSet<String> {
    static HIDDEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<(?:script|style)\b.*?</(?:script|style)>|<[^>]*>")
            .expect("built-in pattern compiles")
    });
    let text = HIDDEN.replace_all(body, " ").to_lowercase();
    let words = text.split(|c: char| !c.is_alphanumeric() && c != '_');
    let plain = |word: &&str| !word.is_empty() && !word.contains(|c: char| c.is_ascii_digit());
    words
        .filter(plain)
        .filter(|word| !is_key(word))
        .map(str::to_owned)
        .collect()
}

/// Whether the server did with the `forged` request what it does with the `whole` one. A page
/// with a word more or less says that something was wrong.
fn same_outcome(whole: &SendOutcome, forged: &SendOutcome) -> bool {
    let to = |out: &SendOutcome| {
        out.header("location")
            .map(|to| to.split('?').next().unwrap_or(to).to_owned())
    };
    whole.status == forged.status
        && to(whole) == to(forged)
        && words(&whole.body) == words(&forged.body)
}

/// Whether the server took a request. A redirect on its site was followed to the page after
/// the form.
fn taken(out: &SendOutcome) -> bool {
    out.answered() && (200..300).contains(&out.status)
}

/// Words that the last part of a path begins with when the call looks something up. Behind
/// another word only [`LOOKS_UP_LAST`] say so: a `wish-list` and a `mail-filter` take entries.
const LOOKS_UP: [&str; 11] = [
    "autocomplete",
    "browse",
    "fetch",
    "filter",
    "find",
    "get",
    "list",
    "lookup",
    "query",
    "search",
    "suggest",
];

const LOOKS_UP_LAST: [&str; 4] = ["autocomplete", "lookup", "search", "suggest"];

/// The fields of a search or of a list, letters only. The ones in [`BESIDE_A_SEARCH`] count
/// only next to one of these: `order=17` alone can pay it.
const SEARCHES: [&str; 14] = [
    "cursor",
    "filters",
    "keyword",
    "keywords",
    "offset",
    "orderby",
    "page",
    "pagesize",
    "perpage",
    "q",
    "query",
    "searchterm",
    "sort",
    "sortby",
];
const BESIDE_A_SEARCH: [&str; 16] = [
    "categories",
    "category",
    "dir",
    "direction",
    "draw",
    "lang",
    "length",
    "limit",
    "locale",
    "order",
    "size",
    "start",
    "tag",
    "tags",
    "term",
    "type",
];

/// The ones that hold what somebody types. `q=delete account` changes nothing.
const TYPED: [&str; 7] = [
    "keyword",
    "keywords",
    "q",
    "query",
    "search",
    "searchterm",
    "term",
];

/// The letters of the name of a field: `search_term` and `searchTerm` are one.
fn letters(name: &str) -> String {
    let letters = name.chars().filter(char::is_ascii_alphabetic);
    letters.map(|c| c.to_ascii_lowercase()).collect()
}

/// Whether a field called `name` is one of a search, and whether it is so without another one.
fn searches(name: &str) -> Option<bool> {
    let plain = letters(name);
    let name = name.to_ascii_lowercase();
    let own = ["filter", "search"].contains(&name.split(['[', '_', '-']).next()?)
        || SEARCHES.contains(&plain.as_str());
    (own || BESIDE_A_SEARCH.contains(&plain.as_str())).then_some(own)
}

/// Why the POST or PUT `spec` may change nothing: its address or all its fields are those of a
/// search, and no word in it names a change. A site sends a filter that is too long for an
/// address this way.
fn looks_up(spec: &RequestSpec) -> Option<String> {
    let url = Url::parse(&spec.url).ok()?;
    let method = spec.method.to_ascii_uppercase();
    let body = spec.body.as_deref().unwrap_or_default();
    let form_data = body.starts_with("--");
    let uploads = form_data && body.contains("filename=");
    if !["POST", "PUT"].contains(&method.as_str()) || uploads || dangerous_intent(url.path()) {
        return None;
    }
    let mut fields: Vec<(String, String)> = match serde_json::from_str::<Value>(body) {
        Ok(Value::Object(fields)) => fields
            .into_iter()
            .map(|(name, value)| (name, value.to_string()))
            .collect(),
        _ if form_data => parts(body)
            .into_iter()
            .map(|(name, value)| (name, body[value].to_owned()))
            .collect(),
        _ => url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect(),
    };
    fields.extend(url.query_pairs().into_owned());
    let changes = |(name, value): &(String, String)| {
        let says = || dangerous_intent(name) || dangerous_intent(value) || may_order(name, value);
        value.contains("mutation") || !TYPED.contains(&letters(name).as_str()) && says()
    };
    if fields.iter().any(changes) {
        return None;
    }
    let last = url.path().trim_end_matches('/').rsplit('/').next()?;
    let last = last.split('.').next().unwrap_or(last);
    let words = name_words(last);
    let says = |word: Option<&String>, known: &[&str]| {
        word.filter(|word| known.contains(&word.as_str())).cloned()
    };
    let named = says(words.first(), &LOOKS_UP).or_else(|| says(words.last(), &LOOKS_UP_LAST));
    if let Some(word) = named {
        return Some(format!("its address says {word}"));
    }
    // `/filters` keeps the one that it gets a name for.
    let has_name = |(name, _): &(String, String)| name_words(name).pop().as_deref() == Some("name");
    if says(words.last(), &["filters", "searches"]).is_some() && fields.iter().any(has_name) {
        return None;
    }
    let kinds = fields.iter().map(|(name, _)| searches(name));
    let kinds = kinds.collect::<Option<Vec<bool>>>()?;
    let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
    kinds
        .contains(&true)
        .then(|| format!("its fields are those of a search: {}", names.join(", ")))
}

/// A cookie's `SameSite` posture, weakest (most CSRF-exposed) last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SameSite {
    /// `SameSite=Strict` — the cookie is never sent cross-site, defeating CSRF.
    Strict,
    /// `SameSite=Lax` — not sent on a cross-site POST, so a form CSRF is mitigated.
    Lax,
    /// `SameSite=None` — sent on every cross-site request; no SameSite defense.
    None,
    /// No `SameSite` attribute. Modern browsers default to Lax, but older ones and
    /// some embedded contexts still send it cross-site, so it is noted, not relied on.
    Missing,
}

/// Parse the `SameSite` attribute of one `Set-Cookie` value.
pub fn parse_samesite(set_cookie: &str) -> SameSite {
    for attr in set_cookie.split(';').skip(1) {
        let attr = attr.trim();
        if let Some((key, value)) = attr.split_once('=')
            && key.trim().eq_ignore_ascii_case("samesite")
        {
            return match value.trim().to_ascii_lowercase().as_str() {
                "strict" => SameSite::Strict,
                "lax" => SameSite::Lax,
                "none" => SameSite::None,
                _ => SameSite::Missing,
            };
        }
    }
    SameSite::Missing
}

/// The cookie name of a `Set-Cookie` value (`name=value; …`).
fn cookie_name(set_cookie: &str) -> &str {
    set_cookie
        .split(';')
        .next()
        .and_then(|pair| pair.split('=').next())
        .unwrap_or("")
        .trim()
}

/// Whether a cookie name looks like a session / auth cookie — the one whose
/// `SameSite` governs whether an authenticated CSRF is possible.
pub(crate) fn is_session_cookie_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "session",
        "sess",
        "sid",
        "auth",
        "token",
        "jwt",
        "csrf", // a csrf cookie is still a session-scoped auth cookie here
        "login",
        "phpsessid",
        "jsessionid",
        "connect.sid",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// The weakest `SameSite` over the session cookies in the `Set-Cookie` responses,
/// or `None` when no session cookie was observed (login happened earlier, so the
/// attribute cannot be read from this capture).
pub fn session_samesite(set_cookies: &[String]) -> Option<SameSite> {
    set_cookies
        .iter()
        .filter(|value| is_session_cookie_name(cookie_name(value)))
        .map(|value| parse_samesite(value))
        .max()
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

/// The verdict for one endpoint. One finding per endpoint (dedup is inherent to a
/// single call), promoted once an active replay confirms it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// A finding exists (a missing-token candidate not defeated by `SameSite=Strict`).
    pub candidate: bool,
    /// The active replay proved the server does not validate the origin.
    pub confirmed: bool,
    pub severity: &'static str,
    pub reasons: Vec<String>,
}

impl Verdict {
    fn not_vulnerable(reason: &str) -> Self {
        Self {
            candidate: false,
            confirmed: false,
            severity: "none",
            reasons: vec![reason.to_owned()],
        }
    }
}

/// Fold the offline signals and the active result into one verdict.
///
/// `samesite` is `None` when no session `Set-Cookie` was observed in the capture.
pub fn assess(
    state_changing: bool,
    has_cookie: bool,
    has_token: bool,
    form_style: bool,
    samesite: Option<SameSite>,
    confirmed: bool,
) -> Verdict {
    if !state_changing {
        return Verdict::not_vulnerable("not a state-changing request (no side effect to forge)");
    }
    if !has_cookie {
        return Verdict::not_vulnerable(
            "the request carries no cookies, so there is no ambient session to ride",
        );
    }
    if has_token {
        return Verdict::not_vulnerable(
            "the request carries an anti-CSRF token (csrf/xsrf/_token field or X-CSRF-Token header)",
        );
    }
    if samesite == Some(SameSite::Strict) {
        return Verdict::not_vulnerable(
            "the session cookie is SameSite=Strict, so the browser never sends it cross-site",
        );
    }

    let mut reasons = Vec::new();
    reasons.push("state-changing request with session cookies and no anti-CSRF token".to_owned());
    if form_style {
        reasons.push(
            "the body is a browser form (urlencoded/multipart), submittable cross-site without a custom header: classic CSRF".to_owned(),
        );
    }

    // Base severity: SameSite=Lax mitigates a cross-site POST (low); None, a
    // missing attribute, or no observed session cookie leaves it exploitable
    // (medium). An active confirm promotes it.
    let base = match samesite {
        Some(SameSite::Lax) => {
            reasons.push(
                "the session cookie is SameSite=Lax, which blocks a cross-site POST: residual risk is a top-level GET state change or a lax-exempt window".to_owned(),
            );
            "low"
        }
        Some(SameSite::None) => {
            reasons.push("the session cookie is SameSite=None, sent on every cross-site request: no SameSite defense".to_owned());
            "medium"
        }
        Some(SameSite::Missing) => {
            reasons.push("the session cookie sets no SameSite attribute (modern browsers default to Lax, but note it is not explicit)".to_owned());
            "medium"
        }
        None => {
            reasons.push("no session Set-Cookie was observed in this capture, so SameSite could not be read: treat as undefended until checked".to_owned());
            "medium"
        }
        Some(SameSite::Strict) => unreachable!("Strict returned not_vulnerable above"),
    };

    let severity = if confirmed {
        reasons.push(
            "a replay as the page of a stranger sends it (a cross-site Origin, no Referer and nothing the stranger cannot know) was taken like the whole request: CSRF confirmed".to_owned(),
        );
        // Promote: Lax becomes medium, an already-undefended cookie becomes high.
        if severity_rank(base) <= severity_rank("low") {
            "medium"
        } else {
            "high"
        }
    } else {
        base
    };

    Verdict {
        candidate: true,
        confirmed,
        severity,
        reasons,
    }
}

/// Case-insensitive first-match header lookup.
fn header_ci<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Every `Set-Cookie` value in the response headers.
fn set_cookies(headers: &Headers) -> Vec<String> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
        // The capture keeps one line for each.
        .flat_map(|(_, value)| value.lines().map(str::to_owned))
        .collect()
}

/// Set one request header, replacing any existing value case-insensitively.
fn set_header(spec: &mut RequestSpec, name: &str, value: &str) {
    spec.headers
        .retain(|key, _| !key.eq_ignore_ascii_case(name));
    spec.headers.insert(name.to_owned(), value.to_owned());
}

/// Drop one request header, whatever its case.
fn drop_header(spec: &mut RequestSpec, name: &str) {
    spec.headers
        .retain(|key, _| !key.eq_ignore_ascii_case(name));
}

/// What the active send found, for the report.
struct ActiveResult {
    /// The server took the request of a stranger like the whole one: it checks no token.
    took: bool,
    /// And that proves a CSRF.
    confirmed: bool,
    /// Why there is nothing to report: the server refused the request of a stranger.
    held: Option<String>,
    summary: Value,
}

fn build_report(
    method: &str,
    has_cookie: bool,
    has_token: bool,
    form_style: bool,
    samesite: Option<SameSite>,
    active: ActiveResult,
) -> Value {
    let mut verdict = assess(
        is_state_changing(method),
        has_cookie,
        // A token that is not checked is none.
        has_token && !active.took,
        form_style,
        samesite,
        active.confirmed,
    );
    if let Some(held) = &active.held {
        verdict = Verdict::not_vulnerable(held);
    }

    let findings: Vec<Value> = if verdict.candidate {
        vec![json!({
            "tag": "csrf",
            "severity": verdict.severity,
            "category": "vuln",
            "status": if verdict.confirmed { "validated" } else { "candidate" },
            "title": format!(
                "CSRF: state-changing {} with session cookies and no anti-CSRF token{}",
                method.to_ascii_uppercase(),
                if verdict.confirmed { ", origin not validated" } else { "" }
            ),
            "detail": verdict.reasons.join(". "),
        })]
    } else {
        Vec::new()
    };

    json!({
        // Top-level boolean so the scan's `probe_fired` records this machine probe
        // as fired only when the active replay confirmed the CSRF.
        "vulnerable": verdict.confirmed,
        "verdict": if verdict.confirmed {
            "confirmed"
        } else if verdict.candidate {
            "candidate"
        } else {
            "not_vulnerable"
        },
        "endpoint": {
            "method": method.to_ascii_uppercase(),
            "hasCookie": has_cookie,
            "hasToken": has_token,
            "formStyle": form_style,
            "sameSite": match samesite {
                Some(SameSite::Strict) => "Strict",
                Some(SameSite::Lax) => "Lax",
                Some(SameSite::None) => "None",
                Some(SameSite::Missing) => "missing",
                None => "unknown",
            },
        },
        "active": active.summary,
        "findings": findings,
        "findingsCount": findings.len(),
        "note": if findings.is_empty() {
            verdict.reasons.first().map_or("No CSRF weakness found.", String::as_str)
        } else if verdict.confirmed {
            "The server took the request of a stranger's page like the one of its own page."
        } else if active.summary["sent"] == true {
            active.summary["note"].as_str().unwrap_or_default()
        } else {
            "Candidate: confirm on a loopback / lab target where the active replay can send a cross-site-origin request."
        },
    })
}

/// Sends `base` as the page of a stranger does: without its `secrets` (their `names`), and
/// when that is refused, with other letters in their place. What the server takes is compared
/// with what it does with the whole request.
async fn as_a_stranger(base: &RequestSpec, secrets: &[Secret], names: &[&str]) -> ActiveResult {
    let result = |confirmed, held: Option<String>, status: u16, note: String| ActiveResult {
        took: confirmed,
        confirmed,
        held,
        summary: json!({
            "attempted": true,
            "sent": status != 0,
            "attackerOrigin": ATTACKER_ORIGIN,
            "without": names,
            "status": status,
            "note": note,
        }),
    };
    let silent = |out: SendOutcome| {
        // One that a gate held did not go out.
        let status = if out.answered() { out.status } else { 0 };
        let note = out
            .error
            .unwrap_or_else(|| format!("the server had no time for it (HTTP {status})"));
        result(false, None, status, note)
    };
    let mut out = send_fenced(&forged(base, secrets, false), SEND_TIMEOUT).await;
    if out.silent() {
        return silent(out);
    }
    if out.redirect().is_some() {
        // It can be the way to a login, and it is that for everybody.
        let note = "the answer leads to another site and does not show what the server did";
        return result(false, None, out.status, note.to_owned());
    }
    if !taken(&out) && !secrets.is_empty() {
        out = send_fenced(&forged(base, secrets, true), SEND_TIMEOUT).await;
        if out.silent() {
            return silent(out);
        }
    }
    let status = out.status;
    if !taken(&out) {
        let held = format!("the server refused the request of a stranger's page (HTTP {status})");
        return result(false, Some(held.clone()), status, held);
    }
    let whole = send_fenced(base, SEND_TIMEOUT).await;
    if whole.silent() {
        let note = "the server took it, and the whole request to compare it with got no answer";
        return result(false, None, status, note.to_owned());
    }
    if taken(&whole) && same_outcome(&whole, &out) {
        let note = "the server took it like the whole request".to_owned();
        // A `status` can be what the call sets.
        let asks = Url::parse(&base.url).ok().and_then(|url| only_asks(&url));
        let asks = asks.filter(|word| *word != "status");
        let asks = asks.map(|word| format!("its address ends with {word}"));
        // A 201 made something.
        if let Some(why) = asks.or_else(|| looks_up(base).filter(|_| status != 201)) {
            let note = format!(
                "{note}, and it may only look something up ({why}): this proves nothing until it is seen to change something"
            );
            return ActiveResult {
                took: true,
                ..result(false, None, status, note)
            };
        }
        return result(true, None, status, note);
    }
    let held = "the server answered the request of a stranger's page otherwise than the whole one, or takes neither".to_owned();
    result(false, Some(held.clone()), status, held)
}

pub struct CsrfProbe;

impl Tool for CsrfProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "csrf_probe",
            "Decide whether a state-changing request (POST/PUT/PATCH/DELETE) is protected against CSRF. OFFLINE it reads the captured request and its Set-Cookie responses and flags: no anti-CSRF token (no csrf/xsrf/_token/authenticity_token field in body or query and no X-CSRF-Token/X-XSRF-Token header) on a request that carries session cookies (candidate medium); the session cookie's SameSite (Strict defeats CSRF so no finding, Lax mitigates a cross-site POST so low, None or a missing attribute raises severity); and the classic form-POST case (urlencoded/multipart body with cookies and no token). It then optionally replays the request as the page of a stranger sends it: a cross-site Origin, no Referer, and without every value the stranger cannot know (a token by its name or by its random letters, a header no form sends). Only when the server takes that like the whole request is CSRF confirmed and `vulnerable` true; when it refuses, the token works and there is no finding. A POST or PUT that reads like a search or a list (its address, or all its fields) stays a candidate, unless the answer is a 201. At most 3 sends, through the capture-not-send fence like cors_probe, so off a loopback / lab target nothing is sent and the verdict stays a candidate. Dedupe by (endpoint) and return a top-level `vulnerable` boolean. CSRF methodology adapted from Claude-BugHunter (CC-BY-4.0).",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured state-changing request (a form POST/PUT/PATCH/DELETE) that carries session cookies" },
                    "activeConfirm": { "type": "boolean", "description": "Send the requests of a stranger's page (default true); false to analyze the capture only" }
                }),
                &["requestId"],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let request_id = text(&args, "requestId").unwrap_or_default().to_owned();
            let active_confirm = args
                .get("activeConfirm")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            // One lock: read the captured response's Set-Cookie headers and build
            // the base spec. Drop it before any send.
            let (response_headers, base) = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                let response_headers = store
                    .get(&request_id)
                    .and_then(|stored| stored.response_headers.clone());
                match build_request_spec(&store, Some(&request_id), None) {
                    Ok(spec) => (response_headers, spec),
                    Err(error) => return err(error),
                }
            };

            let has_cookie = header_ci(&base.headers, "cookie").is_some();
            let has_token = has_anti_csrf_token(&base.url, base.body.as_deref(), &base.headers);
            let content_type = header_ci(&base.headers, "content-type");
            let form_style = is_form_content_type(content_type);
            let response_headers = response_headers.unwrap_or_default();
            let samesite = session_samesite(&set_cookies(&response_headers));

            // The active confirm makes sense for every form that a stranger could send
            // (state-changing, cookies, not Strict), also for one with a token: whether it is
            // checked shows only without it. Mirror cors: call send_fenced() and let the
            // fence record-not-send off a loopback / lab target.
            let secrets = secrets_of(&base);
            let offline = assess(
                is_state_changing(&base.method),
                has_cookie,
                false,
                form_style,
                samesite,
                false,
            );
            let has_token = has_token || !secrets.is_empty();
            let names: Vec<&str> = secrets.iter().map(Secret::name).collect();
            let path = base.url.split(['?', '#']).next().unwrap_or(&base.url);
            let hidden = path.split('/').skip(3).find(|part| is_unguessable(part));
            let active = if let Some(part) = hidden {
                let held = format!("the address has a value that no stranger knows ({part})");
                ActiveResult {
                    took: false,
                    confirmed: false,
                    held: Some(held),
                    summary: json!({ "attempted": false }),
                }
            } else if active_confirm && offline.candidate {
                as_a_stranger(&base, &secrets, &names).await
            } else {
                ActiveResult {
                    took: false,
                    confirmed: false,
                    held: None,
                    summary: json!({
                        "attempted": false,
                        "note": if !active_confirm {
                            "active confirm disabled (activeConfirm=false)"
                        } else {
                            "no candidate to confirm (read-only, cookie-less, or SameSite=Strict)"
                        },
                    }),
                }
            };

            ok(pretty(&build_report(
                &base.method,
                has_cookie,
                has_token,
                form_style,
                samesite,
                active,
            )))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn state_changing_methods_are_the_mutating_verbs() {
        for method in ["POST", "put", "Patch", "DELETE"] {
            assert!(is_state_changing(method), "{method}");
        }
        for method in ["GET", "HEAD", "OPTIONS", "TRACE"] {
            assert!(!is_state_changing(method), "{method}");
        }
    }

    #[test]
    fn form_content_types_are_urlencoded_and_multipart_only() {
        assert!(is_form_content_type(Some(
            "application/x-www-form-urlencoded"
        )));
        assert!(is_form_content_type(Some(
            "multipart/form-data; boundary=xyz"
        )));
        assert!(is_form_content_type(Some(
            "Application/X-WWW-Form-Urlencoded; charset=utf-8"
        )));
        // A JSON API (needs a custom content type → CSRF-resistant) is not form-style.
        assert!(!is_form_content_type(Some("application/json")));
        assert!(!is_form_content_type(Some("text/plain")));
        assert!(!is_form_content_type(None));
    }

    #[test]
    fn csrf_candidate_needs_state_change_cookies_and_a_form_body() {
        assert!(is_csrf_candidate(
            "POST",
            Some("application/x-www-form-urlencoded"),
            true
        ));
        // A JSON API is excluded (custom content type is CSRF-resistant).
        assert!(!is_csrf_candidate("POST", Some("application/json"), true));
        // No cookies: nothing to ride.
        assert!(!is_csrf_candidate(
            "POST",
            Some("application/x-www-form-urlencoded"),
            false
        ));
        // A read is never a candidate.
        assert!(!is_csrf_candidate(
            "GET",
            Some("application/x-www-form-urlencoded"),
            true
        ));
    }

    #[test]
    fn anti_csrf_token_detected_in_body_query_and_header() {
        let none = headers(&[("Content-Type", "application/x-www-form-urlencoded")]);
        assert!(has_anti_csrf_token(
            "https://x.test/pay",
            Some("amount=1&csrf_token=abc"),
            &none
        ));
        assert!(has_anti_csrf_token(
            "https://x.test/pay",
            Some("amount=1&authenticity_token=abc"),
            &none
        ));
        assert!(has_anti_csrf_token(
            "https://x.test/pay",
            Some("amount=1&_token=abc"),
            &none
        ));
        // In the query.
        assert!(has_anti_csrf_token(
            "https://x.test/pay?xsrf=zz",
            None,
            &none
        ));
        // In a request header.
        let with_header = headers(&[("X-CSRF-Token", "abc")]);
        assert!(has_anti_csrf_token(
            "https://x.test/pay",
            None,
            &with_header
        ));
        // No token anywhere.
        assert!(!has_anti_csrf_token(
            "https://x.test/pay",
            Some("amount=1&to=bob"),
            &none
        ));
    }

    #[test]
    fn samesite_parsed_from_set_cookie_attribute() {
        assert_eq!(
            parse_samesite("sid=abc; Path=/; SameSite=Strict; HttpOnly"),
            SameSite::Strict
        );
        assert_eq!(parse_samesite("sid=abc; samesite=lax"), SameSite::Lax);
        assert_eq!(
            parse_samesite("sid=abc; SameSite=None; Secure"),
            SameSite::None
        );
        // No SameSite attribute at all.
        assert_eq!(
            parse_samesite("sid=abc; Path=/; HttpOnly"),
            SameSite::Missing
        );
        // An unknown value is treated as missing (no usable attribute).
        assert_eq!(parse_samesite("sid=abc; SameSite=bogus"), SameSite::Missing);
    }

    #[test]
    fn session_samesite_takes_the_weakest_session_cookie() {
        let cookies = [
            "theme=dark; SameSite=Strict".to_owned(),
            "session=abc; SameSite=Lax".to_owned(),
            "auth_token=zz; SameSite=None; Secure".to_owned(),
        ];
        // theme is not a session cookie; the weakest of the two session cookies wins.
        assert_eq!(session_samesite(&cookies), Some(SameSite::None));
        // Only a Strict session cookie.
        assert_eq!(
            session_samesite(&["JSESSIONID=x; SameSite=Strict".to_owned()]),
            Some(SameSite::Strict)
        );
        // No session cookie observed.
        assert_eq!(
            session_samesite(&["theme=dark; SameSite=Lax".to_owned()]),
            None
        );
        assert_eq!(session_samesite(&[]), None);
        // As a capture keeps them: every line of a header that came more than once.
        let folded = "theme=dark; SameSite=Strict\nsession=abc; SameSite=Lax".to_owned();
        let captured = Headers::from([("Set-Cookie".to_owned(), folded)]);
        assert_eq!(
            session_samesite(&set_cookies(&captured)),
            Some(SameSite::Lax)
        );
    }

    #[test]
    fn assess_not_vulnerable_for_reads_cookieless_tokened_or_strict() {
        assert!(!assess(false, true, false, true, Some(SameSite::None), false).candidate);
        assert!(!assess(true, false, false, true, Some(SameSite::None), false).candidate);
        assert!(!assess(true, true, true, true, Some(SameSite::None), false).candidate);
        // SameSite=Strict is a full defense.
        let strict = assess(true, true, false, true, Some(SameSite::Strict), false);
        assert!(!strict.candidate);
        assert_eq!(strict.severity, "none");
    }

    #[test]
    fn assess_candidate_severity_tracks_samesite() {
        // Lax mitigates a cross-site POST → low.
        let lax = assess(true, true, false, true, Some(SameSite::Lax), false);
        assert!(lax.candidate && !lax.confirmed);
        assert_eq!(lax.severity, "low");
        // None / missing / unknown → medium.
        assert_eq!(
            assess(true, true, false, true, Some(SameSite::None), false).severity,
            "medium"
        );
        assert_eq!(
            assess(true, true, false, true, Some(SameSite::Missing), false).severity,
            "medium"
        );
        assert_eq!(
            assess(true, true, false, true, None, false).severity,
            "medium"
        );
    }

    #[test]
    fn assess_confirmed_promotes_severity_and_sets_candidate() {
        // Lax confirmed → promoted to medium.
        let lax = assess(true, true, false, true, Some(SameSite::Lax), true);
        assert!(lax.candidate && lax.confirmed);
        assert_eq!(lax.severity, "medium");
        // Undefended confirmed → high.
        let none = assess(true, true, false, true, Some(SameSite::None), true);
        assert!(none.confirmed);
        assert_eq!(none.severity, "high");
    }

    #[test]
    fn report_sets_vulnerable_only_when_confirmed() {
        let confirmed = build_report(
            "POST",
            true,
            false,
            true,
            Some(SameSite::None),
            ActiveResult {
                took: true,
                confirmed: true,
                held: None,
                summary: json!({ "attempted": true, "sent": true }),
            },
        );
        assert_eq!(confirmed["vulnerable"], json!(true));
        assert_eq!(confirmed["verdict"], "confirmed");
        let findings = confirmed["findings"].as_array().unwrap();
        assert_eq!(confirmed["findingsCount"], json!(findings.len()));
        assert_eq!(findings[0]["severity"], "high");
        assert_eq!(findings[0]["status"], "validated");
    }

    #[test]
    fn report_candidate_is_not_vulnerable_but_has_a_finding() {
        let candidate = build_report(
            "POST",
            true,
            false,
            true,
            Some(SameSite::Missing),
            ActiveResult {
                took: false,
                confirmed: false,
                held: None,
                summary: json!({ "attempted": true, "sent": false }),
            },
        );
        assert_eq!(candidate["vulnerable"], json!(false));
        assert_eq!(candidate["verdict"], "candidate");
        assert_eq!(candidate["findingsCount"], json!(1));
        assert_eq!(candidate["findings"][0]["status"], "candidate");
    }

    #[test]
    fn report_clean_endpoint_has_no_finding() {
        let clean = build_report(
            "POST",
            true,
            true, // token present
            true,
            Some(SameSite::None),
            ActiveResult {
                took: false,
                confirmed: false,
                held: None,
                summary: json!({ "attempted": false }),
            },
        );
        assert_eq!(clean["vulnerable"], json!(false));
        assert_eq!(clean["verdict"], "not_vulnerable");
        assert_eq!(clean["findingsCount"], json!(0));
    }

    #[test]
    fn a_value_that_nobody_guesses_is_known_by_its_letters() {
        for value in [
            "k3Jq9ZtB7xVw2LmN",
            "9f86d081884c7d659a2feaa0c55ad015",
            "9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8",
            "QmFzZTY0IHRva2Vu.c2lnbmF0dXJlMTIz",
        ] {
            assert!(is_unguessable(value), "{value}");
        }
        for value in [
            "k3Jq9ZtB",
            "winter-sale-for-members",
            "autumn-collection-2026",
            "2026-12-25T10:30:00",
            "1798132657123456",
            "https://a.test/K3Jq9ZtB7xVw2LmN",
            "somebody.long7@mail.test",
            "the quick brown fox 9",
        ] {
            assert!(!is_unguessable(value), "{value}");
        }
    }

    #[test]
    fn the_request_of_a_stranger_has_nothing_the_stranger_cannot_know() {
        let multipart = "--b\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nk3Jq9ZtB7xVw2LmN\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--b--";
        let spec = |url: &str, body: &str| RequestSpec {
            url: url.to_owned(),
            method: "POST".to_owned(),
            headers: headers(&[
                ("Cookie", "sid=1"),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("X-Requested-With", "page"),
                ("Referer", "http://a.test/form"),
                ("Sec-Fetch-Site", "same-origin"),
            ]),
            binary_body: None,
            body: Some(body.to_owned()),
        };
        let base = spec(
            "http://a.test/save?s=1&v=k3Jq9ZtB7xVw2LmN",
            "k=k3Jq9ZtB7xVw2LmN&note=a+b&_token=x",
        );
        let secrets = secrets_of(&base);
        assert_eq!(
            secrets,
            [
                Secret::Query("v".to_owned()),
                Secret::Field("k".to_owned()),
                Secret::Field("_token".to_owned()),
                Secret::Header("X-Requested-With".to_owned()),
            ]
        );
        let sent = forged(&base, &secrets, false);
        assert_eq!(
            (&*sent.url, sent.body.as_deref()),
            ("http://a.test/save?s=1", Some("note=a+b"))
        );
        assert_eq!(
            sent.headers.get("Origin").map(String::as_str),
            Some(ATTACKER_ORIGIN)
        );
        assert!(
            !sent.headers.contains_key("Referer") && !sent.headers.contains_key("X-Requested-With")
        );
        assert!(sent.headers.contains_key("Cookie"));
        let sent = forged(&base, &secrets, true);
        let body = sent.body.unwrap();
        assert!(
            body.starts_with("k=")
                && !body.contains("k3Jq9ZtB7xVw2LmN")
                && body.contains("&_token="),
            "{body}"
        );

        let base = spec("http://a.test/save", multipart);
        let secrets = secrets_of(&base);
        assert_eq!(secrets[0], Secret::Field("k".to_owned()));
        let body = forged(&base, &secrets, false).body.unwrap();
        assert!(
            !body.contains("k3Jq9") && body.contains("name=\"k\"") && body.contains("\r\nhi\r\n"),
            "{body}"
        );
    }
}
