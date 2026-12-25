//! Where the credentials of an API scan's report come from. For each host with a
//! section: what its calls sent as a credential (an Authorization header, a session
//! cookie, an API key style header, a token named query or body field), what it is
//! (its scheme, a JWT or an opaque value, its length) and where this scan saw the
//! value first: a response of an endpoint in the report, a page file, a host outside
//! the report, or nowhere.
//!
//! Read from the scan's retained and live rows without making requests.
//! Each body is searched up to [`BODY_SEARCHED`] bytes and all of
//! them up to [`TOTAL_SEARCHED`]. Whether a value is printed is decided by [`shown`]
//! alone. A value never goes anywhere but the report and its Markdown map.

use std::collections::{HashMap, HashSet};

use regex::Regex;
use rever_analysis::token_decode::{decode_base64_url, try_parse_json};
use rever_cli_spec::shelf::ShelfEndpoint;
use rever_core::call_kind::{CallKind, call_kind};
use rever_core::secret_scan::is_sign_in_key;
use rever_core::traffic::StoredRequest;
use rever_scan_report::{CredentialsPart, Table};
use rever_ui_kit::i18n::Lang;
use serde_json::Value;

use crate::scan_params::{endpoint_calls, endpoint_of, key_segment, name_parts, private_part};
use crate::scan_report::{ApiHosts, page_path, same_site};

/// Whether the report and its Markdown map print a credential's value: the owner's
/// decision of 2026-12-15. The only switch: every place that prints a value asks
/// [`shown`]. The exports, the summary input and the logs never get a value.
pub(crate) const SHOW_VALUES: bool = true;

/// Bytes of one body searched for a credential value. A longer body is searched up to
/// here only.
pub(crate) const BODY_SEARCHED: usize = 2 * 1024 * 1024;
/// Bytes of all bodies searched, so the traffic lock is held briefly.
pub(crate) const TOTAL_SEARCHED: usize = 16 * 1024 * 1024;
/// Bytes of a value searched for and printed. A longer value is printed cut and is not
/// searched.
pub(crate) const VALUE_MAX: usize = 8 * 1024;
/// Bytes of all values searched at once, so the pattern stays small.
const PATTERN_MAX: usize = 64 * 1024;
/// Distinct values of one credential traced.
// shortcut: the count a report gives stops here, raise it if a scan ever rotates more.
const VALUES: usize = 8;
/// Claim names of a JWT listed.
const CLAIMS: usize = 12;
/// The levels of a JSON body searched for a credential field.
const DEPTH: usize = 6;
/// The elements of a JSON array searched.
const ELEMENTS: usize = 5;

/// Parts of a name, lower case and with `-` and `_` taken out, that mark a credential.
const CREDENTIAL_WORDS: [&str; 11] = [
    "token",
    "session",
    "sessid",
    "apikey",
    "accesskey",
    "secretkey",
    "csrf",
    "xsrf",
    "jwt",
    "bearer",
    "credential",
];

/// Whole parts of a name that mark a credential where a substring would catch too
/// much (`auth` in `author`).
const CREDENTIAL_PARTS: [&str; 4] = ["auth", "authorization", "sid", "secret"];

/// Parts of a name, lower case and with `-` and `_` taken out, that mark a password or
/// personal data and not a credential: they win over [`CREDENTIAL_WORDS`].
const PRIVATE_WORDS: [&str; 14] = [
    "password", "passwd", "pwd", "email", "mail", "phone", "mobile", "address", "birth", "ssn",
    "jumin", "rrn", "nickname", "username",
];

/// Whole parts that say the same where a substring would catch too much (`hp` in
/// `phpsessid`, `pin` in `spinner`).
const PRIVATE_PARTS: [&str; 12] = [
    "pw", "pass", "tel", "name", "addr", "otp", "pin", "hp", "code", "nonce", "nick", "card",
];

/// Parts of a name that say whose credential it is and not what it holds: they do not
/// mask a credential word (`user_token`, `account_session`). As the last part they
/// name what the field holds, a user name or id (`x-session-user`, `token_account`),
/// and mask it.
const SUBJECT_PARTS: [&str; 4] = ["user", "account", "member", "customer"];

/// `value` as the report prints it, in both the Credentials part and the parameter
/// tables: cut to [`VALUE_MAX`] while [`SHOW_VALUES`] is on, and `None` (the caller
/// masks it) when it is off.
pub(crate) fn shown(value: &str) -> Option<String> {
    SHOW_VALUES.then(|| cut(value, VALUE_MAX).to_owned())
}

/// Whether a header, cookie or field name carries a credential. Only the last segment
/// of a dotted or bracketed path counts (`auth.email` is an email, `session[password]`
/// a password), and a name of a password or of personal data never does, as the
/// parameter tables of #239 mask it. A subject part ([`SUBJECT_PARTS`]) does not mask a
/// credential word unless it is the last part. A sign-in key ([`is_sign_in_key`]) is one
/// here as it is for the exports and the log.
pub(crate) fn credential_name(name: &str) -> bool {
    let last = name
        .rsplit(['.', '[', ']'])
        .find(|part| !part.is_empty())
        .unwrap_or(name);
    let compact: String = last
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    let parts = name_parts(last);
    let private = parts
        .iter()
        .rfind(|part| !part.is_empty())
        .is_some_and(|part| SUBJECT_PARTS.contains(&part.as_str()))
        || PRIVATE_WORDS.iter().any(|word| compact.contains(word))
        || parts
            .iter()
            .any(|part| PRIVATE_PARTS.contains(&part.as_str()))
        || private_part(
            &parts
                .iter()
                .filter(|part| !SUBJECT_PARTS.contains(&part.as_str()))
                .cloned()
                .collect::<Vec<_>>()
                .join("_"),
        );
    !private
        && (is_sign_in_key(last)
            || CREDENTIAL_WORDS.iter().any(|word| compact.contains(word))
            || parts
                .iter()
                .any(|part| CREDENTIAL_PARTS.contains(&part.as_str())))
}

/// Whether `token` (a value, or an Authorization header after its scheme) can be a
/// credential: 8 or more characters, and not the `null` a logged-out page sends.
pub(crate) fn real_value(token: &str) -> bool {
    token.len() >= 8
        && !["null", "undefined", "false"].contains(&token.to_ascii_lowercase().as_str())
}

/// The `name=value` pairs of a Cookie header.
pub(crate) fn cookies(header: &str) -> impl Iterator<Item = (&str, &str)> {
    header
        .split(';')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name.trim(), value.trim()))
}

/// Where a request carries a credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Carrier {
    Authorization,
    Header,
    Cookie,
    Query,
    Body,
}

/// What a credential's value is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Three dot separated parts whose first two read as JSON: its `alg` and the names
    /// of its claims, never a claim's value.
    Jwt {
        alg: Option<String>,
        claims: Vec<String>,
    },
    Opaque,
}

/// The part of a response that held the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Field {
    /// A JSON field by its dotted path, or `None` when the body could not be read.
    Body(Option<String>),
    SetCookie(String),
    Header(String),
}

/// Where this scan saw a credential's value first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    /// An earlier response of an endpoint in the report.
    Response {
        method: String,
        path: String,
        field: Field,
    },
    /// A page's HTML or a script it loaded, of the target's site: `host/path`.
    Page { file: String },
    /// A response of a host with a section, of a call that is not one of its listed
    /// endpoints: the host's title.
    Host { host: String },
    /// A response or a page file of a host the report leaves out: not named.
    Outside,
    /// None of the above.
    Unknown,
    /// The value is over [`VALUE_MAX`], or did not fit in the search: not looked for.
    NotSearched,
}

/// One credential the calls of a host sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Credential {
    pub(crate) carrier: Carrier,
    /// The header or cookie name, or the field's dotted path.
    pub(crate) name: String,
    /// The Authorization scheme as sent (`Bearer`).
    pub(crate) scheme: Option<String>,
    /// The newest value, cut to [`VALUE_MAX`]. Printed only through [`shown`]. Its source
    /// is the source of this value.
    pub(crate) value: String,
    /// The newest value's length in characters, before any cut.
    pub(crate) length: usize,
    /// Whether [`Self::value`] was cut.
    pub(crate) cut: bool,
    /// The distinct values the calls sent under this name, up to [`VALUES`].
    pub(crate) values: usize,
    pub(crate) kind: Kind,
    pub(crate) source: Source,
    /// The endpoints (method and path) whose calls sent it. Empty for a cookie a
    /// response set that no captured call shows being sent.
    pub(crate) sent_by: Vec<(String, String)>,
}

/// The credentials of each host with a section, by its title, in the order of
/// [`ApiHosts::full`]. A host whose calls sent none is left out.
pub(crate) type Credentials = Vec<(String, Vec<Credential>)>;

/// Compare names that could pass key_segment and any longer path segments. This set
/// never leaves summary construction. Include rotated values and Set-Cookie,
/// even when only the newest value is displayed in the report.
pub(crate) fn summary_credentials(
    rows: &[StoredRequest],
    paths: &HashSet<&str>,
) -> HashSet<String> {
    let mut names = HashSet::new();
    for row in rows {
        let mut budget = BODY_SEARCHED;
        for (.., value) in sent(row, &mut budget) {
            if value.len() <= 40 || paths.contains(value.as_str()) {
                names.insert(value);
            }
        }
        for (name, header) in row.response_headers.iter().flatten() {
            if name.eq_ignore_ascii_case("set-cookie") {
                for line in header.lines() {
                    if let Some((key, value)) =
                        line.split(';').next().unwrap_or_default().split_once('=')
                        && credential_name(key.trim())
                        && real_value(value.trim())
                        && (value.trim().len() <= 40 || paths.contains(value.trim()))
                    {
                        names.insert(value.trim().to_owned());
                    }
                }
            }
        }
    }
    names
}

/// What `row` sent as a credential: where, under which name, the Authorization
/// scheme, and the value. A request body is parsed only within `budget`, which it
/// takes from.
fn sent(row: &StoredRequest, budget: &mut usize) -> Vec<(Carrier, String, Option<String>, String)> {
    let mut out = Vec::new();
    for (name, value) in row.request_headers.iter().flatten() {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "authorization" => {
                let value = value.trim();
                let (scheme, token) = match value.split_once(' ') {
                    Some((scheme, token)) => (Some(scheme.to_owned()), token.trim()),
                    None => (None, value),
                };
                out.push((Carrier::Authorization, lower, scheme, token.to_owned()));
            }
            "cookie" => out.extend(
                cookies(value)
                    .filter(|(name, _)| credential_name(name))
                    .map(|(name, value)| {
                        (Carrier::Cookie, name.to_owned(), None, value.to_owned())
                    }),
            ),
            _ if credential_name(&lower) => {
                out.push((Carrier::Header, lower, None, value.trim().to_owned()));
            }
            _ => {}
        }
    }
    if let Ok(url) = url::Url::parse(&row.url) {
        for (name, value) in url.query_pairs() {
            if credential_name(&name) {
                out.push((Carrier::Query, key_segment(&name), None, value.into_owned()));
            }
        }
    }
    let searched = row.request_post_data.as_ref().filter(|body| {
        body.len() <= BODY_SEARCHED.min(*budget) && row.request_post_data_truncated != Some(true)
    });
    if let Some(stored) = searched
        && let Some(body) = row.request_text()
    {
        *budget -= stored.len();
        if let Ok(value) = serde_json::from_str::<Value>(&body) {
            let mut strings = Vec::new();
            walk("", &value, 0, &mut strings);
            out.extend(
                strings
                    .into_iter()
                    .filter(|(path, _)| credential_name(path))
                    .map(|(path, value)| (Carrier::Body, path, None, value.to_owned())),
            );
        } else if body.contains('=') && !body.contains(char::is_whitespace) {
            for (name, value) in url::form_urlencoded::parse(body.as_bytes()) {
                if credential_name(&name) {
                    out.push((Carrier::Body, key_segment(&name), None, value.into_owned()));
                }
            }
        }
    }
    out.retain(|(.., value)| real_value(value));
    out
}

/// Each string of `value` under `path`, with its dotted path as a parameter table
/// writes it: [`DEPTH`] levels deep, an array's first [`ELEMENTS`] read as one
/// (`items[]`).
fn walk<'v>(path: &str, value: &'v Value, depth: usize, out: &mut Vec<(String, &'v str)>) {
    match value {
        Value::String(text) if !path.is_empty() => out.push((path.to_owned(), text)),
        Value::Object(map) if depth < DEPTH => {
            for (key, child) in map {
                let key = key_segment(key);
                let child_path = if path.is_empty() {
                    key
                } else {
                    format!("{path}.{key}")
                };
                walk(&child_path, child, depth + 1, out);
            }
        }
        Value::Array(items) if depth < DEPTH => {
            let child_path = format!("{path}[]");
            for item in items.iter().take(ELEMENTS) {
                walk(&child_path, item, depth + 1, out);
            }
        }
        _ => {}
    }
}

/// What a value is: a JWT by its three part form, else opaque.
fn kind_of(value: &str) -> Kind {
    let base64 = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
    };
    if let [header, payload, signature] = value.split('.').collect::<Vec<_>>().as_slice()
        && base64(header)
        && base64(payload)
        && (signature.is_empty() || base64(signature))
        && let Some(Value::Object(header)) = try_parse_json(&decode_base64_url(header))
        && let Some(Value::Object(payload)) = try_parse_json(&decode_base64_url(payload))
    {
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .filter(|alg| alg.len() <= 12 && alg.chars().all(|c| c.is_ascii_alphanumeric()))
            .map(str::to_owned);
        let claims = payload
            .keys()
            .take(CLAIMS)
            .map(|key| key_segment(key))
            .collect();
        return Kind::Jwt { alg, claims };
    }
    Kind::Opaque
}

/// `text` cut to at most `max` bytes, at a character boundary.
fn cut(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// One value a credential sent: the call that sent it first and when it was last sent.
struct Sent<'a> {
    value: String,
    first: &'a StoredRequest,
    last_at: u64,
}

/// A credential while its values are traced.
struct Traced<'a> {
    host: usize,
    carrier: Carrier,
    name: String,
    scheme: Option<String>,
    values: Vec<Sent<'a>>,
    sent_by: Vec<(String, String)>,
}

/// How a row held a value.
#[derive(Clone)]
enum How {
    Json,
    Body,
    Header(String),
    SetCookie(String),
    Page,
}

/// The first row seen holding a value: a response before a page file, then the
/// earliest.
struct Hit<'a> {
    rank: u8,
    row: &'a StoredRequest,
    how: How,
}

/// The credentials the calls of each host of `hosts` sent and where each came from,
/// read from `rows`: the scan's own rows ([`crate::scan_params::scan_row`]), newest
/// first. `target` is the scan's target, whose site's page files are named.
///
/// A value's source is a row that answered before any call of the scan first sent the
/// value: its response completed at or before that call started. Every row of the
/// scan counts for both, not only the calls a parameter table reads.
pub(crate) fn credentials<'a>(
    hosts: &ApiHosts,
    rows: &[&'a StoredRequest],
    target: &str,
) -> Credentials {
    let mut budget = TOTAL_SEARCHED;
    let of_endpoint = endpoint_of(hosts, rows.iter().copied());
    let mut traced: Vec<Traced<'a>> = Vec::new();
    for (host, endpoint, found) in &endpoint_calls(hosts, rows.iter().copied()) {
        let by = (
            endpoint.command.method.clone(),
            endpoint.command.path.clone(),
        );
        for &row in found {
            let form = call_kind(row) == Some(CallKind::Form);
            for (carrier, name, scheme, value) in sent(row, &mut budget) {
                // What somebody typed into a page's form is no credential of the page.
                if form && carrier == Carrier::Body {
                    continue;
                }
                let at = match traced
                    .iter()
                    .position(|t| t.host == *host && t.carrier == carrier && t.name == name)
                {
                    Some(at) => at,
                    None => {
                        traced.push(Traced {
                            host: *host,
                            carrier,
                            name,
                            scheme,
                            values: Vec::new(),
                            sent_by: Vec::new(),
                        });
                        traced.len() - 1
                    }
                };
                let credential = &mut traced[at];
                if !credential.sent_by.contains(&by) {
                    credential.sent_by.push(by.clone());
                }
                if let Some(seen) = credential
                    .values
                    .iter_mut()
                    .find(|seen| seen.value == value)
                {
                    if row.started_at < seen.first.started_at {
                        seen.first = row;
                    }
                    seen.last_at = seen.last_at.max(row.started_at);
                } else if credential.values.len() < VALUES {
                    credential.values.push(Sent {
                        value,
                        first: row,
                        last_at: row.started_at,
                    });
                }
            }
        }
    }
    // The values searched: shortest first into the pattern's room, then longest first so
    // a value inside another is not found in its place.
    let mut texts: Vec<&str> = traced
        .iter()
        .flat_map(|t| &t.values)
        .map(|seen| seen.value.as_str())
        .filter(|value| value.len() <= VALUE_MAX)
        .collect();
    texts.sort_by(|a, b| a.len().cmp(&b.len()).then(a.cmp(b)));
    texts.dedup();
    let mut room = PATTERN_MAX;
    texts.retain(|text| {
        let fits = text.len() <= room;
        if fits {
            room -= text.len();
        }
        fits
    });
    texts.reverse();
    let pattern = if texts.is_empty() {
        None
    } else {
        let alternatives: Vec<String> = texts.iter().map(|text| regex::escape(text)).collect();
        Regex::new(&alternatives.join("|")).ok()
    };
    if pattern.is_none() {
        texts.clear();
    }
    let searched: HashSet<&str> = texts.iter().copied().collect();
    // When each value was first sent, by any call of the scan. Oldest first.
    let mut first_use: HashMap<&str, &'a StoredRequest> = HashMap::new();
    for &row in rows.iter().rev() {
        let mut found: Vec<&str> = texts
            .iter()
            .copied()
            .filter(|text| {
                row.url.contains(text)
                    || row
                        .request_headers
                        .iter()
                        .flatten()
                        .any(|(_, value)| value.contains(text))
            })
            .collect();
        if let (Some(pattern), Some(body)) = (&pattern, row.request_text())
            && budget > 0
        {
            let body = cut(&body, BODY_SEARCHED.min(budget));
            budget -= body.len();
            found.extend(
                pattern
                    .find_iter(body)
                    .filter_map(|hit| searched.get(hit.as_str()).copied()),
            );
        }
        for text in found {
            first_use.entry(text).or_insert(row);
        }
    }
    // A value read out of an escaped JSON body may not be found as it is written.
    for seen in traced.iter().flat_map(|t| &t.values) {
        let value = seen.value.as_str();
        if !searched.contains(value) {
            continue;
        }
        let first = first_use.entry(value).or_insert(seen.first);
        if seen.first.started_at < first.started_at {
            *first = seen.first;
        }
    }
    let mut best: HashMap<&str, Hit<'a>> = HashMap::new();
    // Per host, each credential named cookie a listed endpoint set, the newest last.
    let mut set_cookies: Vec<(usize, &'a str, &'a str, &ShelfEndpoint)> = Vec::new();
    // Oldest first: the search budget goes to the rows that can issue a value.
    for &row in rows.iter().rev() {
        let mut offer = |text: &str, rank: u8, how: How| {
            let Some((&text, first)) = first_use.get_key_value(text) else {
                return;
            };
            let before = row.request_id != first.request_id
                && row
                    .completed_at
                    .is_some_and(|done| done <= first.started_at);
            if before
                && best
                    .get(text)
                    .is_none_or(|hit| (rank, row.started_at) < (hit.rank, hit.row.started_at))
            {
                best.insert(text, Hit { rank, row, how });
            }
        };
        for (name, value) in row.response_headers.iter().flatten() {
            if name.eq_ignore_ascii_case("set-cookie") {
                for line in value.lines() {
                    let pair = line.split(';').next().unwrap_or_default();
                    let Some((cookie, value)) = pair.split_once('=') else {
                        continue;
                    };
                    let (cookie, value) = (cookie.trim(), value.trim());
                    offer(value, 0, How::SetCookie(cookie.to_owned()));
                    if credential_name(cookie)
                        && real_value(value)
                        && let Some(&(host, endpoint)) = of_endpoint.get(row.request_id.as_str())
                    {
                        let set = (host, cookie, value, endpoint);
                        match set_cookies
                            .iter_mut()
                            .find(|known| known.0 == host && known.1 == cookie)
                        {
                            Some(known) => *known = set,
                            None => set_cookies.push(set),
                        }
                    }
                }
            } else {
                for text in texts.iter().filter(|text| value.contains(**text)) {
                    offer(text, 0, How::Header(name.to_ascii_lowercase()));
                }
            }
        }
        let Some(pattern) = pattern.as_ref().filter(|_| budget > 0) else {
            continue;
        };
        let Some(body) = row
            .response_body
            .as_deref()
            .filter(|_| row.response_body_base64 != Some(true))
        else {
            continue;
        };
        let body = cut(body, BODY_SEARCHED.min(budget));
        budget -= body.len();
        let (rank, how) = if matches!(row.resource_type.as_str(), "Document" | "Script") {
            (1, How::Page)
        } else if row
            .mime_type
            .as_deref()
            .is_some_and(|mime| mime.to_ascii_lowercase().contains("json"))
        {
            (0, How::Json)
        } else {
            (0, How::Body)
        };
        for found in pattern.find_iter(body) {
            offer(found.as_str(), rank, how.clone());
        }
    }
    let mut out: Vec<Vec<Credential>> = vec![Vec::new(); hosts.full.len()];
    for credential in &traced {
        let Some(newest) = credential.values.iter().max_by_key(|seen| seen.last_at) else {
            continue;
        };
        let value = newest.value.as_str();
        // The source of the value printed, and not of an older one.
        let source = match best.get(value) {
            _ if !searched.contains(value) => Source::NotSearched,
            None => Source::Unknown,
            Some(hit) => named(hit, value, hosts, &of_endpoint, target, &mut budget),
        };
        out[credential.host].push(Credential {
            carrier: credential.carrier,
            name: credential.name.clone(),
            scheme: credential.scheme.clone(),
            value: cut(value, VALUE_MAX).to_owned(),
            length: value.chars().count(),
            cut: value.len() > VALUE_MAX,
            values: credential.values.len(),
            kind: kind_of(value),
            source,
            sent_by: credential.sent_by.clone(),
        });
    }
    // A cookie a listed endpoint set, that no captured call shows being sent: the capture
    // of a request is taken before the browser adds its cookies.
    for (host, cookie, value, endpoint) in set_cookies {
        if out[host]
            .iter()
            .any(|known| known.carrier == Carrier::Cookie && known.name == cookie)
        {
            continue;
        }
        out[host].push(Credential {
            carrier: Carrier::Cookie,
            name: cookie.to_owned(),
            scheme: None,
            value: cut(value, VALUE_MAX).to_owned(),
            length: value.chars().count(),
            cut: value.len() > VALUE_MAX,
            values: 1,
            kind: kind_of(value),
            source: Source::Response {
                method: endpoint.command.method.clone(),
                path: endpoint.command.path.clone(),
                field: Field::SetCookie(cookie.to_owned()),
            },
            sent_by: Vec::new(),
        });
    }
    hosts
        .full
        .iter()
        .zip(out)
        .filter(|(_, found)| !found.is_empty())
        .map(|(host, found)| (host.site.title.clone(), found))
        .collect()
}

/// The source `hit` names for `text`: a listed endpoint's response, a call of a host
/// with a section, a page file of the target's site, or else a host outside the report.
/// A JSON field's path is read within `budget`, which it takes from.
fn named(
    hit: &Hit,
    text: &str,
    hosts: &ApiHosts,
    of_endpoint: &HashMap<&str, (usize, &ShelfEndpoint)>,
    target: &str,
    budget: &mut usize,
) -> Source {
    let origin = url::Url::parse(&hit.row.url)
        .ok()
        .map(|url| url.origin().ascii_serialization());
    let report_host = hosts
        .full
        .iter()
        .find(|host| origin.as_deref() == Some(host.site.base_url.as_str()));
    if matches!(hit.how, How::Page) {
        return if same_site(target, &hit.row.url) || report_host.is_some() {
            Source::Page {
                file: file_name(&hit.row.url),
            }
        } else {
            Source::Outside
        };
    }
    let Some((_, endpoint)) = of_endpoint.get(hit.row.request_id.as_str()) else {
        return match report_host {
            Some(host) => Source::Host {
                host: host.site.title.clone(),
            },
            None => Source::Outside,
        };
    };
    let field = match &hit.how {
        How::Json => {
            let length = hit
                .row
                .response_body
                .as_deref()
                .map_or(0, |body| body.len().min(BODY_SEARCHED));
            if length <= *budget {
                *budget -= length;
                Field::Body(json_field(hit.row, text))
            } else {
                Field::Body(None)
            }
        }
        How::Header(name) => Field::Header(name.clone()),
        How::SetCookie(name) => Field::SetCookie(name.clone()),
        How::Body | How::Page => Field::Body(None),
    };
    Source::Response {
        method: endpoint.command.method.clone(),
        path: endpoint.command.path.clone(),
        field,
    }
}

/// A page file as the report names it: its host and path, without the query.
fn file_name(url: &str) -> String {
    let host = url::Url::parse(url).ok().and_then(|url| {
        let host = url.host_str()?.to_owned();
        Some(match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host,
        })
    });
    format!("{}{}", host.unwrap_or_default(), page_path(url))
}

/// The dotted path of the JSON field of `row`'s answer that holds `text`.
fn json_field(row: &StoredRequest, text: &str) -> Option<String> {
    let body = cut(row.response_body.as_deref()?, BODY_SEARCHED);
    let value: Value = serde_json::from_str(body).ok()?;
    let mut strings = Vec::new();
    walk("", &value, 0, &mut strings);
    strings
        .into_iter()
        .find(|(_, value)| value.contains(text))
        .map(|(path, _)| path)
}

/// The tables of the credentials `found` of one host, in `lang`: one table, and a note
/// when a source is unknown.
pub(crate) fn tables(found: &[Credential], lang: Lang) -> Vec<Table> {
    let t = |key: &'static str| lang.t(key).to_owned();
    let mut out = vec![Table {
        caption: lang
            .t("apiScan.creds.caption")
            .replace("{n}", &found.len().to_string()),
        head: [
            "apiScan.params.name",
            "apiScan.params.where",
            "apiScan.creds.value",
            "apiScan.creds.what",
            "apiScan.creds.source",
            "apiScan.creds.sentBy",
        ]
        .into_iter()
        .map(t)
        .collect(),
        rows: found
            .iter()
            .map(|credential| row(credential, lang))
            .collect(),
    }];
    if found
        .iter()
        .any(|credential| credential.source == Source::Unknown)
    {
        out.push(Table {
            caption: t("apiScan.creds.unknownNote"),
            ..Table::default()
        });
    }
    out
}

/// The cells of one credential.
fn row(credential: &Credential, lang: Lang) -> Vec<String> {
    let t = |key: &'static str| lang.t(key).to_owned();
    let scheme = credential.scheme.as_deref().filter(|scheme| {
        scheme.len() <= 20
            && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    let (place, label) = match credential.carrier {
        Carrier::Authorization => (
            t("apiScan.params.header"),
            scheme.unwrap_or("Authorization").to_owned(),
        ),
        Carrier::Header => (t("apiScan.params.header"), t("apiScan.creds.customHeader")),
        Carrier::Cookie => (t("apiScan.creds.cookie"), t("apiScan.creds.cookie")),
        Carrier::Query => (t("apiScan.params.query"), t("apiScan.creds.field")),
        Carrier::Body => (t("apiScan.params.body"), t("apiScan.creds.field")),
    };
    let length = lang
        .t("apiScan.creds.chars")
        .replace("{n}", &credential.length.to_string());
    let what = match &credential.kind {
        Kind::Opaque => format!("{label} {} ({length})", t("apiScan.creds.opaque")),
        Kind::Jwt { alg, claims } => {
            let mut what = format!("{label} JWT ({length})");
            if let Some(alg) = alg {
                what.push_str(&format!(". alg {alg}"));
            }
            if !claims.is_empty() {
                what.push_str(&format!(
                    ". {}",
                    lang.t("apiScan.creds.claims")
                        .replace("{names}", &claims.join(" "))
                ));
            }
            what
        }
    };
    let mut what = what;
    if credential.cut {
        what.push_str(&format!(". {}", t("apiScan.creds.cut")));
    }
    if credential.values > 1 {
        what.push_str(&format!(
            ". {}",
            lang.t("apiScan.creds.values")
                .replace("{n}", &credential.values.to_string())
        ));
    }
    let source = match &credential.source {
        Source::Response {
            method,
            path,
            field,
        } => {
            let field = match field {
                Field::Body(Some(name)) => lang
                    .t("apiScan.creds.responseField")
                    .replace("{name}", name),
                Field::Body(None) => t("apiScan.creds.responseBody"),
                Field::Header(name) => lang
                    .t("apiScan.creds.responseHeader")
                    .replace("{name}", name),
                Field::SetCookie(name) => format!("Set-Cookie {name}"),
            };
            lang.t("apiScan.creds.issued")
                .replace("{endpoint}", &format!("{method} {path}"))
                .replace("{field}", &field)
        }
        Source::Page { file } => lang.t("apiScan.creds.page").replace("{file}", file),
        Source::Host { host } => lang.t("apiScan.creds.host").replace("{host}", host),
        Source::Outside => t("apiScan.creds.outside"),
        Source::NotSearched => t("apiScan.creds.notSearched"),
        Source::Unknown => t("apiScan.creds.unknown"),
    };
    let sent_by = match credential.sent_by.as_slice() {
        [] => t("apiScan.creds.notCaptured"),
        [(method, path)] => format!("{method} {path}"),
        [(method, path), rest @ ..] => lang
            .t("apiScan.creds.more")
            .replace("{first}", &format!("{method} {path}"))
            .replace("{n}", &rest.len().to_string()),
    };
    vec![
        credential.name.clone(),
        place,
        shown(&credential.value).unwrap_or_else(|| t("apiScan.params.masked")),
        what,
        source,
        sent_by,
    ]
}

/// The report's Credentials part, or `None` when no host sent one.
pub(crate) fn part(found: &Credentials, lang: Lang) -> Option<CredentialsPart> {
    (!found.is_empty()).then(|| CredentialsPart {
        heading: lang.t("apiScan.creds.heading").to_owned(),
        hosts: found
            .iter()
            .map(|(host, credentials)| (host.clone(), tables(credentials, lang)))
            .collect(),
    })
}

/// The sentence at the top of the report and of its Markdown map when either prints a
/// credential's value.
pub(crate) fn notice(found: &Credentials, lang: Lang) -> Option<String> {
    found
        .iter()
        .flat_map(|(_, credentials)| credentials)
        .any(|credential| shown(&credential.value).is_some())
        .then(|| lang.t("apiScan.creds.notice").to_owned())
}

/// `markdown` (the Markdown map) with [`notice`] on top as a quote, when it has one.
pub(crate) fn with_notice(markdown: String, found: &Credentials, lang: Lang) -> String {
    match notice(found, lang) {
        Some(notice) => format!("> {notice}\n\n{markdown}"),
        None => markdown,
    }
}

#[cfg(test)]
mod tests {
    use rever_core::traffic::Headers;

    use super::*;
    use crate::scan_report::tests::{site, structure};
    use crate::scan_report::{ApiHost, Why};

    const API: &str = "https://api.made-up.test";
    const TARGET: &str = "https://www.made-up.test";
    /// A made-up JWT: `{"alg":"HS256","typ":"JWT"}`, `{"sub":"made-up-user-42",
    /// "exp":1999999999,"role":"made-up-admin"}`.
    const TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJtYWRlLXVwLXVzZXItNDIiLCJleHAiOjE5OTk5OTk5OTksInJvbGUiOiJtYWRlLXVwLWFkbWluIn0.bWFkZS11cC1zaWduYXR1cmU";
    /// The sha256, sha1 and md5 hex digests of [`TOKEN`].
    const DIGESTS: [&str; 3] = [
        "e6153c352ff8d7f5540ffd3d98772bf2b8dac68c18bc70ee05ab0f54a14f11c2",
        "185ac71b041ca04eafe6d87052e4c8d9737d9eac",
        "a6c075a4d55e1d48261272bdaf3c0bb9",
    ];

    /// A call of the scan's tab at `at` ms.
    fn call(id: &str, at: u64, method: &str, url: &str) -> StoredRequest {
        StoredRequest {
            request_id: id.to_owned(),
            started_at: at,
            completed_at: Some(at + 1),
            tab_id: Some(1),
            url: url.to_owned(),
            host: url::Url::parse(url)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
                .unwrap_or_default(),
            method: method.to_owned(),
            resource_type: "Fetch".to_owned(),
            request_headers: Some(Headers::new()),
            status: Some(200),
            ..StoredRequest::default()
        }
    }

    fn sending(mut row: StoredRequest, name: &str, value: &str) -> StoredRequest {
        row.request_headers
            .get_or_insert_default()
            .insert(name.to_owned(), value.to_owned());
        row
    }

    fn answering(mut row: StoredRequest, mime: &str, body: &str) -> StoredRequest {
        row.mime_type = Some(mime.to_owned());
        row.response_body = Some(body.to_owned());
        row
    }

    fn hosts(endpoints: Vec<ShelfEndpoint>) -> ApiHosts {
        ApiHosts {
            full: vec![ApiHost {
                site: site(API, endpoints),
                observed: None,
                why: Why::SameSite,
                uncommanded: 0,
            }],
            others: Vec::new(),
        }
    }

    /// [`credentials`] over `rows`, handed newest first as the capture lists them.
    fn trace(hosts: &ApiHosts, rows: &[StoredRequest]) -> Credentials {
        let mut rows: Vec<&StoredRequest> = rows.iter().collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.started_at));
        credentials(hosts, &rows, TARGET)
    }

    fn only(found: &Credentials) -> &Credential {
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].0, "api.made-up.test");
        assert_eq!(found[0].1.len(), 1, "{found:?}");
        &found[0].1[0]
    }

    fn endpoints(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(m, p)| ((*m).to_owned(), (*p).to_owned()))
            .collect()
    }

    /// A login answered with [`TOKEN`] and two later calls that send it.
    fn login_fixture() -> (ApiHosts, Vec<StoredRequest>) {
        let hosts = hosts(vec![
            structure("POST", "/v1/login"),
            structure("GET", "/v1/me"),
            structure("GET", "/v1/orders"),
        ]);
        let mut login = answering(
            call("1", 10, "POST", &format!("{API}/v1/login")),
            "application/json",
            &format!(r#"{{"data":{{"access_token":"{TOKEN}","expires_in":3600}}}}"#),
        );
        login.request_post_data =
            Some(r#"{"email":"someone@made-up.test","password":"made-up-password"}"#.to_owned());
        let login = sending(login, "content-type", "application/json");
        let bearer = format!("Bearer {TOKEN}");
        let me = sending(
            call("2", 20, "GET", &format!("{API}/v1/me")),
            "Authorization",
            &bearer,
        );
        let orders = sending(
            call("3", 30, "GET", &format!("{API}/v1/orders")),
            "Authorization",
            &bearer,
        );
        (hosts, vec![login, me, orders])
    }

    #[test]
    fn a_login_response_field_becomes_a_bearer_header_on_later_calls() {
        let (hosts, rows) = login_fixture();
        let found = trace(&hosts, &rows);
        let credential = only(&found);
        assert_eq!(credential.carrier, Carrier::Authorization);
        assert_eq!(credential.scheme.as_deref(), Some("Bearer"));
        assert_eq!(credential.value, TOKEN);
        assert_eq!(
            credential.source,
            Source::Response {
                method: "POST".to_owned(),
                path: "/v1/login".to_owned(),
                field: Field::Body(Some("data.access_token".to_owned())),
            }
        );
        assert_eq!(
            credential.sent_by,
            endpoints(&[("GET", "/v1/me"), ("GET", "/v1/orders")])
        );
        let cells = row(credential, Lang::En);
        assert_eq!(
            cells[4],
            "issued by POST /v1/login (response field data.access_token)"
        );
        assert_eq!(cells[5], "GET /v1/me and 1 more");
        let cells = row(credential, Lang::Ko);
        assert_eq!(
            cells[4],
            "POST /v1/login 응답에서 발급 (응답 필드 data.access_token)"
        );
    }

    #[test]
    fn a_set_cookie_becomes_a_cookie_on_later_calls() {
        let hosts = hosts(vec![
            structure("POST", "/v1/session"),
            structure("GET", "/v1/me"),
        ]);
        let mut session = call("1", 10, "POST", &format!("{API}/v1/session"));
        let mut set = Headers::new();
        set.insert(
            "set-cookie".to_owned(),
            "sid=made-up-session-0001; HttpOnly\ntheme=made-up-dark-theme".to_owned(),
        );
        session.response_headers = Some(set);
        let me = sending(
            call("2", 20, "GET", &format!("{API}/v1/me")),
            "Cookie",
            "sid=made-up-session-0001; theme=made-up-dark-theme",
        );
        let issued = Source::Response {
            method: "POST".to_owned(),
            path: "/v1/session".to_owned(),
            field: Field::SetCookie("sid".to_owned()),
        };
        let found = trace(&hosts, &[session.clone(), me]);
        let credential = only(&found);
        assert_eq!(credential.carrier, Carrier::Cookie);
        assert_eq!(credential.name, "sid");
        assert_eq!(credential.source, issued);
        assert_eq!(credential.sent_by, endpoints(&[("GET", "/v1/me")]));
        assert_eq!(
            row(credential, Lang::En)[4],
            "issued by POST /v1/session (Set-Cookie sid)"
        );
        // The capture of a request is taken before the browser adds its cookies: the
        // cookie is still listed, as set and not seen sent.
        let me = call("2", 20, "GET", &format!("{API}/v1/me"));
        let found = trace(&hosts, &[session, me]);
        let credential = only(&found);
        assert_eq!(credential.source, issued);
        assert!(credential.sent_by.is_empty());
        assert_eq!(
            row(credential, Lang::En)[5],
            "set by this response. Sending was not captured"
        );
    }

    #[test]
    fn a_token_in_a_page_script_and_in_no_response_is_in_the_page() {
        let hosts = hosts(vec![structure("GET", "/v1/items")]);
        let mut script = answering(
            call("1", 5, "GET", "https://www.made-up.test/static/app.js?v=3"),
            "application/javascript",
            r#"window.KEY="made-up-api-key-0042";"#,
        );
        script.resource_type = "Script".to_owned();
        let items = sending(
            call("2", 20, "GET", &format!("{API}/v1/items")),
            "x-api-key",
            "made-up-api-key-0042",
        );
        let found = trace(&hosts, &[script, items]);
        let credential = only(&found);
        assert_eq!(credential.carrier, Carrier::Header);
        assert_eq!(credential.name, "x-api-key");
        assert_eq!(
            credential.source,
            Source::Page {
                file: "www.made-up.test/static/app.js".to_owned()
            }
        );
        let cells = row(credential, Lang::En);
        assert_eq!(cells[4], "in the page file www.made-up.test/static/app.js");
        assert_eq!(cells[3], "custom header opaque value (20 chars)");
    }

    #[test]
    fn no_match_is_unknown_and_a_short_value_is_ignored() {
        let hosts = hosts(vec![structure("GET", "/v1/me")]);
        let me = sending(
            sending(
                call("1", 20, "GET", &format!("{API}/v1/me?access_token=abc")),
                "Authorization",
                "Bearer null",
            ),
            "x-api-key",
            "made-up-unknown-key",
        );
        // A response after the first call that sent the value did not issue it.
        let echo = answering(
            call("2", 30, "GET", &format!("{API}/v1/me")),
            "application/json",
            r#"{"key":"made-up-unknown-key"}"#,
        );
        let found = trace(&hosts, &[me, echo]);
        let credential = only(&found);
        assert_eq!(credential.name, "x-api-key");
        assert_eq!(credential.source, Source::Unknown);
        let tables = tables(&found[0].1, Lang::En);
        assert_eq!(tables.len(), 2);
        assert!(tables[1].caption.starts_with("Unknown means"));
        assert!(trace(&hosts, &[]).is_empty());
    }

    #[test]
    fn a_jwt_shows_its_alg_and_claim_names_and_no_claim_value() {
        assert_eq!(
            kind_of(TOKEN),
            Kind::Jwt {
                alg: Some("HS256".to_owned()),
                claims: vec!["sub".to_owned(), "exp".to_owned(), "role".to_owned()],
            }
        );
        assert_eq!(kind_of("made-up.opaque.value"), Kind::Opaque);
        assert_eq!(kind_of("made-up-opaque-value"), Kind::Opaque);
        let (hosts, rows) = login_fixture();
        let found = trace(&hosts, &rows);
        let what = &row(only(&found), Lang::En)[3];
        assert_eq!(
            what,
            "Bearer JWT (148 chars). alg HS256. claims sub exp role"
        );
        let text: String = tables(&found[0].1, Lang::En)
            .iter()
            .flat_map(|table| table.rows.iter().flatten())
            .cloned()
            .collect();
        for claim in ["made-up-user-42", "made-up-admin", "1999999999"] {
            assert!(!text.contains(claim), "{claim} in {text}");
        }
    }

    #[test]
    fn a_source_on_a_host_outside_the_report_is_not_named() {
        let hosts = hosts(vec![structure("GET", "/v1/me")]);
        let issued = answering(
            call(
                "1",
                10,
                "POST",
                "https://auth.other-made-up.test/oauth/token",
            ),
            "application/json",
            r#"{"access_token":"made-up-outside-token"}"#,
        );
        let me = sending(
            call("2", 20, "GET", &format!("{API}/v1/me")),
            "Authorization",
            "Bearer made-up-outside-token",
        );
        // Sent only to a host outside the report: not listed at all.
        let elsewhere = sending(
            call("3", 30, "GET", "https://cdn.other-made-up.test/v1/me"),
            "Authorization",
            "Bearer made-up-elsewhere-only",
        );
        let found = trace(&hosts, &[issued, me, elsewhere]);
        let credential = only(&found);
        assert_eq!(credential.source, Source::Outside);
        let text: String = tables(&found[0].1, Lang::En)
            .iter()
            .flat_map(|table| table.rows.iter().flatten())
            .cloned()
            .collect();
        assert!(text.contains("issued by a host outside this report"));
        assert!(!text.contains("other-made-up") && !text.contains("/oauth/token"));
        assert!(!text.contains("made-up-elsewhere-only"));
        // A page file of another site is not named either.
        let mut script = answering(
            call("4", 5, "GET", "https://cdn.other-made-up.test/lib.js"),
            "application/javascript",
            r#"var k="made-up-api-key-0042";"#,
        );
        script.resource_type = "Script".to_owned();
        let items = sending(
            call("5", 20, "GET", &format!("{API}/v1/me")),
            "x-api-key",
            "made-up-api-key-0042",
        );
        assert_eq!(
            only(&trace(&hosts, &[script, items])).source,
            Source::Outside
        );
    }

    /// The fixture's Markdown map part and HTML report as the app makes them.
    fn reports(hosts: &ApiHosts, rows: &[StoredRequest]) -> (String, String, Credentials) {
        let found = trace(hosts, rows);
        let tables = crate::scan_params::endpoint_tables(hosts, rows, Lang::En);
        let markdown = with_notice(
            crate::scan_params::markdown(hosts, &tables, &found, Lang::En),
            &found,
            Lang::En,
        );
        let mut endpoints: Vec<rever_scan_report::EndpointRow> = hosts.full[0]
            .site
            .endpoints
            .iter()
            .map(|endpoint| rever_scan_report::EndpointRow {
                host: "api.made-up.test".to_owned(),
                method: endpoint.command.method.clone(),
                path: endpoint.command.path.clone(),
                shelf: Some(endpoint.clone()),
                ..rever_scan_report::EndpointRow::default()
            })
            .collect();
        crate::scan_params::attach(&mut endpoints, hosts, &tables);
        let html = rever_scan_report::render(&rever_scan_report::ReportInput {
            endpoints,
            kind: rever_scan_report::ReportKind::ApiScan,
            credentials: part(&found, Lang::En),
            notice: notice(&found, Lang::En),
            ..rever_scan_report::ReportInput::default()
        });
        (markdown, html, found)
    }

    #[test]
    fn the_report_and_the_map_print_the_credential_with_a_notice() {
        let (hosts, rows) = login_fixture();
        let (markdown, html, _) = reports(&hosts, &rows);
        let notice = "This report contains live credentials. Do not share it.";
        assert!(markdown.starts_with(&format!("> {notice}")), "{markdown}");
        assert!(html.contains(&format!("<p class=\"note\">{notice}</p>")));
        // In the Credentials part and in the example of the header's table row.
        let credentials = markdown
            .split("#### Credentials")
            .nth(1)
            .expect("a Credentials part");
        assert!(credentials.contains(&format!("| `authorization` | header | `{TOKEN}` |")));
        assert!(markdown.contains(&format!(
            "| `authorization` | header | string | one call only | `Bearer {TOKEN}` |"
        )));
        assert!(html.contains("<section id=\"credentials\">"));
        assert!(html.contains(&format!("<td>{TOKEN}</td>")));
        assert!(html.contains(&format!("<td>Bearer {TOKEN}</td>")));
        // A password and an email of the same calls stay masked.
        for private in ["made-up-password", "someone@made-up.test"] {
            assert!(!markdown.contains(private), "{private} in the Markdown");
            assert!(!html.contains(private), "{private} in the HTML");
        }
        assert!(markdown.contains("| `password` | body | string | one call only | masked |"));
        assert!(markdown.contains("| `email` | body | string | one call only | masked |"));
    }

    #[test]
    fn a_report_with_no_credential_has_no_notice() {
        let hosts = hosts(vec![structure("GET", "/v1/items")]);
        let items = call("1", 10, "GET", &format!("{API}/v1/items?page=2"));
        let (markdown, html, found) = reports(&hosts, &[items]);
        assert!(found.is_empty());
        assert!(notice(&found, Lang::En).is_none());
        assert!(part(&found, Lang::En).is_none());
        assert!(!markdown.contains("live credentials") && !markdown.contains("Credentials"));
        assert!(!html.contains("live credentials") && !html.contains("id=\"credentials\""));
    }

    #[test]
    fn a_value_with_markup_is_printed_escaped() {
        let hosts = hosts(vec![structure("GET", "/v1/me")]);
        let me = sending(
            call("1", 10, "GET", &format!("{API}/v1/me")),
            "x-api-key",
            "made-up<b>\"&'key",
        );
        let (_, html, found) = reports(&hosts, &[me]);
        assert_eq!(only(&found).value, "made-up<b>\"&'key");
        assert!(html.contains("<td>made-up&lt;b&gt;&quot;&amp;&#39;key</td>"));
        assert!(!html.contains("made-up<b>"));
    }

    #[test]
    fn scan_calls_recover_credentials_only_for_the_report() {
        let (mut hosts, rows) = login_fixture();
        let capture = std::sync::Arc::new(std::sync::Mutex::new(
            crate::scan_params::ScanCapture::default(),
        ));
        let mut live = rever_core::traffic::TrafficStore::default();
        for row in rows {
            live.upsert(
                rever_core::traffic::RequestPatch {
                    request_id: row.request_id,
                    tab_id: row.tab_id,
                    url: Some(row.url),
                    method: Some(row.method),
                    resource_type: Some(row.resource_type),
                    status: row.status,
                    completed_at: row.completed_at,
                    mime_type: row.mime_type,
                    request_headers: row.request_headers,
                    response_body: row.response_body,
                    ..Default::default()
                },
                row.started_at,
            );
        }
        let tabs = HashSet::from([1]);
        capture.lock().unwrap().tabs = tabs.clone();
        crate::scan_params::ScanCapture::attach(
            &capture,
            &mut live,
            1,
            crate::scan::ScanPurpose::ApiScan,
        );
        live.clear();
        let rows = capture.lock().unwrap().finish().merged(&[], 1, &tabs);
        assert!(only(&trace(&hosts, &rows)).value == TOKEN);
        crate::scan_params::mark(&mut hosts, &rows, &[]);
        let input =
            crate::scan_report::api_report_input(Default::default(), TARGET, &[], &hosts, 1);
        let prompt = crate::scan_summary::prompt(
            &crate::scan_summary::items(&input.endpoints, &rows),
            Lang::En,
        );
        assert!(prompt.contains("response:"));
        let bundle = serde_json::to_string(&crate::scan_report::api_bundle(
            &hosts.full[0].site,
            &rows,
            "rever test",
            &Default::default(),
        ))
        .unwrap();
        for text in [prompt, bundle] {
            assert!(!text.contains(TOKEN));
            assert!(!DIGESTS.iter().any(|digest| text.contains(digest)));
        }
    }

    #[test]
    fn the_summary_input_the_export_and_the_scan_log_hold_no_credential() {
        use std::hash::{Hash, Hasher};
        let (hosts, rows) = login_fixture();
        let (markdown, ..) = reports(&hosts, &rows);
        let tables = crate::scan_params::endpoint_tables(&hosts, &rows, Lang::En);
        let mut endpoints: Vec<rever_scan_report::EndpointRow> = hosts.full[0]
            .site
            .endpoints
            .iter()
            .map(|endpoint| rever_scan_report::EndpointRow {
                host: "api.made-up.test".to_owned(),
                method: endpoint.command.method.clone(),
                path: endpoint.command.path.clone(),
                shelf: Some(endpoint.clone()),
                ..rever_scan_report::EndpointRow::default()
            })
            .collect();
        crate::scan_params::attach(&mut endpoints, &hosts, &tables);
        let summary_input =
            crate::scan_summary::prompt(&crate::scan_summary::items(&endpoints, &rows), Lang::En);
        let bundle = serde_json::to_string(&crate::scan_report::api_bundle(
            &hosts.full[0].site,
            &rows,
            "rever test",
            &Default::default(),
        ))
        .expect("a bundle");
        let mut scan = crate::scan::ScanRun::api_scan(TARGET, 1);
        scan.set_report(Ok(markdown), Lang::En);
        let log: String = scan.log.iter().map(|line| line.text.clone()).collect();
        let mut digests: Vec<String> = DIGESTS.iter().map(|d| (*d).to_owned()).collect();
        for value in [TOKEN.to_owned(), format!("Bearer {TOKEN}")] {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            value.hash(&mut hasher);
            digests.push(format!("{:x}", hasher.finish()));
        }
        for (what, text) in [
            ("summary input", &summary_input),
            ("export bundle", &bundle),
            ("scan log", &log),
        ] {
            assert!(!text.contains(TOKEN), "the token in the {what}");
            for digest in &digests {
                assert!(!text.contains(digest.as_str()), "a digest in the {what}");
            }
        }
    }

    #[test]
    fn a_password_and_an_email_under_a_credential_named_parent_stay_masked() {
        let hosts = hosts(vec![structure("POST", "/v1/login")]);
        let bodies = [
            (
                "application/json",
                r#"{"auth":{"email":"someone@made-up.test","password":"made-up-password"}}"#,
            ),
            (
                "application/json",
                r#"{"credentials":{"username":"made-up-username","password":"made-up-password"}}"#,
            ),
            (
                "application/x-www-form-urlencoded",
                "session%5Bemail%5D=someone%40made-up.test&session%5Bpassword%5D=made-up-password",
            ),
        ];
        for (kind, body) in bodies {
            let mut login = sending(
                call("1", 10, "POST", &format!("{API}/v1/login")),
                "content-type",
                kind,
            );
            login.request_post_data = Some(body.to_owned());
            let (markdown, html, found) = reports(&hosts, &[login]);
            assert!(found.is_empty(), "{body}: {found:?}");
            for private in [
                "made-up-password",
                "someone@made-up.test",
                "made-up-username",
            ] {
                assert!(
                    !markdown.contains(private),
                    "{private} in the Markdown of {body}"
                );
                assert!(!html.contains(private), "{private} in the HTML of {body}");
            }
            assert!(markdown.contains("| masked |"), "{markdown}");
        }
    }

    #[test]
    fn what_a_user_typed_into_a_form_is_no_credential_and_stays_masked() {
        let hosts = hosts(vec![structure("POST", "/v1/keys")]);
        let mut form = sending(
            call("1", 10, "POST", &format!("{API}/v1/keys")),
            "content-type",
            "application/x-www-form-urlencoded",
        );
        form.request_post_data = Some(format!("access_token={TOKEN}"));
        assert_eq!(
            only(&trace(&hosts, &[form.clone()])).carrier,
            Carrier::Body,
            "a script sent it"
        );
        form.resource_type = "Document".to_owned();
        assert!(trace(&hosts, &[form.clone()]).is_empty());
        let masked = summary_credentials(&[form], &HashSet::from([TOKEN]));
        assert!(masked.contains(TOKEN));
    }

    #[test]
    fn a_response_that_completed_after_the_first_use_is_not_the_issuer() {
        let hosts = hosts(vec![
            structure("POST", "/v1/login"),
            structure("GET", "/v1/session"),
            structure("GET", "/v1/me"),
        ]);
        // A long poll that started first and echoed the token after the first use.
        let mut echo = answering(
            call("1", 5, "GET", &format!("{API}/v1/session")),
            "application/json",
            &format!(r#"{{"token":"{TOKEN}"}}"#),
        );
        echo.completed_at = Some(25);
        let login = answering(
            call("2", 8, "POST", &format!("{API}/v1/login")),
            "application/json",
            &format!(r#"{{"access_token":"{TOKEN}"}}"#),
        );
        let me = sending(
            call("3", 20, "GET", &format!("{API}/v1/me")),
            "Authorization",
            &format!("Bearer {TOKEN}"),
        );
        let found = trace(&hosts, &[echo.clone(), login, me.clone()]);
        assert_eq!(
            only(&found).source,
            Source::Response {
                method: "POST".to_owned(),
                path: "/v1/login".to_owned(),
                field: Field::Body(Some("access_token".to_owned())),
            }
        );
        // With the echo alone, nothing issued it. A row with no completion time neither.
        assert_eq!(
            only(&trace(&hosts, &[echo, me.clone()])).source,
            Source::Unknown
        );
        let mut open = answering(
            call("4", 8, "POST", &format!("{API}/v1/login")),
            "application/json",
            &format!(r#"{{"access_token":"{TOKEN}"}}"#),
        );
        open.completed_at = None;
        assert_eq!(only(&trace(&hosts, &[open, me])).source, Source::Unknown);
    }

    #[test]
    fn more_than_twenty_calls_keep_the_true_issuer_and_first_use() {
        let hosts = hosts(vec![
            structure("GET", "/v1/session"),
            structure("GET", "/v1/me"),
            structure("GET", "/v1/profile"),
        ]);
        let bearer = format!("Bearer {TOKEN}");
        // The oldest of 25 polls issued the token, and all of them echo it.
        let mut rows: Vec<StoredRequest> = (0..25)
            .map(|i| {
                answering(
                    call(
                        &format!("s{i}"),
                        10 + 10 * i,
                        "GET",
                        &format!("{API}/v1/session"),
                    ),
                    "application/json",
                    &format!(r#"{{"token":"{TOKEN}"}}"#),
                )
            })
            .collect();
        rows.push(sending(
            call("me", 15, "GET", &format!("{API}/v1/me")),
            "Authorization",
            &bearer,
        ));
        assert_eq!(
            only(&trace(&hosts, &rows)).source,
            Source::Response {
                method: "GET".to_owned(),
                path: "/v1/session".to_owned(),
                field: Field::Body(Some("token".to_owned())),
            }
        );
        // 25 calls send the token from 15 on. A response at 50 came after the first use,
        // though the 20 newest of those calls start at 65.
        let mut rows: Vec<StoredRequest> = (0..25)
            .map(|i| {
                sending(
                    call(
                        &format!("m{i}"),
                        15 + 10 * i,
                        "GET",
                        &format!("{API}/v1/me"),
                    ),
                    "Authorization",
                    &bearer,
                )
            })
            .collect();
        rows.push(answering(
            call("p", 50, "GET", &format!("{API}/v1/profile")),
            "application/json",
            &format!(r#"{{"token":"{TOKEN}"}}"#),
        ));
        assert_eq!(only(&trace(&hosts, &rows)).source, Source::Unknown);
    }

    #[test]
    fn a_call_of_a_host_in_the_report_that_is_not_listed_is_named_by_its_host() {
        let hosts = hosts(vec![structure("GET", "/v1/me")]);
        let issued = answering(
            call("1", 10, "POST", &format!("{API}/v1/unlisted/login")),
            "application/json",
            r#"{"access_token":"made-up-hidden-token"}"#,
        );
        let me = sending(
            call("2", 20, "GET", &format!("{API}/v1/me")),
            "Authorization",
            "Bearer made-up-hidden-token",
        );
        let found = trace(&hosts, &[issued, me]);
        assert_eq!(
            only(&found).source,
            Source::Host {
                host: "api.made-up.test".to_owned()
            }
        );
        assert_eq!(
            row(only(&found), Lang::En)[4],
            "issued by a call of api.made-up.test that is not a listed endpoint"
        );
    }

    #[test]
    fn after_a_refresh_the_newest_value_comes_with_its_own_source() {
        let hosts = hosts(vec![
            structure("POST", "/v1/login"),
            structure("POST", "/v1/refresh"),
            structure("GET", "/v1/me"),
        ]);
        let rows = [
            answering(
                call("1", 10, "POST", &format!("{API}/v1/login")),
                "application/json",
                r#"{"access_token":"made-up-token-aaaa"}"#,
            ),
            sending(
                call("2", 20, "GET", &format!("{API}/v1/me")),
                "Authorization",
                "Bearer made-up-token-aaaa",
            ),
            answering(
                call("3", 30, "POST", &format!("{API}/v1/refresh")),
                "application/json",
                r#"{"access_token":"made-up-token-bbbb"}"#,
            ),
            sending(
                call("4", 40, "GET", &format!("{API}/v1/me")),
                "Authorization",
                "Bearer made-up-token-bbbb",
            ),
        ];
        let found = trace(&hosts, &rows);
        let credential = only(&found);
        assert_eq!(credential.value, "made-up-token-bbbb");
        assert_eq!(credential.values, 2);
        assert_eq!(
            credential.source,
            Source::Response {
                method: "POST".to_owned(),
                path: "/v1/refresh".to_owned(),
                field: Field::Body(Some("access_token".to_owned())),
            }
        );
        let what = &row(credential, Lang::En)[3];
        assert!(
            what.ends_with(". 2 values were seen and the newest is shown"),
            "{what}"
        );
        let what = &row(credential, Lang::Ko)[3];
        assert!(
            what.ends_with(". 값 2개를 봤고 가장 새 값을 보여 줍니다"),
            "{what}"
        );
    }

    #[test]
    fn a_value_over_the_cap_is_cut_and_not_searched_and_the_others_still_are() {
        let (_, mut rows) = login_fixture();
        let hosts = hosts(vec![
            structure("POST", "/v1/login"),
            structure("POST", "/v1/upload"),
            structure("GET", "/v1/me"),
        ]);
        let huge = "a".repeat(1024 * 1024);
        let mut upload = sending(
            call("9", 5, "POST", &format!("{API}/v1/upload")),
            "content-type",
            "application/json",
        );
        upload.request_post_data = Some(format!(r#"{{"upload_token":"{huge}"}}"#));
        rows.push(upload);
        let found = trace(&hosts, &rows);
        let credentials = &found[0].1;
        let big = credentials
            .iter()
            .find(|c| c.name == "upload_token")
            .expect("the long field");
        assert_eq!(big.source, Source::NotSearched);
        assert!(big.cut);
        assert_eq!(big.value.len(), VALUE_MAX);
        assert_eq!(big.length, 1024 * 1024);
        let cells = row(big, Lang::En);
        assert_eq!(cells[4], "not searched");
        assert!(
            cells[3].ends_with(". Only its first 8 KiB is shown"),
            "{}",
            cells[3]
        );
        let bearer = credentials
            .iter()
            .find(|c| c.carrier == Carrier::Authorization)
            .expect("the bearer");
        assert!(
            matches!(bearer.source, Source::Response { .. }),
            "{:?}",
            bearer.source
        );
    }

    #[test]
    fn the_newest_set_cookie_is_the_one_listed() {
        let hosts = hosts(vec![structure("POST", "/v1/session")]);
        let set = |id: &str, at: u64, value: &str| {
            let mut row = call(id, at, "POST", &format!("{API}/v1/session"));
            let mut headers = Headers::new();
            headers.insert("set-cookie".to_owned(), format!("sid={value}; HttpOnly"));
            row.response_headers = Some(headers);
            row
        };
        let found = trace(
            &hosts,
            &[
                set("1", 10, "made-up-session-old1"),
                set("2", 20, "made-up-session-new2"),
            ],
        );
        assert_eq!(only(&found).value, "made-up-session-new2");
    }

    #[test]
    fn a_value_in_the_markdown_is_a_code_span_that_copies_back() {
        let hosts = hosts(vec![structure("GET", "/v1/me")]);
        let me = sending(
            call("1", 10, "GET", &format!("{API}/v1/me")),
            "x-api-key",
            "made_up|key`with_marks",
        );
        let (markdown, ..) = reports(&hosts, &[me]);
        assert!(
            markdown.contains("| header | ``made_up\\|key`with_marks`` |"),
            "{markdown}"
        );
    }

    #[test]
    fn a_long_value_is_cut_the_same_in_both_tables() {
        let hosts = hosts(vec![structure("GET", "/v1/me")]);
        let long = "a".repeat(9000);
        let me = sending(
            call("1", 10, "GET", &format!("{API}/v1/me")),
            "x-api-key",
            &long,
        );
        let (markdown, html, _) = reports(&hosts, &[me]);
        let kept = "a".repeat(VALUE_MAX);
        assert!(!markdown.contains(&long) && !html.contains(&long));
        assert_eq!(
            markdown.matches(&format!("`{kept}`")).count(),
            2,
            "{markdown}"
        );
        assert_eq!(html.matches(&format!("<td>{kept}</td>")).count(), 2);
    }

    #[test]
    fn a_page_file_of_a_report_host_on_another_domain_is_named() {
        let mut hosts = hosts(vec![structure("GET", "/v1/me")]);
        hosts.full.push(ApiHost {
            site: site(
                "https://api.other-made-up.test",
                vec![structure("GET", "/v2/items")],
            ),
            observed: None,
            why: Why::CalledAsApi,
            uncommanded: 0,
        });
        let mut script = answering(
            call("1", 5, "GET", "https://api.other-made-up.test/sdk.js"),
            "application/javascript",
            r#"var k="made-up-api-key-0042";"#,
        );
        script.resource_type = "Script".to_owned();
        let me = sending(
            call("2", 20, "GET", &format!("{API}/v1/me")),
            "x-api-key",
            "made-up-api-key-0042",
        );
        assert_eq!(
            only(&trace(&hosts, &[script, me])).source,
            Source::Page {
                file: "api.other-made-up.test/sdk.js".to_owned()
            }
        );
    }

    #[test]
    fn names_that_carry_a_credential() {
        for name in [
            "authorization",
            "x-api-key",
            "X-CSRF-Token",
            "access_token",
            "data.refreshToken",
            "sid",
            "JSESSIONID",
            "PHPSESSID",
            "client_secret",
            "x-auth",
            "Ocp-Apim-Subscription-Key",
            "X-Functions-Key",
            "Access-Key",
            "Session-Key",
            "X-Auth-Key",
            "X-JWT",
            // A subject part says whose credential it is.
            "user_token",
            "userToken",
            "user_session",
            "account_token",
        ] {
            assert!(credential_name(name), "{name}");
        }
        for name in [
            "author",
            "user.authorName",
            "theme",
            "page",
            "sidebar",
            "keyword",
            // A password or personal data under a credential named parent.
            "auth.email",
            "auth.password",
            "credentials.username",
            "credentials.password",
            "session[email]",
            "session[password]",
            "session_password",
            "tokenEmail",
            "password_token",
            "email_token",
            "user_email",
            "username",
            "user_pwd",
            // A subject as the last part holds the user, not the secret.
            "x-session-user",
            "session_user",
            "auth_user",
            "authUser",
            "token_account",
            // A plain field under a credential named parent.
            "session.theme",
            "auth.provider",
        ] {
            assert!(!credential_name(name), "{name}");
        }
    }
}
