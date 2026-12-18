//! Port of `secret-scan.ts`: credential and PII patterns, masking,
//! and the per-request scan behind the secret tools and session-log redaction.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde::Serialize;
use serde_json::Value;

use crate::traffic::{StoredRequest, utf16_prefix_len};

pub struct Pattern {
    pub kind: &'static str,
    pub re: Regex,
}

fn compile(table: &[(&'static str, &str)]) -> Vec<Pattern> {
    table
        .iter()
        .map(|(kind, source)| Pattern {
            kind,
            // JavaScript's `\b` only knows ASCII word characters. The default
            // Unicode one sees no boundary between Hangul and a token glued to
            // it, and would let that token through. Its `\s` is `is_js_space`.
            re: Regex::new(
                &source
                    .replace(r"\b", r"(?-u:\b)")
                    .replace(r"\s", r"[\s\x{feff}--\x{85}]"),
            )
            .expect("the pattern tables are constants"),
        })
        .collect()
}

/// Credential / secret patterns. Each is anchored enough to keep false positives
/// low; generic assignments are gated on a key name so we don't flag every long
/// string. Ordered most-specific first.
pub static SECRET_PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    compile(&[
        (
            "private-key",
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
        ),
        (
            "jwt",
            r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
        ),
        ("aws-access-key-id", r"\bAKIA[0-9A-Z]{16}\b"),
        ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
        ("github-token", r"\bgh[pousr]_[0-9A-Za-z]{36,}\b"),
        ("slack-token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        ("stripe-key", r"\b[sprk]k_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        (
            "supabase-publishable",
            r"\bsb_publishable_[0-9A-Za-z_-]{16,}\b",
        ),
        ("bearer-token", r"\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*"),
        // Case-insensitivity is ASCII-only and scoped to the key name, the only
        // part of the pattern with letters — what JavaScript's `i` flag does here.
        (
            "generic-secret-assignment",
            r#"["']?(?i-u:api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd)["']?\s*[:=]\s*["'][^"'\s]{8,}["']"#,
        ),
    ])
});

/// Words that name a secret field in a Korean label. The ASCII split of
/// [`names_a_secret`] sees no word in Hangul.
const SECRET_WORDS_KO: [&str; 10] = [
    "비밀번호",
    "비번",
    "암호",
    "패스워드",
    "인증번호",
    "인증 번호",
    "보안코드",
    "보안 코드",
    "주민등록번호",
    "카드번호",
];

/// Whether an element label names a field whose value is a secret.
pub fn names_a_secret(label: &str) -> bool {
    label
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(is_sensitive_field)
        || label.to_ascii_lowercase().contains("password")
        || SECRET_WORDS_KO.iter().any(|word| label.contains(word))
}

/// Typed `text` as a view may show it: dots when the field's `label` names a secret,
/// and when it is not known, since the field may be a password.
pub fn typed_for_view(label: Option<&str>, typed: &str) -> String {
    if label.is_none_or(names_a_secret) {
        "•".repeat(typed.chars().count().clamp(4, 12))
    } else {
        typed.to_owned()
    }
}

/// JSON keys that name sensitive data. Reported even when the value is null or
/// empty — a field like `pinCode: null` in a create-response proves the server
/// stores it, which is the finding a red-team report wants.
pub fn is_sensitive_field(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    [
        "pin",
        "pincode",
        "otp",
        "otpcode",
        "password",
        "passwd",
        "secret",
        "apikey",
        "api_key",
        "token",
        "refreshtoken",
        "accesstoken",
    ]
    .iter()
    .any(|name| key.contains(name))
}

fn walk_fields(value: &Value, visit: &mut impl FnMut(&str, &Value)) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                visit(key, value);
                walk_fields(value, visit);
            }
        }
        Value::Array(items) => {
            for item in items {
                walk_fields(item, visit);
            }
        }
        _ => {}
    }
}

/// The sensitive JSON fields of a body, with values masked the same way the
/// value scanners mask.
fn scan_sensitive_fields(body: &str, location: &str) -> Vec<Hit> {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    walk_fields(&value, &mut |key, value| {
        if !is_sensitive_field(key) {
            return;
        }
        let masked = match value {
            Value::Null => "<null>".to_owned(),
            Value::String(text) if text.is_empty() => "<empty>".to_owned(),
            Value::String(text) => mask(text),
            other => mask(&other.to_string()),
        };
        hits.push(Hit {
            kind: format!("field:{key}"),
            location: location.to_owned(),
            masked,
        });
    });
    hits
}

/// Request headers that routinely carry credentials.
pub fn is_sensitive_header(name: &str) -> bool {
    [
        "authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "proxy-authorization",
    ]
    .iter()
    .any(|sensitive| name.eq_ignore_ascii_case(sensitive))
}

/// A request or response header whose value is a credential.
pub fn is_credential_header(name: &str) -> bool {
    is_sensitive_header(name) || name.eq_ignore_ascii_case("set-cookie")
}

/// Masks the value of every credential header in `value`, at any depth.
/// Covers header maps (`{"Cookie": "…"}`) and HAR pairs
/// (`{"name": "Cookie", "value": "…"}`).
pub fn mask_credential_headers(value: &mut Value) {
    let credential = is_credential_header;
    match value {
        Value::Object(map) => {
            let pair = map
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(credential);
            for (key, child) in map.iter_mut() {
                match child {
                    Value::String(text) if credential(key) || (pair && key == "value") => {
                        *text = mask(text);
                    }
                    _ => mask_credential_headers(child),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(mask_credential_headers),
        _ => {}
    }
}

/// Query parameter names whose values are credentials. Kept narrow on
/// purpose: an outside agent reads parameter values to document an API, so
/// a page cursor, a country code or a request signature it studies stays
/// visible. Names that are secret only next to others (`code` beside
/// `state`, `sig` in a pre-signed URL) are in [`is_secret_param_among`].
pub fn is_secret_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SECRET_PARAM_EXACT.contains(&lower.as_str())
        || SECRET_PARAM_PARTS.iter().any(|part| lower.contains(part))
        || (lower.contains("token") && !is_page_cursor(&lower))
}

/// Parameter names that are credentials as they are. Pre-signed cloud URLs: the
/// signature and its companions grant access on their own. A plain `sig` or
/// `signature` stays visible for studying how a site signs its requests, as an
/// `x-signature` header does. The page script gets this list for its guard.
pub const SECRET_PARAM_EXACT: [&str; 23] = [
    "pin",
    "pincode",
    "otp",
    "otpcode",
    "pwd",
    "pass",
    "passphrase",
    "key",
    "sid",
    "jwt",
    "auth",
    "authorization",
    "bearer",
    "assertion",
    "client_assertion",
    "samlresponse",
    "oobcode",
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    "x-goog-signature",
    "x-goog-credential",
    "x-api-key",
];

/// Parts that make any parameter name a credential.
pub const SECRET_PARAM_PARTS: [&str; 13] = [
    "password",
    "passwd",
    "secret",
    "apikey",
    "api_key",
    "api-key",
    "subscription-key",
    "auth_key",
    "authkey",
    "session",
    "sessid",
    "private_key",
    "privatekey",
];

/// A page cursor such as `pageToken`, `nextPageToken` or `continuation_token`:
/// nothing is left once separators, cursor words and `token` are taken out.
/// `page_access_token` keeps `access`, so it is a real token.
fn is_page_cursor(lower: &str) -> bool {
    let mut rest: String = lower
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .collect();
    let mut paging = false;
    for word in PAGE_CURSOR_WORDS {
        // A bare `token` names a credential, so a cursor needs one paging word too.
        paging |= word != "token" && rest.contains(word);
        rest = rest.replace(word, "");
    }
    paging && rest.is_empty()
}

/// The words a page cursor name is made of, in the order they are taken out.
pub const PAGE_CURSOR_WORDS: [&str; 8] = [
    "continuation",
    "paging",
    "cursor",
    "token",
    "page",
    "next",
    "prev",
    "sync",
];

/// [`is_secret_param`], plus the names that are secret only next to others in
/// the same query (`names`, lowercased): `code`, `auth_code` and `authcode`
/// beside `state` are an OAuth redirect, and `sig` or `signature` beside the
/// companions of a pre-signed URL (S3 v2, CloudFront, Azure SAS) grant access
/// to an object. A country `code` or a signature under study stays visible.
pub fn is_secret_param_among(name: &str, names: &[String]) -> bool {
    if is_secret_param(name) {
        return true;
    }
    let has = |wanted: &str| names.iter().any(|name| name == wanted);
    match name.to_ascii_lowercase().as_str() {
        "code" | "auth_code" | "authcode" => has("state"),
        "sig" | "signature" => {
            (has("awsaccesskeyid") && has("expires"))
                || (has("key-pair-id") && (has("expires") || has("policy")))
                || (has("sv") && (has("se") || has("sp")))
        }
        _ => false,
    }
}

/// The decoded, lowercased parameter names of a query or fragment.
fn param_names(params: &str) -> Vec<String> {
    url::form_urlencoded::parse(params.as_bytes())
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect()
}

/// The decoded, lowercased parameter names of the query and fragment of `url`.
pub fn url_param_names(url: &str) -> Vec<String> {
    let (before, fragment) = url.split_once('#').unwrap_or((url, ""));
    let query = before.split_once('?').map_or("", |(_, query)| query);
    let mut names = param_names(query);
    names.extend(param_names(fragment));
    names
}

/// `a=1&token=****` with the value of every credential parameter masked. Names,
/// order and the other values stay as they are.
fn mask_params(params: &str) -> String {
    let names = param_names(params);
    params
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((name, value)) if !value.is_empty() => {
                let decoded = url::form_urlencoded::parse(name.as_bytes())
                    .next()
                    .map(|(name, _)| name.into_owned())
                    .unwrap_or_default();
                if is_secret_param_among(&decoded, &names) {
                    // No head or tail kept: a URL is copied around more than a header.
                    format!("{name}=****")
                } else {
                    pair.to_owned()
                }
            }
            _ => pair.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// `scheme://user:pass@host` with the user information masked.
fn mask_userinfo(base: &str) -> Cow<'_, str> {
    let Some((scheme, rest)) = base.split_once("://") else {
        return Cow::Borrowed(base);
    };
    let authority = rest.split('/').next().unwrap_or_default();
    match authority.rsplit_once('@') {
        Some((_, host)) => {
            let path = &rest[authority.len()..];
            Cow::Owned(format!("{scheme}://****@{host}{path}"))
        }
        None => Cow::Borrowed(base),
    }
}

/// The URL with credential values masked: user information, and credential
/// parameters in its query and fragment, as in `?access_token=…` or
/// `#id_token=…`. A relative URL works too.
pub fn mask_url_secrets(url: &str) -> Cow<'_, str> {
    let (before, fragment) = match url.split_once('#') {
        Some((before, fragment)) => (before, Some(fragment)),
        None => (url, None),
    };
    let (base, query) = match before.split_once('?') {
        Some((base, query)) => (base, Some(query)),
        None => (before, None),
    };
    let mut masked = mask_userinfo(base).into_owned();
    if let Some(query) = query {
        masked.push('?');
        masked.push_str(&mask_params(query));
    }
    if let Some(fragment) = fragment {
        masked.push('#');
        masked.push_str(&mask_params(fragment));
    }
    if masked == url {
        Cow::Borrowed(url)
    } else {
        Cow::Owned(masked)
    }
}

/// Each whitespace-separated piece of `text` with its URL credentials masked, so a
/// relative address, every candidate of a `srcset` and a meta refresh
/// (`0; url=/p?token=…`) are covered as well as one absolute URL. A relative
/// address needs no base: the names in its query decide, as in an absolute one.
/// Text with no `?`, `#` or `@` comes back as it is.
pub fn mask_url_pieces(text: &str) -> Cow<'_, str> {
    if !text.contains(['?', '#', '@']) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for chunk in text.split_inclusive(char::is_whitespace) {
        let word = chunk.trim_end_matches(char::is_whitespace);
        // A `srcset` comma after an address without a descriptor.
        let core = word.trim_end_matches(',');
        // `//host/p` has no scheme for the user information check.
        match core.strip_prefix("//") {
            Some(rest) => {
                let masked = mask_url_secrets(&format!("x://{rest}")).into_owned();
                out.push_str("//");
                out.push_str(masked.strip_prefix("x://").unwrap_or(&masked));
            }
            None => out.push_str(&mask_url_secrets(core)),
        }
        out.push_str(&chunk[core.len()..]);
    }
    if out == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(out)
    }
}

/// Serialized HTML with the URL credentials in every double-quoted attribute value
/// masked by [`mask_url_pieces`] (`innerHTML` quotes every value that way and writes
/// `&` as `&amp;`). Text that only looks like `x="…"` is masked too, which can only
/// hide more.
pub fn mask_html_urls(html: &str) -> Cow<'_, str> {
    let mut out = String::with_capacity(html.len());
    let mut changed = false;
    let mut rest = html;
    while let Some(at) = rest.find("=\"") {
        let (head, tail) = rest.split_at(at + 2);
        out.push_str(head);
        let end = tail.find('"').unwrap_or(tail.len());
        let value = &tail[..end];
        let plain = value.replace("&amp;", "&");
        match mask_url_pieces(&plain) {
            Cow::Owned(masked) => {
                out.push_str(&masked.replace('&', "&amp;"));
                changed = true;
            }
            Cow::Borrowed(_) => out.push_str(value),
        }
        rest = &tail[end..];
    }
    if !changed {
        return Cow::Borrowed(html);
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// Whether `text` names a value for a credential parameter, as `token=ab` or
/// `?access_token=x*` do: a test of it would read a value the masks hide. Decided
/// by the parameter name alone. A value of only `*` names nothing.
pub fn names_secret_value(text: &str) -> bool {
    text.split(['?', '&', '#', ';', '*', '/', ' ', '\t', '\n'])
        .filter_map(|pair| pair.split_once('='))
        .any(|(name, value)| {
            let name = url::form_urlencoded::parse(name.trim().as_bytes())
                .next()
                .map(|(name, _)| name.into_owned())
                .unwrap_or_default();
            !value.trim().is_empty() && is_secret_param(&name)
        })
}

/// Headers whose value is a URL that can carry the same credentials.
fn is_url_header(name: &str) -> bool {
    ["referer", "location", "content-location"]
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header))
}

/// A whole string that is one absolute URL: a scheme, `://` and no spaces.
/// Free text that only mentions a URL is left alone.
fn looks_like_url(text: &str) -> bool {
    text.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    }) && !text.chars().any(char::is_whitespace)
}

/// Masks URL credentials at any depth of a tool result for a caller outside
/// the app: every string that is a URL, `Referer` and `Location` values in
/// header maps and in `{name, value}` pairs, and the value of a pair whose
/// name is a credential parameter (HAR `queryString`, `cookies`, `params`).
pub fn mask_urls_in(value: &mut Value) {
    mask_urls_at(value, &[]);
}

/// `names`: the lowercased names of the `{name, value}` pairs in the same array.
fn mask_urls_at(value: &mut Value, names: &[String]) {
    match value {
        Value::Object(map) => {
            let pair = map.get("name").and_then(Value::as_str).map(str::to_owned);
            for (key, child) in map.iter_mut() {
                match child {
                    Value::String(text) => {
                        let pair_name = pair.as_deref().filter(|_| key == "value");
                        let secret =
                            pair_name.is_some_and(|name| is_secret_param_among(name, names));
                        if secret && !text.is_empty() {
                            "****".clone_into(text);
                        } else if is_url_header(key)
                            || pair_name.is_some_and(is_url_header)
                            || looks_like_url(text)
                        {
                            *text = mask_url_secrets(text).into_owned();
                        }
                    }
                    _ => mask_urls_at(child, &[]),
                }
            }
        }
        Value::Array(items) => {
            let names: Vec<String> = items
                .iter()
                .filter_map(|item| item.get("name").and_then(Value::as_str))
                .map(str::to_ascii_lowercase)
                .collect();
            for item in items {
                mask_urls_at(item, &names);
            }
        }
        // A bare URL, as in an array of URLs.
        Value::String(text) if looks_like_url(text) => {
            *text = mask_url_secrets(text).into_owned();
        }
        _ => {}
    }
}

/// PII beyond credentials. Session logs persist to disk, so we also strip the
/// user data (emails, phones, OAuth refresh/access tokens) that reversing
/// transcripts routinely carry. Best-effort — not a guarantee no secret leaks.
pub static PII_PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    compile(&[
        (
            "email",
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        ),
        // `[0-9]`, not `\d`: JavaScript's `\d` is ASCII-only.
        ("phone-kr", r"\b01[0-9][-\s]?[0-9]{3,4}[-\s]?[0-9]{4}\b"),
        (
            "oauth-token-field",
            r#"["']?(?i-u:[a-z]*_?(?:refresh|access)[_-]?token)["']?\s*[:=]\s*["']?[A-Za-z0-9._~+/-]{12,}["']?"#,
        ),
    ])
});

/// What JavaScript's `\s` and `trim()` call whitespace: Unicode White_Space
/// without U+0085 (NEL), plus U+FEFF (BOM).
fn is_js_space(c: char) -> bool {
    c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}')
}

pub fn mask(s: &str) -> String {
    let trimmed = s.trim_matches(is_js_space);
    // Counted the way JavaScript's `length` counts, so the reported size matches.
    let length = trimmed.encode_utf16().count();
    if length <= 10 {
        return "****".into();
    }
    // `slice(0, 4)` and `slice(-4)` count UTF-16 units too: an emoji is two.
    let head = trimmed
        .get(..utf16_prefix_len(trimmed, 4))
        .unwrap_or_default();
    let mut units = 0;
    let tail = trimmed
        .char_indices()
        .rev()
        .take_while(|(_, c)| {
            units += c.len_utf16();
            units <= 4
        })
        .last()
        .and_then(|(start, _)| trimmed.get(start..))
        .unwrap_or_default();
    format!("{head}…{tail} ({length} chars)")
}

/// Replace every credential/PII match in free text with a masked marker that
/// carries no quotes/newlines, so redacting a JSON string value keeps it valid.
pub fn redact(text: &str) -> String {
    let mut out = text.to_owned();
    for pattern in SECRET_PATTERNS.iter().chain(PII_PATTERNS.iter()) {
        let replaced = pattern.re.replace_all(&out, |found: &Captures| {
            format!("‹{}:{}›", pattern.kind, mask(&found[0]))
        });
        if let std::borrow::Cow::Owned(replaced) = replaced {
            out = replaced;
        }
    }
    out
}

/// Redact every string in a value in its natural (unescaped) form before it is
/// re-serialized — catches secrets embedded in JSON that escaped quotes would hide.
pub fn redact_deep(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact(text)),
        Value::Array(items) => items.iter().map(redact_deep).collect(),
        Value::Object(fields) => fields
            .iter()
            .map(|(key, value)| (key.clone(), redact_deep(value)))
            .collect(),
        other => other.clone(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Hit {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "where")]
    pub location: String,
    pub masked: String,
}

pub fn scan_text(text: &str, location: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    for pattern in SECRET_PATTERNS.iter() {
        for found in pattern.re.find_iter(text) {
            hits.push(Hit {
                kind: pattern.kind.to_owned(),
                location: location.to_owned(),
                masked: mask(found.as_str()),
            });
            // Per-source cap.
            if hits.len() > 50 {
                return hits;
            }
        }
    }
    hits
}

pub fn scan_request(entry: &StoredRequest) -> Vec<Hit> {
    let mut hits = Vec::new();
    // Response body (text only — skip binary/base64).
    if let Some(body) = &entry.response_body
        && entry.response_body_base64 != Some(true)
    {
        hits.extend(scan_text(body, "response-body"));
        hits.extend(scan_sensitive_fields(body, "response-body"));
    }
    if let Some(post_data) = &entry.request_post_data {
        hits.extend(scan_text(post_data, "request-body"));
        hits.extend(scan_sensitive_fields(post_data, "request-body"));
    }
    // Sensitive request headers, reported by name regardless of value shape.
    for (name, value) in entry.request_headers.iter().flatten() {
        if is_sensitive_header(name) && !value.is_empty() {
            hits.push(Hit {
                kind: format!("header:{}", name.to_lowercase()),
                location: "request-header".into(),
                masked: mask(value),
            });
        }
    }
    // Dedupe identical hits within one request.
    let mut seen = HashSet::new();
    hits.retain(|hit| seen.insert(hit.clone()));
    hits
}

#[cfg(test)]
mod tests {
    #[test]
    fn url_pieces_cover_relative_addresses_srcset_and_refresh() {
        assert_eq!(mask_url_pieces("/reset?token=abc"), "/reset?token=****");
        assert_eq!(
            mask_url_pieces("a.jpg?token=1 1x, b.jpg?token=2 2x,c.jpg?token=3"),
            "a.jpg?token=**** 1x, b.jpg?token=**** 2x,c.jpg?token=****"
        );
        assert_eq!(
            mask_url_pieces("0; url=/p?q=1&access_token=x"),
            "0; url=/p?q=1&access_token=****"
        );
        assert_eq!(
            mask_url_pieces("//u:p@h.test/p?token=t"),
            "//****@h.test/p?token=****"
        );
        assert_eq!(
            mask_url_pieces("a.jpg?token=1, b.jpg"),
            "a.jpg?token=****, b.jpg"
        );
        for plain in ["Hello there", "What? key=value", "a@b.test", "?q=1&page=2"] {
            assert!(
                matches!(mask_url_pieces(plain), Cow::Borrowed(_)),
                "{plain}"
            );
        }
    }

    #[test]
    fn html_urls_are_masked_in_every_attribute() {
        let html = "<a href=\"/r?q=1&amp;token=t1\">x</a><img srcset=\"a.jpg?sig=1&amp;token=t2 2x\" alt=\"a=b\"><meta content=\"0;url=/p?code=c&amp;state=s\">";
        assert_eq!(
            mask_html_urls(html),
            "<a href=\"/r?q=1&amp;token=****\">x</a><img srcset=\"a.jpg?sig=1&amp;token=**** 2x\" alt=\"a=b\"><meta content=\"0;url=/p?code=****&amp;state=s\">"
        );
        let plain = "<a href=\"/x?q=1&amp;page=2\">y</a>";
        assert!(matches!(mask_html_urls(plain), Cow::Borrowed(_)));
    }

    #[test]
    fn a_pattern_that_names_a_credential_value_is_spotted() {
        for text in [
            "token=ab",
            "*?access_token=x*",
            "/r?q=1&Token=1",
            "acc%65ss_token=z",
            "x#id_token=a",
        ] {
            assert!(names_secret_value(text), "{text}");
        }
        for text in [
            "token=",
            "token=****",
            "*/order/*",
            "q=token",
            "page=2&sort=a",
            "code=a",
        ] {
            assert!(!names_secret_value(text), "{text}");
        }
    }

    use serde_json::json;

    use super::*;

    #[test]
    fn url_secrets_are_masked_by_parameter_name() {
        for (url, masked) in [
            ("https://a.test/p", "https://a.test/p"),
            (
                "https://a.test/p?q=shoes&page=2",
                "https://a.test/p?q=shoes&page=2",
            ),
            (
                "https://a.test/p?access_token=abc&q=x&API_KEY=1&sig=2&X-Amz-Signature=3",
                "https://a.test/p?access_token=****&q=x&API_KEY=****&sig=2&X-Amz-Signature=****",
            ),
            // An encoded name is read decoded; an empty value has nothing to hide.
            (
                "https://a.test/p?acc%65ss_token=abc&token=&flag",
                "https://a.test/p?acc%65ss_token=****&token=&flag",
            ),
            (
                "https://a.test/cb#id_token=abc&state=s",
                "https://a.test/cb#id_token=****&state=s",
            ),
            // A code alone is a country or product code; next to state it is OAuth.
            (
                "https://a.test/p?code=KR#frag",
                "https://a.test/p?code=KR#frag",
            ),
            (
                "https://a.test/cb?state=s#code=x",
                "https://a.test/cb?state=s#code=x",
            ),
            (
                "https://a.test/cb#code=x&state=s",
                "https://a.test/cb#code=****&state=s",
            ),
            ("/cb?code=abc&state=s", "/cb?code=****&state=s"),
            (
                "https://user:pa%40ss@a.test/p?q=1",
                "https://****@a.test/p?q=1",
            ),
            ("ftp://anon@a.test", "ftp://****@a.test"),
            ("https://a.test/@me?q=1", "https://a.test/@me?q=1"),
        ] {
            assert_eq!(mask_url_secrets(url), masked, "{url}");
        }
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_ascii_lowercase()).collect()
    }

    #[test]
    fn plain_parameter_names_stay_visible() {
        for name in [
            // pin, otp, auth and credential inside a longer word.
            "shipping",
            "mapping",
            "ping",
            "spin",
            "opinion",
            "grouping",
            "hotplug",
            "author",
            "authuser",
            "authority",
            "withCredentials",
            "passenger",
            "keyword",
            // Page cursors.
            "pageToken",
            "nextPageToken",
            "prevPageToken",
            "continuationToken",
            "continuation_token",
            "syncToken",
            "cursorToken",
            "page_token",
            "paging.token",
            // Codes and tickets that sign nobody in.
            "code",
            "countryCode",
            "auth_code",
            "ticket",
            // Request signatures the agent studies; an x-signature header shows too.
            "sig",
            "signature",
            "Signature",
            "cookie",
            "proxy-authorization",
        ] {
            assert!(!is_secret_param(name), "{name}");
            assert!(
                !is_secret_param_among(name, &names(&["q", "page"])),
                "{name}"
            );
        }
    }

    #[test]
    fn credential_parameter_names_stay_hidden() {
        for name in [
            "pin",
            "PIN",
            "pincode",
            "otp",
            "otpcode",
            "pwd",
            "pass",
            "passphrase",
            "password",
            "new_password",
            "passwd",
            "client_secret",
            "apikey",
            "api_key",
            "api-key",
            "subscription-key",
            "Ocp-Apim-Subscription-Key",
            "auth_key",
            "authkey",
            "key",
            "x-api-key",
            "sid",
            "session",
            "sessionid",
            "JSESSIONID",
            "PHPSESSID",
            "jwt",
            "auth",
            "authorization",
            "bearer",
            "assertion",
            "client_assertion",
            "SAMLResponse",
            "oobCode",
            "private_key",
            "privateKey",
            "token",
            "access_token",
            "id_token",
            "refresh_token",
            "reset_token",
            "confirmation_token",
            "csrf_token",
            // A cursor word next to a real token is not a cursor.
            "page_access_token",
            "next_access_token",
            "sync_access_token",
            "next-auth.csrf-token",
            "X-Amz-Signature",
            "X-Amz-Credential",
            "X-Amz-Security-Token",
            "X-Goog-Signature",
            "X-Goog-Credential",
        ] {
            assert!(is_secret_param(name), "{name}");
        }
    }

    #[test]
    fn oauth_codes_are_hidden_only_next_to_state() {
        for name in ["code", "Code", "auth_code", "authcode"] {
            assert!(
                is_secret_param_among(name, &names(&["code", "state"])),
                "{name}"
            );
            assert!(
                !is_secret_param_among(name, &names(&["code", "statement"])),
                "{name}"
            );
        }
        assert!(!is_secret_param_among("countryCode", &names(&["state"])));
    }

    #[test]
    fn signatures_are_hidden_only_in_pre_signed_urls() {
        for companions in [
            ["AWSAccessKeyId", "Expires"],
            ["Key-Pair-Id", "Expires"],
            ["Key-Pair-Id", "Policy"],
            ["sv", "se"],
            ["sv", "sp"],
        ] {
            for name in ["sig", "Signature"] {
                assert!(
                    is_secret_param_among(name, &names(&companions)),
                    "{name} {companions:?}"
                );
            }
        }
        // One companion alone, or a request-signing query, keeps them visible.
        for companions in [&["Expires"][..], &["sv"], &["timestamp", "nonce"]] {
            assert!(
                !is_secret_param_among("sig", &names(companions)),
                "{companions:?}"
            );
            assert!(
                !is_secret_param_among("signature", &names(companions)),
                "{companions:?}"
            );
        }
    }

    #[test]
    fn pre_signed_and_oauth_urls_are_masked_by_their_siblings() {
        for (url, masked) in [
            (
                "https://b.s3.amazonaws.com/f?AWSAccessKeyId=AK&Expires=1&Signature=s1",
                "https://b.s3.amazonaws.com/f?AWSAccessKeyId=AK&Expires=1&Signature=****",
            ),
            (
                "https://d.cloudfront.net/f?Policy=p&Signature=s1&Key-Pair-Id=K",
                "https://d.cloudfront.net/f?Policy=p&Signature=****&Key-Pair-Id=K",
            ),
            (
                "https://a.blob.core.windows.net/c/f?sv=2022&se=2026&sp=r&sig=s1",
                "https://a.blob.core.windows.net/c/f?sv=2022&se=2026&sp=r&sig=****",
            ),
            (
                "https://api.test/v1?ts=1&nonce=n&sig=s1",
                "https://api.test/v1?ts=1&nonce=n&sig=s1",
            ),
            (
                "https://a.test/cb?auth_code=c1&state=s",
                "https://a.test/cb?auth_code=****&state=s",
            ),
            // The state name is read decoded.
            (
                "https://a.test/cb?c%6Fde=c1&st%61te=s",
                "https://a.test/cb?c%6Fde=****&st%61te=s",
            ),
        ] {
            assert_eq!(mask_url_secrets(url), masked, "{url}");
        }
        assert_eq!(
            url_param_names("https://a.test/cb?C%6Fde=1#State=s"),
            ["code", "state"]
        );
    }

    #[test]
    fn har_pairs_mask_code_only_when_state_is_in_the_same_array() {
        let mut oauth = json!([
            { "name": "code", "value": "c1" },
            { "name": "state", "value": "s1" },
        ]);
        mask_urls_in(&mut oauth);
        assert_eq!(oauth[0]["value"], "****");
        assert_eq!(oauth[1]["value"], "s1");
        let mut country =
            json!([{ "name": "code", "value": "KR" }, { "name": "page", "value": "2" }]);
        mask_urls_in(&mut country);
        assert_eq!(country[0]["value"], "KR");
    }

    #[test]
    fn masks_urls_at_any_depth_and_leaves_free_text() {
        let mut value = json!({
            "url": "https://a.test/api?token=t1",
            "initiatorUrl": "https://a.test/page?sid=s1",
            "headers": { "Referer": "https://a.test/r?key=k1", "Location": "/cb?code=c1&state=s", "accept": "*/*" },
            "har": [
                { "name": "access_token", "value": "t2" },
                { "name": "page", "value": "2" },
                { "name": "Location", "value": "https://a.test/cb?code=c2&state=s" },
            ],
            "message": "GET https://a.test/api?token=t3 failed",
            "body": "{\"next\":\"https://a.test/x?token=t4\"}",
            "frames": ["wss://a.test/ws?token=t5"],
        });
        mask_urls_in(&mut value);
        assert_eq!(
            value,
            json!({
                "url": "https://a.test/api?token=****",
                "initiatorUrl": "https://a.test/page?sid=****",
                "headers": { "Referer": "https://a.test/r?key=****", "Location": "/cb?code=****&state=s", "accept": "*/*" },
                "har": [
                    { "name": "access_token", "value": "****" },
                    { "name": "page", "value": "2" },
                    { "name": "Location", "value": "https://a.test/cb?code=****&state=s" },
                ],
                // Text that only mentions a URL is not rewritten.
                "message": "GET https://a.test/api?token=t3 failed",
                "body": "{\"next\":\"https://a.test/x?token=t4\"}",
                "frames": ["wss://a.test/ws?token=****"],
            })
        );
    }

    #[test]
    fn masks_credential_header_values_in_maps_and_name_value_pairs() {
        let mut value = json!({
            "requestHeaders": { "Authorization": "Bearer secret-token-value", "Accept": "*/*" },
            "responseHeaders": { "set-cookie": "sid=s3cr3t-session-value" },
            "log": { "entries": [{ "request": { "headers": [
                { "name": "Cookie", "value": "sid=s3cr3t-session-value" },
                { "name": "x-api-key", "value": "k-123" },
                { "name": "accept", "value": "*/*" }
            ] } }] }
        });
        mask_credential_headers(&mut value);
        let text = value.to_string();
        assert!(
            !text.contains("secret-token-value") && !text.contains("s3cr3t"),
            "{text}"
        );
        assert!(!text.contains("k-123"), "{text}");
        assert_eq!(value["requestHeaders"]["Accept"], "*/*");
        assert_eq!(
            value["log"]["entries"][0]["request"]["headers"][2]["value"],
            "*/*"
        );
        assert_eq!(
            value["requestHeaders"]["Authorization"],
            "Bear…alue (25 chars)"
        );
    }

    #[test]
    fn masks_bearer_token() {
        let out = redact("curl -H \"Authorization: Bearer 6c70a033abcd1234efgh5678\" x");
        assert!(!out.contains("6c70a033abcd1234efgh5678"));
        assert!(out.contains("‹bearer-token:"));
    }

    #[test]
    fn masks_jwt() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij";
        assert!(!redact(&format!("token={jwt}")).contains(jwt));
    }

    #[test]
    fn masks_email_and_mobile_number() {
        let out = redact("연락처: hong@example.com / 010-1234-5678");
        assert!(!out.contains("hong@example.com"));
        assert!(!out.contains("010-1234-5678"));
        assert!(out.contains("‹email:"));
        assert!(out.contains("‹phone-kr:"));
    }

    #[test]
    fn masks_oauth_refresh_token_field_value() {
        let out = redact("\"naverRefreshToken\":\"AAAABBBBCCCCDDDDEEEE1234\"");
        assert!(!out.contains("AAAABBBBCCCCDDDDEEEE1234"));
    }

    #[test]
    fn keeps_original_text_when_no_secrets() {
        let plain = "GET /v1/jobs 는 공개 목록입니다";
        assert_eq!(redact(plain), plain);
    }

    #[test]
    fn masks_only_nested_strings_and_keeps_structure() {
        let input = json!({
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": { "text": "Bearer 6c70a033abcd1234efgh" }
            },
            "n": 42
        });
        let out = redact_deep(&input);
        assert_eq!(out["n"], 42);
        assert_eq!(out["update"]["sessionUpdate"], "agent_message_chunk");
        let text = out["update"]["content"]["text"].as_str().unwrap();
        assert!(!text.contains("6c70a033abcd1234efgh"));
    }

    // The cases below are not in the TypeScript suite. Their expected values
    // were taken from running the TypeScript on the same inputs.

    #[test]
    fn whitespace_follows_javascript_definition() {
        // U+FEFF is whitespace to JavaScript, U+0085 is not; Unicode says the reverse.
        assert_eq!(
            redact("Bearer\u{feff}6c70a033abcd1234efgh5678"),
            "‹bearer-token:Bear…5678 (31 chars)›"
        );
        let nel = "Bearer\u{85}6c70a033abcd1234efgh5678";
        assert_eq!(redact(nel), nel);
        let bom = "password=\"abc\u{feff}defghij\"";
        assert_eq!(redact(bom), bom);
        assert_eq!(
            redact("password=\"abc\u{85}defghij\""),
            "‹generic-secret-assignment:pass…hij\" (22 chars)›"
        );
        assert_eq!(
            mask("\u{feff}abcdefghijklm\u{85}"),
            "abcd…klm\u{85} (14 chars)"
        );
    }

    #[test]
    fn mask_counts_first_and_last_four_chars_in_utf16_units() {
        assert_eq!(mask("😀😀😀😀😀😀"), "😀😀…😀😀 (12 chars)");
        assert_eq!(mask("a😀bcdefghij😀k"), "a😀b…j😀k (15 chars)");
        assert_eq!(
            mask("가나다라마바사아자차카타"),
            "가나다라…자차카타 (12 chars)"
        );
        assert_eq!(mask("12345678901"), "1234…8901 (11 chars)");
        assert_eq!(mask("  short  "), "****");
    }

    #[test]
    fn patterns_match_at_same_places_as_javascript() {
        for (text, expected) in [
            (
                "한글AKIAABCDEFGHIJKLMNOP한글",
                "한글‹aws-access-key-id:AKIA…MNOP (20 chars)›한글",
            ),
            (
                "PASSWORD = \"secretpass\"",
                "‹generic-secret-assignment:PASS…ass\" (23 chars)›",
            ),
            (
                "Passwd:\"비밀번호비밀번호\"",
                "‹generic-secret-assignment:Pass…밀번호\" (17 chars)›",
            ),
            // Arabic-Indic digits are not `\d` to JavaScript; 13 digits have no boundary.
            (
                "010-١٢٣٤-5678 01012345678 010 123 4567 0101234567890",
                "010-١٢٣٤-5678 ‹phone-kr:0101…5678 (11 chars)› ‹phone-kr:010 …4567 (12 chars)› 0101234567890",
            ),
            (
                "x_REFRESH-TOKEN = abcdefghijkl",
                "‹oauth-token-field:x_RE…ijkl (30 chars)›",
            ),
            // `i` without `u` folds ASCII only: long s and the Kelvin sign stay apart.
            (
                "ſecret=\"abcdefgh1\" api\u{212a}ey=\"abcdefgh1\"",
                "ſecret=\"abcdefgh1\" api\u{212a}ey=\"abcdefgh1\"",
            ),
            (
                "bearer 6c70a033abcd1234efgh5678 Bearer   6c70a033abcd1234efgh5678==",
                "bearer 6c70a033abcd1234efgh5678 ‹bearer-token:Bear…78== (35 chars)›",
            ),
            (
                "한hong@example.com한 a@b.co",
                "한‹email:hong….com (16 chars)›한 ‹email:****›",
            ),
        ] {
            assert_eq!(redact(text), expected);
        }
    }

    #[test]
    fn reports_at_most_51_hits_per_location() {
        let keys: Vec<String> = (0..60).map(|i| format!("AKIA{i:016}")).collect();
        assert_eq!(scan_text(&keys.join(" "), "w").len(), 51);
    }

    // The TypeScript suite leaves the scan untested: one check
    // that the translated patterns, the header rule and the dedupe hold together.
    #[test]
    fn scans_request_and_reports_body_and_header_secrets_without_duplicates() {
        let entry = StoredRequest {
            response_body: Some("한글AKIAABCDEFGHIJKLMNOP 그리고 AKIAABCDEFGHIJKLMNOP".into()),
            request_post_data: Some("{\"password\":\"hunter2hunter2\"}".into()),
            request_headers: Some(
                [
                    ("Cookie".to_owned(), "sid=abcdefghijklmnop".to_owned()),
                    ("Accept".to_owned(), "*/*".to_owned()),
                ]
                .into(),
            ),
            ..StoredRequest::default()
        };
        let hits: Vec<(String, String, String)> = scan_request(&entry)
            .into_iter()
            .map(|hit| (hit.kind, hit.location, hit.masked))
            .collect();
        let hit = |kind: &str, location: &str, masked: &str| {
            (kind.to_owned(), location.to_owned(), masked.to_owned())
        };
        assert_eq!(
            hits,
            [
                hit("aws-access-key-id", "response-body", "AKIA…MNOP (20 chars)"),
                hit(
                    "generic-secret-assignment",
                    "request-body",
                    "\"pas…er2\" (27 chars)"
                ),
                hit("field:password", "request-body", "hunt…ter2 (14 chars)"),
                hit("header:cookie", "request-header", "sid=…mnop (20 chars)"),
            ]
        );

        let base64 = StoredRequest {
            response_body_base64: Some(true),
            ..entry
        };
        assert_eq!(scan_request(&base64).len(), 3);
    }
}
