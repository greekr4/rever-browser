//! Port of `secret-scan.ts`: credential and PII patterns, masking,
//! and the per-request scan behind the secret tools and session-log redaction.

use std::borrow::Cow;
use std::collections::HashSet;
use std::ops::Range;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde::Serialize;
use serde_json::Value;

use crate::traffic::{Headers, StoredRequest, utf16_prefix_len};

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

/// How the names of sign-in headers end that hold no word for a secret, without their `-`
/// and `_`: a key of Azure API Management or Azure Functions, and what other sites call
/// theirs. An export, the report of a scan, its log and the masks read this one list.
const SIGN_IN_KEYS: [&str; 6] = [
    "subscriptionkey",
    "functionskey",
    "accesskey",
    "sessionkey",
    "authkey",
    "jwt",
];

/// Whether the name of a header or a field ends as one of [`SIGN_IN_KEYS`], in any case:
/// `Ocp-Apim-Subscription-Key`, `X-Auth-Key`, `X-JWT`.
pub fn is_sign_in_key(name: &str) -> bool {
    let bare = name.to_ascii_lowercase().replace(['-', '_'], "");
    SIGN_IN_KEYS.iter().any(|key| bare.ends_with(key))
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

/// A header named like a credential beyond [`is_credential_header`]:
/// `x-airbnb-api-key`, `x-goog-api-key`, `x-access-token`, `x-auth-key`.
pub fn is_secret_named_header(name: &str) -> bool {
    !is_credential_header(name) && (is_secret_param(name) || is_sign_in_key(name))
}

/// Masks the value of every header named like a credential in `headers`: a
/// header map (`{"X-Goog-Api-Key": "…"}`) or a HAR list of `{name, value}` pairs.
/// Only header lists: a short secret name such as `key` is no header elsewhere.
/// Run it beside [`mask_credential_headers`], which masks the fixed names.
pub fn mask_secret_named_headers(headers: &mut Value) {
    let masked = |name: &str, value: &mut Value| {
        if let Value::String(text) = value
            && is_secret_named_header(name)
        {
            *text = mask(text);
        }
    };
    match headers {
        Value::Object(map) => map.iter_mut().for_each(|(name, value)| masked(name, value)),
        Value::Array(pairs) => {
            for pair in pairs.iter_mut().filter_map(Value::as_object_mut) {
                let name = pair.get("name").and_then(Value::as_str).map(str::to_owned);
                if let (Some(name), Some(value)) = (name, pair.get_mut("value")) {
                    masked(&name, value);
                }
            }
        }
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

/// A page cursor such as `pageToken`, `nextPageToken`, `continuation_token`
/// or the OData `$skiptoken` and `$deltatoken`: nothing is left once separators, cursor words and `token` are taken out.
/// `page_access_token` keeps `access`, so it is a real token.
fn is_page_cursor(lower: &str) -> bool {
    let mut rest: String = lower
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.' | '$'))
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
pub const PAGE_CURSOR_WORDS: [&str; 10] = [
    "continuation",
    "paging",
    "cursor",
    "token",
    "page",
    "next",
    "prev",
    "sync",
    "skip",
    "delta",
];

/// [`is_secret_param`], plus the names that are secret only next to others in
/// the same query (`names`, lowercased): `code`, `auth_code` and `authcode`
/// beside `state` are an OAuth redirect, and `sig` or `signature` beside the
/// companions of a pre-signed URL (S3 v2 and the stores shaped like it,
/// CloudFront, Google Cloud CDN, Azure SAS) grant access
/// to an object. A country `code` or a signature under study stays visible.
pub fn is_secret_param_among(name: &str, names: &[String]) -> bool {
    if is_secret_param(name) || is_secret_field_words(name) {
        return true;
    }
    let has = |wanted: &str| names.iter().any(|name| name == wanted);
    match name.to_ascii_lowercase().as_str() {
        "code" | "auth_code" | "authcode" => has("state"),
        "sig" | "signature" => {
            let expires = has("expires");
            // S3 v2, GCS v2, Alibaba OSS and Google Cloud CDN.
            (expires && ["awsaccesskeyid", "googleaccessid", "ossaccesskeyid", "keyname"].iter().any(|key| has(key)))
                || (has("key-pair-id") && (expires || has("policy")))
                // Azure SAS, with its own times or a stored access policy (`si`).
                || (has("sv") && (has("se") || has("sp") || (has("si") && has("sr"))))
        }
        _ => false,
    }
}

/// The lowercased words of a name: `otpCode` and `otp_code` are `otp code`.
pub fn name_words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut previous_lower = false;
    for c in name.chars() {
        if (!c.is_ascii_alphanumeric() || (previous_lower && c.is_ascii_uppercase()))
            && !word.is_empty()
        {
            words.push(std::mem::take(&mut word));
        }
        if c.is_ascii_alphanumeric() {
            word.push(c.to_ascii_lowercase());
        }
        previous_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Field names of a one-time code, a PIN or a card, word by word: `otp_code`,
/// `verificationCode`, `pinNumber`, `cardNumber`, `cvc`, `userPwd`, `mb_pw`,
/// `ssn`. Whole words only, so `footprint` or `shipping` stay visible.
fn is_secret_field_words(name: &str) -> bool {
    const SECRET: [&str; 14] = [
        "otp",
        "totp",
        "hotp",
        "mfa",
        "2fa",
        "passcode",
        "pin",
        "cvv",
        "cvc",
        "csc",
        "pw",
        "pwd",
        "ssn",
        "cardnumber",
    ];
    const CODE_OF: [&str; 8] = [
        "verification",
        "verify",
        "sms",
        "security",
        "one",
        "confirmation",
        "otp",
        "mfa",
    ];
    let words = name_words(name);
    let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
    has(&SECRET)
        || (has(&["code"]) && has(&CODE_OF))
        || (has(&["card", "cc"]) && has(&["number", "num", "no"]))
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

/// A JSON Web Token, signed (three base64url parts, JWS) or encrypted (five,
/// JWE), whose first part is a JSON header with `alg`. A leading `Bearer ` is
/// skipped, as in an `Authorization` value.
pub fn is_jwt(text: &str) -> bool {
    use base64::Engine as _;
    let token = match text.get(..7) {
        Some(scheme) if scheme.eq_ignore_ascii_case("bearer ") => text[7..].trim_start(),
        _ => text,
    };
    // At most six pieces: a body with many dots costs nothing more.
    let parts: Vec<&str> = token.splitn(6, '.').collect();
    let base64url = |part: &&str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let filled = match parts[..] {
        [header, payload, _] => !header.is_empty() && !payload.is_empty(),
        // The encrypted key is empty for direct encryption; the ciphertext is not.
        [header, _, _, ciphertext, _] => !header.is_empty() && !ciphertext.is_empty(),
        _ => false,
    };
    filled
        && parts.iter().all(base64url)
        && base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[0])
            .ok()
            .and_then(|json| serde_json::from_slice::<Value>(&json).ok())
            .is_some_and(|header| header.get("alg").is_some())
}

/// Words of a path segment after which a long segment is a one-time token, as
/// in `/reset/<token>`, `/reset-password/<token>` or `/reset/<uid>/<token>`.
const TOKEN_PATH_WORDS: [&str; 8] = [
    "token",
    "reset",
    "verify",
    "magic",
    "invit",
    "unsubscribe",
    "confirm",
    "activat",
];

/// A path segment that reads as a one-time token: 20 or more characters with
/// both letters and digits. A slug has no digits; a chain address (`0x…`) is
/// public.
fn looks_like_path_token(segment: &str) -> bool {
    segment.chars().count() >= 20
        && segment.chars().any(|c| c.is_ascii_alphabetic())
        && segment.chars().any(|c| c.is_ascii_digit())
        && !segment.starts_with("0x")
}

/// One byte of URL text, or one `%XX` escape when `escaped` is set (inside a
/// parameter value), with its byte range and the byte it stands for.
#[derive(Clone, Copy)]
struct Unit {
    start: usize,
    end: usize,
    byte: u8,
}

fn units(text: &str, escaped: bool) -> Vec<Unit> {
    let bytes = text.as_bytes();
    let hex = |b: u8| (b as char).to_digit(16);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if escaped
            && bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(Unit {
                start: i,
                end: i + 3,
                byte: (high * 16 + low) as u8,
            });
            i += 3;
            continue;
        }
        out.push(Unit {
            start: i,
            end: i + 1,
            byte: bytes[i],
        });
        i += 1;
    }
    out
}

/// The text the units stand for, percent-decoded once more with `+` as a space.
fn decoded(units_of: &[Unit]) -> String {
    let raw: Vec<u8> = units_of.iter().map(|unit| unit.byte).collect();
    let once = String::from_utf8_lossy(&raw);
    let bytes: Vec<u8> = units(&once, true)
        .iter()
        .map(|unit| if unit.byte == b'+' { b' ' } else { unit.byte })
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Byte range of a run of units, empty when the run is.
fn span(run: &[Unit]) -> Option<(usize, usize)> {
    Some((run.first()?.start, run.last()?.end))
}

/// `text` with every credential part masked: user information, token path
/// segments, credential parameters and JWT values in the query and fragment.
/// `inner` is set for a URL that is itself a parameter value: its delimiters
/// may be percent-encoded, and a URL inside it is not looked into again.
/// `hides` says of the value of a credential parameter and of a token path segment whether
/// it is masked. `None` when nothing is masked.
fn mask_url_parts(text: &str, inner: bool, hides: fn(&str) -> bool) -> Option<String> {
    let all = units(text, inner);
    let is = |byte: u8| move |unit: &Unit| unit.byte == byte;
    let fragment = all.iter().position(is(b'#')).unwrap_or(all.len());
    let query = all[..fragment]
        .iter()
        .position(is(b'?'))
        .unwrap_or(fragment);
    let head = &all[..query];
    let mut masks: Vec<(usize, usize, String)> = Vec::new();

    // `scheme://user:pass@host`, then the path.
    let scheme_end = head
        .windows(3)
        .position(|w| w[0].byte == b':' && w[1].byte == b'/' && w[2].byte == b'/')
        .map(|at| at + 3);
    let path_start = match scheme_end {
        Some(authority) => {
            let end = head[authority..]
                .iter()
                .position(is(b'/'))
                .map_or(head.len(), |at| authority + at);
            if let Some(at) = head[authority..end].iter().rposition(is(b'@')) {
                let user = span(&head[authority..authority + at]);
                masks.extend(user.map(|(start, end)| (start, end, "****".to_owned())));
            }
            end
        }
        None => 0,
    };
    // The values in `name=value` pairs.
    let mask_pairs = |pairs: &[&[Unit]], masks: &mut Vec<(usize, usize, String)>| {
        let split = |pair: &[Unit]| pair.iter().position(is(b'='));
        let names: Vec<String> = pairs
            .iter()
            .map(|pair| decoded(&pair[..split(pair).unwrap_or(pair.len())]).to_ascii_lowercase())
            .collect();
        for (pair, name) in pairs.iter().zip(&names) {
            let Some(eq) = split(pair) else { continue };
            let Some((start, end)) = span(&pair[eq + 1..]) else {
                continue;
            };
            let value = decoded(&pair[eq + 1..]);
            if (is_secret_param_among(name, &names) && hides(&value)) || is_jwt(&value) {
                // No head or tail kept: a URL is copied around more than a header.
                masks.push((start, end, "****".to_owned()));
            } else if !inner && (looks_like_url(&value) || value.starts_with('/')) {
                // A URL as a value (`redirect_uri`, `next`), one level deep and left
                // encoded as it came apart from what is masked.
                if let Some(masked) = mask_url_parts(&text[start..end], true, hides) {
                    masks.push((start, end, masked));
                }
            }
        }
    };

    // How many segments after a token word may still be its token: two, for
    // `/reset/<uid>/<token>`.
    let mut after_word: u8 = 0;
    for segment in head[path_start..].split(is(b'/')) {
        let text_of = decoded(segment);
        let lower = text_of.to_ascii_lowercase();
        let word = TOKEN_PATH_WORDS.iter().any(|word| lower.contains(word));
        let token = after_word > 0 && looks_like_path_token(&text_of) && hides(&text_of);
        if !word && (token || is_jwt(&text_of)) {
            masks.extend(span(segment).map(|(start, end)| (start, end, "****".to_owned())));
        } else {
            // `/main.do;jsessionid=...`, as a Java server writes it for a client without a
            // cookie.
            let pairs: Vec<&[Unit]> = segment.split(is(b';')).skip(1).collect();
            mask_pairs(&pairs, &mut masks);
        }
        after_word = if word {
            2
        } else {
            after_word.saturating_sub(1)
        };
    }

    // The query and the fragment.
    let sections = [
        &all[(query + 1).min(fragment)..fragment],
        &all[(fragment + 1).min(all.len())..],
    ];
    for section in sections {
        let pairs: Vec<&[Unit]> = section.split(is(b'&')).collect();
        mask_pairs(&pairs, &mut masks);
    }

    if masks.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (start, end, with) in masks {
        out.push_str(&text[at..start]);
        out.push_str(&with);
        at = end;
    }
    out.push_str(&text[at..]);
    Some(out)
}

/// The URL with credential values masked: user information, credential
/// parameters and JWT values in its query and fragment (`?access_token=…`,
/// `#id_token=…`) and behind a path segment (`;jsessionid=...`), the same inside a URL
/// that is a parameter value, and token path segments (a JWT, or 20 or more characters
/// after `/reset/` and the like). A relative URL works too.
pub fn mask_url_secrets(url: &str) -> Cow<'_, str> {
    match mask_url_parts(url, false, |_| true) {
        Some(masked) => Cow::Owned(masked),
        None => Cow::Borrowed(url),
    }
}

/// Each whitespace-separated piece of `text` with its URL credentials masked, so a
/// relative address, every candidate of a `srcset` and a meta refresh
/// (`0; url=/p?token=…`) are covered as well as one absolute URL. A relative
/// address needs no base: the names in its query decide, as in an absolute one.
/// Text with no `?`, `#`, `@` or `;` comes back as it is.
pub fn mask_url_pieces(text: &str) -> Cow<'_, str> {
    if !text.contains(['?', '#', '@', ';']) {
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
/// name is a credential parameter (HAR `queryString`, `cookies`, `params`),
/// and every string that is a JWT, whatever its key.
pub fn mask_urls_in(value: &mut Value) {
    mask_urls_at(value, &[]);
}

/// Keys whose string value is a request or response body or a websocket frame:
/// `get_request`, HAR `postData.text` and `content.text`, frames.
const BODY_KEYS: [&str; 7] = [
    "requestPostData",
    "responseBody",
    "postData",
    "text",
    "payloadData",
    "payload",
    "body",
];

/// A form-encoded body: no whitespace, and `name=value` pairs with plain names.
fn looks_like_form(body: &str) -> bool {
    let plain = |name: &str| {
        // A long "name" is data, as a base64 body with `=` padding is.
        (1..=256).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.[]%+*~".contains(&b))
    };
    !body.contains(char::is_whitespace)
        && body.contains('=')
        && body
            .split('&')
            .all(|pair| pair.split_once('=').is_none_or(|(name, _)| plain(name)))
}

/// A form body with its secret pairs masked, `None` when nothing is masked.
fn mask_form(form: &str) -> Option<String> {
    mask_url_parts(&format!("?{form}"), false, |_| true).map(|masked| masked[1..].to_owned())
}

/// A script key with a quoted string value: `password: 'p'`, `'token': "t"`.
static SCRIPT_PAIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"((?-u:\b)[A-Za-z_][A-Za-z0-9_]*|'[^'\n]*')\s*:\s*('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")"#,
    )
    .expect("the pattern is a constant")
});
/// An `input` or `meta` tag, and one attribute of a tag.
static FIELD_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<(?:input|meta)(?-u:\b)[^>]*>").expect("the pattern is a constant")
});
static TAG_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#)
        .expect("the pattern is a constant")
});
/// A quoted attribute value that is a URL, relative or with a scheme:
/// `href='/reset?token=…'`, `href="https://idp.test/cb?state=s&amp;code=…"`.
static ATTR_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"=\s*(?:"((?:[A-Za-z][A-Za-z0-9+.-]*:)?/[^"]*)"|'((?:[A-Za-z][A-Za-z0-9+.-]*:)?/[^']*)')"#,
    )
    .expect("the pattern is a constant")
});

/// Values of secret-named keys in script text (`{password: 'p'}`), and the
/// secret pairs of a form held in a script string (`body: 'user=a&password=p'`).
fn mask_script_secrets(text: &str) -> Cow<'_, str> {
    let a_string = Value::String("x".to_owned());
    SCRIPT_PAIR.replace_all(text, |found: &Captures| {
        let key = found[1].trim_matches('\'');
        let quoted = &found[2];
        let (quote, inner) = (&quoted[..1], &quoted[1..quoted.len() - 1]);
        // A bare `key` is a React key or a keymap entry, and a value with a
        // space is wording (an i18n table), not a secret.
        let value = if !inner.is_empty()
            && key != "key"
            && !inner.contains(' ')
            && is_secret_body_field(key, &[], &a_string)
        {
            "****".to_owned()
        } else if inner.len() <= MAX_RELATIVE_URL && looks_like_form(inner) {
            mask_form(inner).unwrap_or_else(|| inner.to_owned())
        } else {
            inner.to_owned()
        };
        let head = &found[0][..found[0].len() - quoted.len()];
        format!("{head}{quote}{value}{quote}")
    })
}

/// HTML: the `value` and `content` of a secret-named or password `input` or
/// `meta` (`<meta name="csrf-token" content="…">`), and the credentials of
/// relative URLs in attributes (`href="/welcome?token=…&amp;page=1"`).
fn mask_markup_secrets(text: &str) -> Cow<'_, str> {
    let a_string = Value::String("x".to_owned());
    let fields = FIELD_TAG.replace_all(text, |tag: &Captures| {
        let tag = &tag[0];
        let attrs: Vec<(String, regex::Match)> = TAG_ATTR
            .captures_iter(tag)
            .filter_map(|attr| {
                let value = attr
                    .get(2)
                    .or_else(|| attr.get(3))
                    .or_else(|| attr.get(4))?;
                Some((attr[1].to_ascii_lowercase(), value))
            })
            .collect();
        let secret = attrs.iter().any(|(name, value)| match name.as_str() {
            "name" | "id" | "property" => is_secret_body_field(value.as_str(), &[], &a_string),
            "type" => value.as_str().eq_ignore_ascii_case("password"),
            _ => false,
        });
        let mut out = String::with_capacity(tag.len());
        let mut at = 0;
        for (name, value) in &attrs {
            if secret && matches!(name.as_str(), "value" | "content") && !value.is_empty() {
                out.push_str(&tag[at..value.start()]);
                out.push_str("****");
                at = value.end();
            }
        }
        out.push_str(&tag[at..]);
        out
    });
    let paths = ATTR_PATH.replace_all(&fields, |found: &Captures| {
        let Some(path) = found
            .get(1)
            .or_else(|| found.get(2))
            .filter(|path| path.len() <= MAX_RELATIVE_URL)
        else {
            return found[0].to_owned();
        };
        // `&amp;` is the HTML spelling of the pair separator.
        let decoded = path.as_str().replace("&amp;", "&");
        let masked = match mask_url_secrets(&decoded) {
            Cow::Owned(masked) if path.as_str().contains("&amp;") => masked.replace('&', "&amp;"),
            Cow::Owned(masked) => masked,
            Cow::Borrowed(_) => return found[0].to_owned(),
        };
        let whole = found.get_match();
        let start = path.start() - whole.start();
        let whole = whole.as_str();
        format!(
            "{}{masked}{}",
            &whole[..start],
            &whole[start + path.len()..]
        )
    });
    if matches!((&fields, &paths), (Cow::Borrowed(_), Cow::Borrowed(_))) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(paths.into_owned())
}

static URL_IN_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"[A-Za-z][A-Za-z0-9+.\-]*://[^\s"'<>\\]+"#).expect("the pattern is a constant")
});
static JWT_IN_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
        .expect("the pattern is a constant")
});

/// Whether a body field holds a secret. A credential header name (`cookie`,
/// `authorization`, `cookies`) holds one whatever its value. Otherwise the name
/// rules decide for a string. A number counts only under a name that is a
/// secret by itself, so `max_tokens: 1024`, `session_count: 3` and `code: 404`
/// stay visible.
fn is_secret_body_field(key: &str, names: &[String], value: &Value) -> bool {
    let lower = key.to_ascii_lowercase();
    if is_credential_header(key) || lower == "cookies" {
        return !value.is_null();
    }
    let named = || is_secret_param_among(key, names);
    match value {
        Value::String(text) => !text.is_empty() && named(),
        Value::Number(_) => named() && !is_loose_secret_name(&lower),
        _ => false,
    }
}

/// Names that are secrets only as text: `token` and `session` in a longer
/// name, a bare `key`, and the sibling rules (`code`, `sig`).
fn is_loose_secret_name(lower: &str) -> bool {
    lower.contains("token")
        || lower.contains("session")
        || matches!(
            lower,
            "key" | "code" | "auth_code" | "authcode" | "sig" | "signature"
        )
}

/// Every string at any depth masked, keys and numbers kept: the content of a
/// secret-named object or array (`{"tokens": ["…"]}`, `{"session": {"id": "…"}}`).
fn mask_strings(value: &mut Value) {
    match value {
        Value::String(text) if !text.is_empty() => "****".clone_into(text),
        Value::Object(map) => map.values_mut().for_each(mask_strings),
        Value::Array(items) => items.iter_mut().for_each(mask_strings),
        _ => {}
    }
}

/// Masks secret-named fields at any depth of a JSON body (`password`,
/// `access_token`, `otp_code`, `code` beside `state`), keeping keys and
/// structure, then JWTs and URL credentials as [`mask_urls_in`] does. A
/// `{"key": "password", "value": "…"}` pair masks its value, not its name. A
/// string that is base64 of text holding a secret is masked whole, and the
/// `query` of a GraphQL envelope has its secret-named argument values masked.
pub fn mask_body_fields(value: &mut Value) {
    fn fields(value: &mut Value, parent: &str) {
        match value {
            Value::Object(map) => {
                let names: Vec<String> = map.keys().map(|key| key.to_ascii_lowercase()).collect();
                let pair = ["key", "field", "name"]
                    .into_iter()
                    .find_map(|key| Some((key, map.get(key)?.as_str()?.to_owned())))
                    .filter(|_| map.contains_key("value"));
                for (key, child) in map.iter_mut() {
                    if let Some((name_key, name)) = &pair {
                        if key == name_key {
                            continue;
                        }
                        if key == "value" {
                            if is_secret_param_among(name, &[]) || is_credential_header(name) {
                                match child {
                                    Value::Number(_) => *child = "****".into(),
                                    other => mask_strings(other),
                                }
                            } else {
                                fields(child, key);
                            }
                            continue;
                        }
                    }
                    // Stripe and the like: `{"card": {"number": "…"}}`.
                    let card_number = parent.eq_ignore_ascii_case("card") && key == "number";
                    let lower = key.to_ascii_lowercase();
                    if card_number
                        || is_secret_body_field(key, &names, child)
                        || matches!(child, Value::String(text) if base64_holds_secret(text))
                    {
                        *child = "****".into();
                    } else if let Value::String(text) = child
                        && key == "query"
                        && looks_like_graphql(text)
                    {
                        // A GraphQL envelope: `variables` is masked as JSON, the query here.
                        if let Cow::Owned(masked) = mask_graphql_args(text) {
                            *text = masked;
                        }
                    } else if (child.is_object() || child.is_array())
                        && (is_credential_header(key)
                            || (is_secret_param_among(key, &names)
                                && !is_loose_secret_name(&lower))
                            || lower.contains("token")
                            || lower.contains("session"))
                    {
                        // Secret-named numbers first (`otpCode` under `mfa`), then every string.
                        fields(child, key);
                        mask_strings(child);
                    } else {
                        fields(child, key);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    if matches!(item, Value::String(text) if base64_holds_secret(text)) {
                        *item = "****".into();
                    } else {
                        fields(item, parent);
                    }
                }
            }
            _ => {}
        }
    }
    fields(value, "");
    mask_urls_in(value);
}

/// `text` as a JSON object or list.
fn parse_json(text: &str) -> Option<Value> {
    if !text.trim_start().starts_with(['{', '[']) {
        return None;
    }
    serde_json::from_str(text).ok()
}

/// A JSON text with [`mask_body_fields`] applied: `None` when it is not JSON,
/// `Some(None)` when nothing was masked, `Some(Some(text))` re-serialized.
fn masked_json(text: &str) -> Option<Option<String>> {
    let mut parsed = parse_json(text)?;
    let before = parsed.clone();
    mask_body_fields(&mut parsed);
    Some((parsed != before).then(|| parsed.to_string()))
}

/// Where the JSON of a body stands, also behind a BOM, an XSSI guard (`)]}'`,
/// `for(;;);`), inside a JSONP call (`cb({...});`) or as JSON lines, and what `read` made
/// of each. `read` answers `None` for what is no JSON. `None` when the body is none of
/// these.
fn each_json<T>(body: &str, read: impl Fn(&str) -> Option<T>) -> Option<Vec<(Range<usize>, T)>> {
    let text = body.strip_prefix('\u{feff}').unwrap_or(body);
    let head = body.len() - text.len();
    if let Some(found) = read(text) {
        return Some(vec![(head..body.len(), found)]);
    }
    // Guards that keep a JSON reply from running as a script.
    let trimmed = text.trim_start();
    for guard in [")]}'", "for(;;);", "while(1);"] {
        if let Some(rest) = trimmed.strip_prefix(guard) {
            let json = rest.strip_prefix(',').unwrap_or(rest).trim_start();
            return read(json).map(|found| vec![(body.len() - json.len()..body.len(), found)]);
        }
    }
    // JSONP: `callback({...});`.
    let call = text.trim_end();
    if let Some(open) = call.find('(')
        && let Some(inner) = call.strip_suffix(");").or_else(|| call.strip_suffix(')'))
        && open < inner.len()
    {
        let name = call[..open].trim();
        let callable = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_$.".contains(&b));
        if callable && let Some(found) = read(&inner[open + 1..]) {
            return Some(vec![(head + open + 1..head + inner.len(), found)]);
        }
    }
    // JSON lines: every line one JSON value.
    let filled = text.lines().filter(|line| !line.trim().is_empty()).count();
    if filled < 2 {
        return None;
    }
    let mut found = Vec::new();
    let mut at = head;
    for line in text.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        if !bare.trim().is_empty() {
            found.push((at..at + bare.len(), read(bare)?));
        }
        at += line.len();
    }
    Some(found)
}

/// A JSON body in one of the shapes of [`each_json`], masked by [`masked_json`].
fn mask_json_body(body: &str) -> Option<Cow<'_, str>> {
    let found = each_json(body, masked_json)?;
    if found.iter().all(|(_, masked)| masked.is_none()) {
        return Some(Cow::Borrowed(body));
    }
    let mut out = String::with_capacity(body.len());
    let mut end = 0;
    for (at, masked) in found {
        out.push_str(&body[end..at.start]);
        out.push_str(masked.as_deref().unwrap_or(&body[at.clone()]));
        end = at.end;
    }
    out.push_str(&body[end..]);
    Some(Cow::Owned(out))
}

/// The JSON of `body` in any of the shapes [`mask_body_secrets`] reads: one value, or one
/// for each JSON line. `None` when it is no JSON.
pub fn json_values(body: &str) -> Option<Vec<Value>> {
    let found = each_json(body, parse_json)?;
    Some(found.into_iter().map(|(_, value)| value).collect())
}

/// The values that follow a quoted secret-named key in text that looks like
/// JSON but does not parse: a frame or body cut short, SSE `data:` lines, state
/// inlined in HTML. One pass over the bytes, no backtracking.
fn mask_quoted_secrets(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    // The index after the string that opens with the quote at `start`, or the
    // end of the text when the string is cut off.
    let string_end = |start: usize| {
        let mut i = start + 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'"' => return i + 1,
                _ => i += 1,
            }
        }
        bytes.len()
    };
    let skip_space = |mut i: usize| {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    // Stand-ins for the value kinds the field rule tells apart.
    let (a_string, a_number) = (Value::String("x".to_owned()), Value::from(0));
    let mut out = String::new();
    let mut at = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let key_end = string_end(i);
        let key = text
            .get(i + 1..key_end.saturating_sub(1))
            .unwrap_or_default();
        let colon = skip_space(key_end);
        if bytes.get(colon) != Some(&b':') {
            i = key_end;
            continue;
        }
        let start = skip_space(colon + 1);
        let (end, number) = match bytes.get(start) {
            Some(b'"') => (string_end(start), false),
            Some(b) if b.is_ascii_digit() || *b == b'-' => {
                let mut end = start + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_digit() || b".eE+-".contains(&bytes[end]))
                {
                    end += 1;
                }
                (end, true)
            }
            _ => {
                i = start;
                continue;
            }
        };
        let (value, empty) = if number {
            (&a_number, start)
        } else {
            (&a_string, start + 2)
        };
        if end > empty && is_secret_body_field(key, &[], value) {
            out.push_str(&text[at..start]);
            out.push_str("\"****\"");
            at = end;
        }
        i = end;
    }
    if at == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[at..]);
    Cow::Owned(out)
}

/// A `multipart/form-data` body with the content of every secret-named part
/// masked; part headers and file parts stay. `None` when the body is not
/// multipart or nothing was masked.
fn mask_multipart(body: &str) -> Option<String> {
    let boundary = body.lines().next()?.trim_end();
    if boundary.len() < 3 || !boundary.starts_with("--") {
        return None;
    }
    let secret_part = |disposition: &str| {
        let mut name = None;
        for piece in disposition.split(';').map(str::trim) {
            if piece
                .get(..9)
                .is_some_and(|head| head.eq_ignore_ascii_case("filename="))
            {
                return false;
            }
            if piece
                .get(..5)
                .is_some_and(|head| head.eq_ignore_ascii_case("name="))
            {
                name = Some(piece[5..].trim_matches('"'));
            }
        }
        name.is_some_and(|name| is_secret_param_among(name, &[]) || is_credential_header(name))
    };
    let mut out = String::with_capacity(body.len());
    let (mut in_headers, mut secret, mut masked, mut changed) = (false, false, false, false);
    for line in body.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        if bare == boundary || bare.strip_prefix(boundary) == Some("--") {
            (in_headers, secret) = (true, false);
        } else if in_headers {
            if bare.is_empty() {
                (in_headers, masked) = (false, false);
            } else if bare
                .get(..20)
                .is_some_and(|head| head.eq_ignore_ascii_case("content-disposition:"))
            {
                secret = secret_part(&bare[20..]);
            }
        } else if secret {
            // The part's value: one `****`, whatever its length in lines.
            if !masked {
                out.push_str("****");
                out.push_str(&line[bare.len()..]);
                (masked, changed) = (true, true);
            }
            continue;
        }
        out.push_str(line);
    }
    changed.then_some(out)
}

/// A secret-named field in XML or GraphQL text, by the rule of JSON body fields.
/// A bare `key` names an entry there (a plist `<key>`, a lookup `key:` argument),
/// so it stays visible. `number` says the value is a GraphQL number literal;
/// XML values are always text.
fn is_secret_text_field(name: &str, number: bool) -> bool {
    let value = if number {
        Value::from(0)
    } else {
        Value::String("x".to_owned())
    };
    !name.eq_ignore_ascii_case("key") && is_secret_body_field(name, &[], &value)
}

/// An element that holds only text: `<wsse:Password>…</wsse:Password>`. The closing
/// name is compared in code (no backreferences in `regex`). No part of it can run
/// past the next `<`, so `replace_all` stays linear on any body.
static XML_LEAF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<([A-Za-z_][-\w.:]*)(\s[^<>]*)?>([^<]*)</([A-Za-z_][-\w.:]*)\s*>")
        .expect("the pattern is a constant")
});
/// The opening of an element whose content starts a CDATA section. The section's
/// end is found in code: an unclosed `<![CDATA[` in a pattern would make every
/// later match scan to the end of the body.
static XML_CDATA_OPEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<([A-Za-z_][-\w.:]*)(\s[^<>]*)?><!\[CDATA\[").expect("the pattern is a constant")
});
/// An opening or empty element tag with its attributes.
static XML_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<[A-Za-z_][^<>]*>").expect("the pattern is a constant"));

/// An XML document or fragment: an `<?xml` declaration, or text that opens with an
/// element and is not an HTML page.
fn looks_like_xml(text: &str) -> bool {
    let text = text.trim_start_matches('\u{feff}').trim();
    if text.starts_with("<?xml") {
        return true;
    }
    let head = text.get(..14).unwrap_or(text).to_ascii_lowercase();
    text.starts_with('<')
        && text[1..].starts_with(|c: char| c.is_ascii_alphabetic())
        && !head.starts_with("<html")
}

/// The local part of an XML name: `Password` of `wsse:Password`.
fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// XML: the text of a secret-named element (`<password>`, `<wsse:Password>`,
/// `<SessionToken>`) and the value of a secret-named attribute (`token="…"`) or of
/// a `value` beside a `key`, `name` or `field` that names a secret, as JSON pairs
/// are masked. Elements with children, and names such as `title`, `loc` or `d`, stay.
fn mask_xml_secrets(text: &str) -> Cow<'_, str> {
    let leaves = XML_LEAF.replace_all(text, |found: &Captures| {
        let whole = found.get_match();
        let (open, close) = (&found[1], &found[4]);
        let content = found.get(3).expect("the group always takes part");
        let self_closed = found
            .get(2)
            .is_some_and(|attrs| attrs.as_str().ends_with('/'));
        // Every XML value is text: `<token>482913</token>` is masked as `"482913"` is.
        if open != close
            || self_closed
            || content.as_str().trim().is_empty()
            || !is_secret_text_field(local_name(open), false)
        {
            return whole.as_str().to_owned();
        }
        let (start, end) = (
            content.start() - whole.start(),
            content.end() - whole.start(),
        );
        format!("{}****{}", &whole.as_str()[..start], &whole.as_str()[end..])
    });
    let sections = mask_xml_cdata_leaves(&leaves);
    let tags = XML_TAG.replace_all(&sections, |tag: &Captures| {
        let tag = &tag[0];
        let attrs: Vec<(&str, regex::Match)> = TAG_ATTR
            .captures_iter(tag)
            .filter_map(|attr| {
                let value = attr
                    .get(2)
                    .or_else(|| attr.get(3))
                    .or_else(|| attr.get(4))?;
                let name = attr.get(1)?.as_str();
                // `xmlns:auth="…"` declares a namespace; its value is an address.
                let declaration = name
                    .get(..5)
                    .is_some_and(|head| head.eq_ignore_ascii_case("xmlns"));
                (!declaration).then(|| (local_name(name), value))
            })
            .collect();
        let names_secret = |(name, value): &(&str, regex::Match)| {
            matches!(name.to_ascii_lowercase().as_str(), "key" | "name" | "field")
                && (is_secret_param_among(value.as_str(), &[])
                    || is_credential_header(value.as_str()))
        };
        let pair = attrs.iter().any(names_secret)
            && attrs
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("value"));
        let mut out = String::with_capacity(tag.len());
        let mut at = 0;
        for (name, value) in &attrs {
            let secret = if pair {
                name.eq_ignore_ascii_case("value")
            } else {
                !matches!(name.to_ascii_lowercase().as_str(), "name" | "field" | "id")
                    && is_secret_text_field(name, false)
            };
            if secret && !value.is_empty() {
                out.push_str(&tag[at..value.start()]);
                out.push_str("****");
                at = value.end();
            }
        }
        out.push_str(&tag[at..]);
        out
    });
    if matches!(
        (&leaves, &sections, &tags),
        (Cow::Borrowed(_), Cow::Borrowed(_), Cow::Borrowed(_))
    ) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(tags.into_owned())
}

/// The CDATA section of a secret-named element that holds only that section:
/// `<SessionToken><![CDATA[…]]></SessionToken>`. One pass: each section is read
/// once, by the opener before it; an opener inside a section is only text there
/// and is skipped, and when no `]]>` is left the rest is not searched again.
fn mask_xml_cdata_leaves(text: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut at = 0;
    // The end of the last section read: every opener before it is inside it.
    let mut section_end = 0;
    for found in XML_CDATA_OPEN.captures_iter(text) {
        let whole = found.get_match();
        if whole.start() < section_end {
            continue;
        }
        let content = whole.end();
        let Some(end) = text[content..].find("]]>").map(|end| end + content) else {
            break;
        };
        section_end = end + 3;
        let name = &found[1];
        let closes = text[section_end..]
            .strip_prefix("</")
            .and_then(|rest| rest.strip_prefix(name))
            .is_some_and(|rest| rest.trim_start().starts_with('>'));
        let self_closed = found
            .get(2)
            .is_some_and(|attrs| attrs.as_str().ends_with('/'));
        if !closes
            || self_closed
            || text[content..end].trim().is_empty()
            || !is_secret_text_field(local_name(name), false)
        {
            continue;
        }
        out.push_str(&text[at..content - "<![CDATA[".len()]);
        out.push_str("****");
        at = section_end;
    }
    if at == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[at..]);
    Cow::Owned(out)
}

/// An argument or input field written in a GraphQL document with a literal value:
/// `password: "…"`, `pin: 1234`, a block string. `$pin: String` has no literal.
static GRAPHQL_ARG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?-u:\b)([A-Za-z_][A-Za-z0-9_]*)\s*:\s*("""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*"|-?[0-9][0-9.eE+-]*)"#,
    )
    .expect("the pattern is a constant")
});

/// A GraphQL document: an operation or fragment keyword first, or an anonymous
/// `{ … }` query with no `;` or `=` (which script and JSON-like text have).
fn looks_like_graphql(text: &str) -> bool {
    let text = text.trim_start();
    let word = text
        .split(|c: char| !c.is_ascii_alphabetic())
        .next()
        .unwrap_or("");
    text.contains('{')
        && (matches!(word, "query" | "mutation" | "subscription" | "fragment")
            || (text.starts_with('{') && !text.contains([';', '='])))
}

/// The literal values of secret-named arguments in a GraphQL document, spaces
/// and all: `login(password: "a b")` becomes `login(password: "****")`.
fn mask_graphql_args(text: &str) -> Cow<'_, str> {
    GRAPHQL_ARG.replace_all(text, |found: &Captures| {
        let value = &found[2];
        let number = !value.starts_with('"');
        if value == "\"\"" || !is_secret_text_field(&found[1], number) {
            return found[0].to_owned();
        }
        let head = &found[0][..found[0].len() - value.len()];
        format!("{head}\"****\"")
    })
}

/// The text a base64 value stands for, when it is text: an image or a font
/// decodes to bytes that are not, and is never decoded past its first 3 KB.
fn base64_text(value: &str) -> Option<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    // The alphabet first, so most text is turned away without a copy.
    let mut length = 0;
    for b in value.bytes().filter(|b| !b.is_ascii_whitespace()) {
        if !(b.is_ascii_alphanumeric() || b"+/-_=".contains(&b)) {
            return None;
        }
        length += 1;
    }
    if length < 16 {
        return None;
    }
    let compact: String = value.split_ascii_whitespace().collect();
    let decode = |text: &str| {
        [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD]
            .iter()
            .find_map(|engine| engine.decode(text).ok())
    };
    let is_text = |bytes: &[u8]| {
        std::str::from_utf8(bytes).is_ok_and(|text| {
            text.chars()
                .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
        })
    };
    // 4,096 characters are 3,072 whole bytes; a cut UTF-8 sequence at the end is
    // trimmed by `valid_up_to`.
    if compact.len() > 4_096 {
        let head = decode(&compact[..4_096])?;
        let valid = match std::str::from_utf8(&head) {
            Ok(_) => head.len(),
            Err(error) if error.error_len().is_none() => error.valid_up_to(),
            Err(_) => return None,
        };
        if !is_text(&head[..valid]) {
            return None;
        }
    }
    let bytes = decode(&compact)?;
    is_text(&bytes)
        .then(|| String::from_utf8(bytes).ok())
        .flatten()
}

/// Whether a base64 value decodes to text that holds a secret: JSON or a form
/// with a secret-named field, a JWT, a URL with credentials.
fn base64_holds_secret(value: &str) -> bool {
    base64_text(value).is_some_and(|text| matches!(mask_body_secrets(&text), Cow::Owned(_)))
}

/// A request or response body or a websocket frame as a caller outside the app
/// may see it. JSON (also behind an XSSI guard, in JSONP or as JSON lines):
/// [`mask_body_fields`], re-serialized only when something was masked.
/// Form-encoded: secret-named values, JWTs and URLs inside values. Multipart:
/// the content of secret-named parts. Base64 that decodes to text holding a
/// secret: all of it, as `****`. XML: secret-named elements and attributes. A
/// GraphQL document: secret-named argument values. Any other text (a cut-off
/// JSON frame, HTML, script): values after a quoted secret-named key, JWTs and
/// URL credentials, the rest left alone.
pub fn mask_body_secrets(body: &str) -> Cow<'_, str> {
    if let Some(masked) = mask_json_body(body) {
        return masked;
    }
    // Before the form test: `=` padding makes base64 read as a form.
    if base64_holds_secret(body) {
        return Cow::Owned("****".to_owned());
    }
    // A form body may end in a newline: the pairs are judged without it and
    // the whitespace around them comes back as it was.
    let form = body.trim();
    if looks_like_form(form) {
        let start = body.len() - body.trim_start().len();
        return match mask_form(form) {
            Some(masked) => Cow::Owned(format!(
                "{}{masked}{}",
                &body[..start],
                &body[start + form.len()..]
            )),
            None => Cow::Borrowed(body),
        };
    }
    let multipart = mask_multipart(body);
    let text = multipart.as_deref().unwrap_or(body);
    let xml = if looks_like_xml(text) {
        mask_xml_secrets(text)
    } else if looks_like_graphql(text) {
        mask_graphql_args(text)
    } else {
        Cow::Borrowed(text)
    };
    let quoted = mask_quoted_secrets(&xml);
    let script = mask_script_secrets(&quoted);
    let markup = mask_markup_secrets(&script);
    let urls = URL_IN_TEXT.replace_all(&markup, |found: &Captures| {
        mask_url_secrets(&found[0]).into_owned()
    });
    let jwts = JWT_IN_TEXT.replace_all(&urls, |found: &Captures| {
        if is_jwt(&found[0]) {
            "****".to_owned()
        } else {
            found[0].to_owned()
        }
    });
    let masked = jwts.into_owned();
    if masked == body {
        Cow::Borrowed(body)
    } else {
        Cow::Owned(masked)
    }
}

/// Whether `bytes` start like gzip, zstd, zip or zlib.
fn is_packed(bytes: &[u8]) -> bool {
    let starts: [&[u8]; 3] = [b"\x1f\x8b\x08", b"\x28\xb5\x2f\xfd", b"PK\x03"];
    // The first two bytes of zlib are a multiple of 31. Those of a message that starts with an `x`
    // seldom are.
    let zlib = matches!(bytes, [0x78, next, ..] if (0x7800 + u16::from(*next)) % 31 == 0);
    zlib || starts.iter().any(|start| bytes.starts_with(start))
}

/// `bytes` read as UTF-16, when the mark at their start says that they are.
fn utf16_text(bytes: &[u8]) -> Option<String> {
    let unit: fn([u8; 2]) -> u16 = match bytes {
        [0xff, 0xfe, ..] => u16::from_le_bytes,
        [0xfe, 0xff, ..] => u16::from_be_bytes,
        _ => return None,
    };
    let (units, _) = bytes[2..].as_chunks();
    let units: Vec<u16> = units.iter().copied().map(unit).collect();
    Some(String::from_utf16_lossy(&units))
}

/// Whether a caller outside the app may not see `bytes`: read as text they hold a secret, or they
/// are compressed and nobody can tell.
fn hides(bytes: &[u8]) -> bool {
    let holds_secret = |text: &str| matches!(mask_body_secrets(text), Cow::Owned(_));
    is_packed(bytes)
        || holds_secret(&String::from_utf8_lossy(bytes))
        || utf16_text(bytes).is_some_and(|text| holds_secret(&text))
}

/// The bytes of a grpc-web-text body: base64 in pieces, each with a padding of its own. `None`
/// when a piece is no base64. The last one may have been cut.
fn web_text_bytes(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    let mut bytes = Vec::new();
    for piece in text.trim().split('=').map(str::as_bytes) {
        let whole = || STANDARD_NO_PAD.decode(&piece[..piece.len() / 4 * 4]);
        bytes.extend(STANDARD_NO_PAD.decode(piece).or_else(|_| whole()).ok()?);
    }
    Some(bytes)
}

/// How the base64 of a WebAssembly module starts.
const WASM: &str = "AGFzbQ";

/// The base64 of a binary body, field or frame as a caller outside the app may see it: `****`
/// when its bytes, read as text, hold a secret. base64 would carry a password between the
/// parts of an upload past [`mask_body_secrets`]. Nobody can tell what is in compressed ones or
/// in what does not decode, so those are hidden too. Other bytes that are no text go out as they
/// are.
pub fn mask_binary_body(base64: &str) -> Cow<'_, str> {
    // Four characters are three bytes. A copy that was cut can end between them.
    let whole = base64.floor_char_boundary(base64.len() / 4 * 4);
    match crate::traffic::body_bytes(&base64[..whole], true) {
        Ok(bytes) if !hides(&bytes) => base64.into(),
        _ => Cow::Owned("****".to_owned()),
    }
}

/// The request body of `entry` as a caller outside the app may see it, `Owned` when
/// something in it is hidden.
pub fn masked_request_body(entry: &StoredRequest) -> Option<Cow<'_, str>> {
    let body = entry.request_post_data.as_deref()?;
    let binary = entry.request_post_data_base64 == Some(true);
    // The bytes are the ones that went out, so they are packed as the header says.
    let encoding = header_of(&entry.request_headers, "content-encoding");
    if binary && !["", "identity"].contains(&encoding.as_str()) {
        return Some(Cow::Owned("****".to_owned()));
    }
    Some(masked_body(body, binary, &entry.request_headers))
}

/// The same for the response body. What its `Content-Encoding` says is undone already. A
/// WebAssembly module goes out as it is: one string in it that looks like a secret would hide
/// all of it, and `grep_wasm` shows its strings.
pub fn masked_response_body(entry: &StoredRequest) -> Option<Cow<'_, str>> {
    let body = entry.response_body.as_deref()?;
    let binary = entry.response_body_base64 == Some(true);
    if binary && body.starts_with(WASM) {
        return Some(body.into());
    }
    Some(masked_body(body, binary, &entry.response_headers))
}

fn masked_body<'a>(body: &'a str, binary: bool, headers: &Option<Headers>) -> Cow<'a, str> {
    let kind = header_of(headers, "content-type");
    // The first byte of a gRPC message says whether it is compressed.
    let hides_message = |bytes: Vec<u8>| bytes.starts_with(&[1]) || hides(&bytes);
    if kind.contains("grpc-web-text") {
        // What the body is, as text or as bytes, is the base64 of the message.
        let text = crate::traffic::body_text(body, binary);
        if web_text_bytes(&text).is_none_or(hides_message) {
            Cow::Owned("****".to_owned())
        } else {
            body.into()
        }
    } else if !binary {
        mask_body_secrets(body)
    } else if body.starts_with("AQ") && kind.contains("grpc") {
        Cow::Owned("****".to_owned())
    } else {
        mask_binary_body(body)
    }
}

/// The value of the header `wanted` in lower case, empty without one.
fn header_of(headers: &Option<Headers>, wanted: &str) -> String {
    let mut headers = headers.iter().flatten();
    let found = headers.find(|(name, _)| name.eq_ignore_ascii_case(wanted));
    found.map_or(String::new(), |(_, value)| value.to_ascii_lowercase())
}

/// Longest pair value starting with `/` that is still read as a relative URL.
const MAX_RELATIVE_URL: usize = 8_192;

/// `names`: the lowercased names of the `{name, value}` pairs in the same array.
fn mask_urls_at(value: &mut Value, names: &[String]) {
    match value {
        Value::Object(map) => {
            let pair = map.get("name").and_then(Value::as_str).map(str::to_owned);
            for (key, child) in map.iter_mut() {
                match child {
                    // A body: secret-named fields and the same URL and JWT rules.
                    Value::String(text) if BODY_KEYS.contains(&key.as_str()) => {
                        if let Cow::Owned(masked) = mask_body_secrets(text) {
                            *text = masked;
                        }
                    }
                    Value::String(text) => {
                        let pair_name = pair.as_deref().filter(|_| key == "value");
                        // A JWT under any key, as in a custom header map.
                        let secret = is_jwt(text)
                            || pair_name.is_some_and(|name| is_secret_param_among(name, names));
                        if secret && !text.is_empty() {
                            "****".clone_into(text);
                        } else if is_url_header(key)
                            || pair_name.is_some_and(is_url_header)
                            || looks_like_url(text)
                            // A relative URL as a pair value, as in HAR `next=/cb?token=…`.
                            // A long one is data (a base64 JPEG starts with `/9j/`).
                            || (pair_name.is_some()
                                && text.starts_with('/')
                                && text.len() <= MAX_RELATIVE_URL)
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
        Value::String(text) if is_jwt(text) => "****".clone_into(text),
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

/// `text` without what stands below the BEGIN line of a private key: all of it up to the END
/// line, or the key letters that follow when the text was cut before that. The BEGIN line
/// stays for [`SECRET_PATTERNS`], so a search finds a key as before and a mask hides it whole.
/// Once for a text: what comes after a whole key would be read as the rest of a cut one.
pub fn without_key_bodies(text: &str) -> Cow<'_, str> {
    /// An END line further away can be of another text: then only the key letters go.
    const LONGEST: usize = 64 * 1024;
    static BEGIN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
            .expect("a constant pattern")
    });
    static END: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
            .expect("a constant pattern")
    });
    // Line breaks can be written as in a string (`\n`), and so can a slash (`\/`). Words that
    // follow a BEGIN line are no key: its lines are long, and only the last one, a line of one
    // word, can be short. No key has a slash in its first letters, which name its kind, but a
    // path has. Behind a DEK-Info line the letters are encrypted, and any can come first.
    // Two patterns: regex 1.13.1 lifts the repeated fields out of an alternation, and then
    // the wrong branch wins (rust-lang/regex#1400).
    static CUT: LazyLock<[Regex; 2]> = LazyLock::new(|| {
        let (gap, line) = (r"(?:\\+[nrt]|\s)", r"(?:\\+[nr]|[\r\n])");
        let letter = r"(?:[A-Za-z0-9+/=]|\\+/)";
        let field = r"(?:Proc-Type|DEK-Info|Version|Comment): [^\r\n\\]*";
        let encrypted = r"DEK-Info: [^\r\n\\]*";
        let last = r#"(?:$|[\r\n\\"'`])"#;
        let short = format!("{gap}*{line}{gap}*");
        let body = |first: &str| {
            let lines = format!("{gap}*{first}{{4}}{letter}{{16,}}(?:{gap}*{letter}{{20,}})*");
            format!("(?:({lines})(?:({short}{letter}+){last})?|({short}{first}{letter}*){last})")
        };
        let (any, named) = (body(letter), body("[A-Za-z0-9+]"));
        [
            format!("^(?:{gap}+{field})*{gap}+{encrypted}{any}"),
            format!("^(?:{gap}+{field})*{named}"),
        ]
        .map(|pattern| Regex::new(&pattern).expect("a constant pattern"))
    });
    let mut out = String::new();
    let mut rest = text;
    while let Some(begin) = BEGIN.find(rest) {
        let (kept, after) = rest.split_at(begin.end());
        out.push_str(kept);
        let next = BEGIN.find(after).map_or(after.len(), |next| next.start());
        let near = &after[..after.floor_char_boundary(next.min(LONGEST))];
        let cut = || {
            let found = CUT.iter().find_map(|cut| cut.captures(&after[..next]))?;
            let parts = found.iter().skip(1).flatten();
            parts.map(|part| part.end()).max()
        };
        let end = END.find(near).map(|end| end.end()).or_else(cut);
        rest = &after[end.unwrap_or(0)..];
    }
    if out.is_empty() {
        return Cow::Borrowed(text);
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// Replace every credential/PII match in free text with a masked marker that
/// carries no quotes/newlines, so redacting a JSON string value keeps it valid.
pub fn redact(text: &str) -> String {
    redact_patterns(&without_key_bodies(text))
}

/// [`redact`] for a part of a text that went through [`without_key_bodies`] already.
pub fn redact_patterns(text: &str) -> String {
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

/// Whether `value` looks like a credential by itself, and not like a name, a path or words.
/// In a random one letters and digits take turns every few characters. In quotes one piece
/// with a digit is enough: `"hunter2hunter"`, but not the name `"oauth2AccessToken"`.
fn looks_like_credential(value: &str, quoted: bool) -> bool {
    let kind = |byte: u8| match byte {
        b'0'..=b'9' => '0',
        b'a'..=b'z' => 'a',
        b'A'..=b'Z' => 'A',
        _ => ' ',
    };
    let kinds: Vec<char> = value.bytes().map(kind).collect();
    let count = |wanted: char| kinds.iter().filter(|kind| **kind == wanted).count();
    let after = |first: char, next: char| {
        let pair = |pair: &&[char]| **pair == [first, next];
        kinds.windows(2).filter(pair).count()
    };
    let (digits, letters) = (count('0'), count('a') + count('A'));
    let (into_word, humps) = (after('0', 'a'), after('a', 'A'));
    let turns = into_word + humps + after('0', 'A') + after('a', '0') + after('A', '0');
    let random = turns * 4 >= digits + letters || into_word >= 3;
    let one_piece = value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !value.contains(['.', '-', '_', '/']);
    digits > 0 && letters > 0 && (random || quoted && one_piece && (into_word > 0 || humps == 0))
}

/// `text` as a report may show it: of each secret the first and the last characters, and
/// nothing of a short one. The name before a value stays, and so does the kind of a private
/// key. Mail addresses and phone numbers are left alone. Masked text comes back as it is.
/// What only stands behind a name (`token = localStorage.getItem`) is masked when it
/// [looks like a credential](looks_like_credential): what is cut here is gone for good.
pub fn mask_secret_values(text: &str) -> String {
    mask_values(text, mask)
}

/// [`mask_secret_values`] for an address, which stays one: a secret in it is `****`. Of the
/// parameters that [`mask_url_secrets`] masks, a value that looks like no credential stays:
/// in `?token=1` and in `?key=<script>` it is what was tried.
pub fn mask_address_values(url: &str) -> String {
    let masked = mask_url_parts(url, false, |value| looks_like_credential(value, true));
    mask_values(masked.as_deref().unwrap_or(url), |_| "****".to_owned())
}

/// `hide` gives what is shown of a long secret.
fn mask_values(text: &str, hide: fn(&str) -> String) -> String {
    /// Of a value this long the first and the last four characters are most of it.
    const SHORT: usize = 16;
    static KEY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)(?: BLOCK)?-----")
            .expect("a constant pattern")
    });
    // What stands between a name and its value, also in Markdown (`**token**: `v``), and
    // the scheme of an Authorization header.
    const IS: &str = r#"["'`\\]*\*{0,2}\s*[:=]\*{0,2}\s*\*{0,2}["'`\\]*"#;
    const SCHEME: &str = r"(?:(?i-u:bearer|basic|token)\s+)?";
    // A token without a form of its own, behind a name that says what it is. An
    // `address_id` is no session.
    static NAMED: LazyLock<Regex> = LazyLock::new(|| {
        let kinds = "token|secret|session|sess(?:ion)?[_-]?id|passw(?:or)?d|auth(?:orization)?";
        let key = "(?:api|secret|access|private)[_-]?key";
        let name = format!("[a-z0-9_-]*(?:{kinds}|{key})|api key|(?:[a-z0-9]+[_-])*sid");
        let value = "[A-Za-z0-9][A-Za-z0-9._~+/=%-]{15,}";
        Regex::new(&format!(r"(?-u:\b)(?i-u:{name}){IS}{SCHEME}{value}"))
            .expect("a constant pattern")
    });
    // What stands before the value in a match.
    static LEAD: LazyLock<Regex> = LazyLock::new(|| {
        let name = r#"["'`]?(?:(?i-u:api) )?[A-Za-z0-9_-]+"#;
        Regex::new(&format!("^(?:{name}{IS})?{SCHEME}")).expect("a constant pattern")
    });
    let is_proof = |lead: &str, value: &str| {
        let name = lead.replace(|c: char| !c.is_ascii_alphanumeric(), "");
        is_page_cursor(&name.to_ascii_lowercase())
            || !looks_like_credential(value, lead.ends_with(['"', '\'', '`']))
    };
    let shown = |whole: &str, by_name: bool| {
        let (lead, value) = whole.split_at(LEAD.find(whole).map_or(0, |lead| lead.end()));
        let bare = value.trim_end_matches(['"', '\'', '.']);
        if by_name && is_proof(lead, bare) {
            return whole.to_owned();
        }
        let masked = match bare.chars().count() {
            0..=SHORT => "****".to_owned(),
            _ => hide(bare),
        };
        format!("{lead}{masked}{}", &value[bare.len()..])
    };
    let text = without_key_bodies(text);
    let mut out = KEY.replace_all(&text, "‹$1 hidden›").into_owned();
    let tokens = PII_PATTERNS
        .iter()
        .filter(|pattern| pattern.kind == "oauth-token-field");
    for pattern in SECRET_PATTERNS.iter().chain(tokens) {
        let by_name = [
            "bearer-token",
            "generic-secret-assignment",
            "oauth-token-field",
        ]
        .contains(&pattern.kind);
        let masked = pattern
            .re
            .replace_all(&out, |found: &Captures| shown(&found[0], by_name));
        if let Cow::Owned(masked) = masked {
            out = masked;
        }
    }
    NAMED
        .replace_all(&out, |found: &Captures| shown(&found[0], true))
        .into_owned()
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
    if let Some(post_data) = entry.request_text() {
        hits.extend(scan_text(&post_data, "request-body"));
        hits.extend(scan_sensitive_fields(&post_data, "request-body"));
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
    fn secret_named_headers_are_masked_in_maps_and_har_pairs() {
        let mut map = serde_json::json!({
            "X-Goog-Api-Key": "fake-goog-key-value-1",
            "x-access-token": "fake-access-token-2",
            "Accept": "application/json",
            "Cookie": "sid=left-to-the-fixed-rule"
        });
        mask_secret_named_headers(&mut map);
        let text = map.to_string();
        assert!(!text.contains("fake-goog-key-value-1") && !text.contains("fake-access-token-2"));
        assert!(text.contains("application/json") && text.contains("left-to-the-fixed-rule"));
        let mut pairs = serde_json::json!([
            { "name": "X-Airbnb-Api-Key", "value": "fake-airbnb-key-3" },
            { "name": "Accept", "value": "*/*" }
        ]);
        mask_secret_named_headers(&mut pairs);
        assert!(!pairs.to_string().contains("fake-airbnb-key-3"), "{pairs}");
        assert_eq!(pairs[1]["value"], "*/*");
    }

    #[test]
    fn a_sign_in_key_header_is_masked_whatever_its_value_looks_like() {
        for name in [
            "Ocp-Apim-Subscription-Key",
            "Access-Key",
            "Session-Key",
            "X-Auth-Key",
            "X-Functions-Key",
            "X-JWT",
        ] {
            let mut map = serde_json::json!({ name: "plainword", "X-Partition-Key": "west" });
            mask_secret_named_headers(&mut map);
            assert!(!map.to_string().contains("plainword"), "{map}");
            assert_eq!(map["X-Partition-Key"], "west");
        }
    }

    #[test]
    fn a_session_behind_a_path_segment_is_masked() {
        for (url, masked) in [
            (
                "https://a.test/app/main.do;jsessionid=0A1B2C3D4E5F",
                "https://a.test/app/main.do;jsessionid=****",
            ),
            (
                "/main.do;jsessionid=0A1B2C3D4E5F?page=2",
                "/main.do;jsessionid=****?page=2",
            ),
            ("/a;v=1;sid=ab/b;pass=cd", "/a;v=1;sid=****/b;pass=****"),
            // Also behind a word that comes before a one-time token.
            ("/reset;jsessionid=0A1B/7", "/reset;jsessionid=****/7"),
            (
                "/login?next=%2Fmain.do%3Bjsessionid%3D0A1B",
                "/login?next=%2Fmain.do%3Bjsessionid%3D****",
            ),
        ] {
            assert_eq!(mask_url_secrets(url), masked, "{url}");
        }
        for plain in [
            "https://a.test/map;lat=1;lon=2/pins",
            "data:image/png;base64,iVBORw0KGgo=",
            "0;url=/p",
        ] {
            assert!(
                matches!(mask_url_secrets(plain), Cow::Borrowed(_)),
                "{plain}"
            );
        }
        assert_eq!(
            mask_html_urls("<a style=\"color:red;top:0\" href=\"/x;jsessionid=0A1B\">x</a>"),
            "<a style=\"color:red;top:0\" href=\"/x;jsessionid=****\">x</a>"
        );
    }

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
            &["AWSAccessKeyId", "Expires"][..],
            &["GoogleAccessId", "Expires"],
            &["OSSAccessKeyId", "Expires"],
            &["KeyName", "Expires"],
            &["Key-Pair-Id", "Expires"],
            &["Key-Pair-Id", "Policy"],
            &["sv", "se"],
            &["sv", "sp"],
            &["sv", "si", "sr"],
        ] {
            for name in ["sig", "Signature"] {
                assert!(
                    is_secret_param_among(name, &names(companions)),
                    "{name} {companions:?}"
                );
            }
        }
        // One companion alone, or a request-signing query, keeps them visible.
        for companions in [
            &["Expires"][..],
            &["sv"],
            &["sv", "si"],
            &["KeyName"],
            &["timestamp", "nonce"],
        ] {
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
                // A body is read as JSON, so the URL inside it is masked.
                "body": "{\"next\":\"https://a.test/x?token=****\"}",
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

    /// A line of a private key.
    const LETTERS: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n";

    #[test]
    fn the_body_of_a_private_key_is_hidden_and_the_text_around_it_stays() {
        let begin = "-----BEGIN PRIVATE KEY-----";
        let end = "-----END PRIVATE KEY-----";
        let block = format!("{begin}\n{}Ab0=\n{end}", LETTERS.repeat(3));
        let escaped = block.replace('\n', "\\n").replace('/', "\\/");
        let far = format!(" {}{end}", "word, ".repeat(12_000));
        let long = |size: usize| LETTERS.repeat(size / LETTERS.len());
        for (text, shown) in [
            (format!("a {block}\nb"), format!("a {begin}\nb")),
            (
                format!("{{\"private_key\":\"{escaped}\\n\",\"n\":1}}"),
                format!("{{\"private_key\":\"{begin}\\n\",\"n\":1}}"),
            ),
            (
                format!("{block}\n{block}\nb"),
                format!("{begin}\n{begin}\nb"),
            ),
            // Cut before its END line, also in the first line of letters.
            (format!("{begin}\n{LETTERS}Ab0/x"), begin.to_owned()),
            (format!("{begin}\nMIIEv"), begin.to_owned()),
            (
                format!("{begin}\n{LETTERS}status 200\nb"),
                format!("{begin}\nstatus 200\nb"),
            ),
            (
                format!("{begin}\n{LETTERS}{block}\nb"),
                format!("{begin}\n{begin}\nb"),
            ),
            // The BEGIN line alone, with words behind it.
            (format!("{begin} is in /a"), format!("{begin} is in /a")),
            (
                format!("{begin}\nGET /a answered 200"),
                format!("{begin}\nGET /a answered 200"),
            ),
            (
                format!("{begin}\n/var/www/app/config/server.pem is open"),
                format!("{begin}\n/var/www/app/config/server.pem is open"),
            ),
            // A key with a picture in it. The END line stays when it is far away.
            (
                format!("{begin}\n{}{end}\nb", long(40_000)),
                format!("{begin}\nb"),
            ),
            (
                format!("{begin}\n{}{end}\nb", long(100_000)),
                format!("{begin}\n{end}\nb"),
            ),
            // An END line this far away belongs to something else.
            (format!("{begin}{far}"), format!("{begin}{far}")),
        ] {
            assert_eq!(without_key_bodies(&text), shown);
        }
        // The letters of an encrypted key can start with a slash.
        for body in [
            format!("{LETTERS}Ab0"),
            format!("/x3K{LETTERS}Ab0"),
            format!("ab/c{LETTERS}{LETTERS}Ab0"),
            "/x3Kq".to_owned(),
        ] {
            let encrypted = format!(
                "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B\n\n{body}"
            );
            assert_eq!(redact(&encrypted), "‹private-key:----…---- (31 chars)›");
        }
        assert!(matches!(without_key_bodies("no key"), Cow::Borrowed(_)));
    }

    /// Before regex 1.13.2 the second branch won (rust-lang/regex#1400), and a mask of this
    /// shape left all but the first line of a cut encrypted key in the text.
    #[test]
    fn of_two_branches_that_start_with_the_same_fields_the_first_that_fits_hides_the_key() {
        let key = format!(
            "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B\n\nab/c{LETTERS}{LETTERS}Ab0"
        );
        let fields = r"^(?:\n(?:Proc-Type|DEK-Info): [^\n]*)*";
        let encrypted = format!(r"{fields}\nDEK-Info: [^\n]*[\nA-Za-z0-9+/=]+");
        let mask = Regex::new(&format!(r"{encrypted}|{fields}\n+[A-Za-z0-9+/=]+")).unwrap();
        assert_eq!(mask.find(&key).map(|found| found.end()), Some(key.len()));
    }

    #[test]
    fn a_secret_in_a_text_keeps_its_name_and_its_ends() {
        const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXg";
        let block = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}-----END RSA PRIVATE KEY-----",
            LETTERS.repeat(3)
        );
        let jwt = mask(JWT);
        assert!(jwt.starts_with("eyJh…"), "{jwt}");
        for (text, shown) in [
            (
                format!("In /app.js:\n{block}\nIt signs the tokens."),
                "In /app.js:\n‹RSA PRIVATE KEY hidden›\nIt signs the tokens.".to_owned(),
            ),
            (
                format!("GET /me takes {JWT} of another user"),
                format!("GET /me takes {jwt} of another user"),
            ),
            (
                format!("curl -H 'Authorization: Bearer {JWT}' http://a.test/me"),
                format!("curl -H 'Authorization: Bearer {jwt}' http://a.test/me"),
            ),
            (
                "Authorization: Bearer 0a1b2c3d4e5f60718293".to_owned(),
                "Authorization: Bearer 0a1b…8293 (20 chars)".to_owned(),
            ),
            (
                r#"{"api_key":"k9f8e7d6c5b4a39281","password": "hunter2hunter"}"#.to_owned(),
                r#"{"api_key":"k9f8…9281 (18 chars)","password": "****"}"#.to_owned(),
            ),
            (
                "Cookie: JSESSIONID=0A1B2C3D4E5F60718293; lang=ko".to_owned(),
                "Cookie: JSESSIONID=0A1B…8293 (20 chars); lang=ko".to_owned(),
            ),
            (
                "refresh_token=def502003a1b9c8d7e6f&grant=x".to_owned(),
                "refresh_token=def5…7e6f (20 chars)&grant=x".to_owned(),
            ),
            (
                "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfi".to_owned(),
                "aws_secret_access_key = wJal…xRfi (28 chars)".to_owned(),
            ),
            (
                "SECRET_KEY=0a1b2c3d4e5f60718293 and API key: 0a1b2c3d4e5f60718293".to_owned(),
                "SECRET_KEY=0a1b…8293 (20 chars) and API key: 0a1b…8293 (20 chars)".to_owned(),
            ),
            (
                "**access_token**: `0a1b2c3d4e5f60718293`".to_owned(),
                "**access_token**: `0a1b…8293 (20 chars)`".to_owned(),
            ),
            (
                "authorization: bearer 0a1b2c3d4e5f60718293".to_owned(),
                "authorization: bearer 0a1b…8293 (20 chars)".to_owned(),
            ),
            (
                "Authorization: Basic dXNlcjE6cGFzczEyMzQ1".to_owned(),
                "Authorization: Basic dXNl…MzQ1 (20 chars)".to_owned(),
            ),
            (
                "Set-Cookie: auth=0a1b2c3d4e5f6071; Path=/".to_owned(),
                "Set-Cookie: auth=****; Path=/".to_owned(),
            ),
            (
                "session: 1f0c9a52-7d1e-4b7e-9a51-0c9d5a1b2c3d".to_owned(),
                "session: 1f0c…2c3d (36 chars)".to_owned(),
            ),
            (
                "GET /items?pageToken=CAESEAoMCLmZ0roGEMDs7fYB&token=Zm9vYmFyMTIzNDU2Nzg5"
                    .to_owned(),
                "GET /items?pageToken=CAESEAoMCLmZ0roGEMDs7fYB&token=Zm9v…Nzg5 (20 chars)"
                    .to_owned(),
            ),
            (
                "token = 'AbCdEf12GhIjKl34MnOp' is sent, password: \"Summer2026\" too".to_owned(),
                "token = 'AbCd…MnOp (20 chars)' is sent, password: \"****\" too".to_owned(),
            ),
            (
                "const key = \"AKIAABCDEFGHIJKLMNOP\"; apiKey=\"P@ssw0rd!\"".to_owned(),
                "const key = \"AKIA…MNOP (20 chars)\"; apiKey=\"****\"".to_owned(),
            ),
        ] {
            assert_eq!(mask_secret_values(&text), shown);
            // A finding is masked when it is stored and again when it is shown.
            assert_eq!(mask_secret_values(&shown), shown);
        }
        // What proves something and is no credential of somebody: names, paths, calls, words.
        let proofs = [
            r#"const token = localStorage.getItem("accessToken");"#,
            "const token = window.localStorage.oauth2Session.accessToken;",
            "password: req.body.newPassword is written to the log",
            "session: not-invalidated-after-30-minutes",
            "token: RS256-to-HS256-confusion-works",
            "secret = process.env.JWT_SECRET_V2 || defaultSecret",
            "accessToken: response.data.accessToken2",
            "api_key: config.services.maps.apiKey",
            "let session = await getServerSession(authOptions)",
            "Authorization: Bearer base64EncodedAccessToken",
            "Authorization: Bearer user-supplied-token-of-step-2",
            "auth: requireAdminRole2FA(request)",
            r#"{"password": "is-stored-in-plain-text", "secret": "defaultJwtSecret"}"#,
            r#"password = "${DB_PASSWORD}" and token = "oauth2AccessTokenName""#,
            "SECRET_KEY=change-me-in-production",
            "session_id = Math.random().toString(36)",
            "sessionId=incrementing-by-1-for-each-login",
            "token=sent-over-http-and-in-the-query-on-2026-12-24",
            "auth=api/v2/internal/users/list-without-login",
            "next_page_token: CAESEAoMCLmZ0roGEMDs7fYB",
            "session: still-valid-after-the-logout",
            r#"JWT HMAC secret recovered offline: "changeme""#,
            "alg=HS256 typ=JWT iss=https://a.test claims=exp,sub",
            "GET /api/orders/1f0c9a52-7d1e-4b7e-9a51-0c9d5a1b2c3d answered 200",
            "GET /api/orders?address_id=1f0c9a52-7d1e-4b7e-9a51-0c9d5a1b2c3d answered 200",
            "refresh_token: still-valid-after-logout",
            "access_token: never-expires",
            "Bearer authentication/authorization is missing",
            "The token is accepted without a signature",
        ];
        let cut: Vec<String> = proofs
            .iter()
            .map(|proof| mask_secret_values(proof))
            .filter(|shown| !proofs.contains(&shown.as_str()))
            .collect();
        assert!(cut.is_empty(), "{cut:#?}");
    }

    #[test]
    fn an_address_without_its_secrets_is_still_an_address() {
        const TOKEN: &str = "0a1b2c3d4e5f60718293";
        for (url, shown) in [
            (
                "https://api.a.test/v1/items?pageToken=CAESEAoMCLmZ0roGEMDs7fYB&limit=5".to_owned(),
                "https://api.a.test/v1/items?pageToken=CAESEAoMCLmZ0roGEMDs7fYB&limit=5",
            ),
            (
                format!("https://a.test/cb?access_token={TOKEN}&next=1"),
                "https://a.test/cb?access_token=****&next=1",
            ),
            // No rule for addresses knows this name.
            (
                format!("https://a.test/files?access_key={TOKEN}"),
                "https://a.test/files?access_key=****",
            ),
            (
                format!("https://a.test/reset/{TOKEN}?password=hunter2"),
                "https://a.test/reset/****?password=****",
            ),
            // What was tried is no secret.
            (
                "https://a.test/v1?token=1&pin=0000&key=%3Cscript%3Ealert(1)%3C/script%3E"
                    .to_owned(),
                "https://a.test/v1?token=1&pin=0000&key=%3Cscript%3Ealert(1)%3C/script%3E",
            ),
            (
                "/session/not-invalidated-after-30-minutes".to_owned(),
                "/session/not-invalidated-after-30-minutes",
            ),
        ] {
            assert_eq!(mask_address_values(&url), shown);
            assert_eq!(mask_secret_values(shown), shown);
        }
    }

    #[test]
    fn a_private_key_is_one_find_that_shows_no_letter_of_it() {
        let begin = "-----BEGIN PRIVATE KEY-----";
        let block = format!("{begin}\n{LETTERS}-----END PRIVATE KEY-----");
        for (text, finds) in [
            (begin.to_owned(), 1),
            (format!("{begin}\n{LETTERS}MIIE"), 1),
            (block.clone(), 1),
            (format!("{block}\n{block}"), 2),
        ] {
            let found = scan_text(&text, "w");
            assert_eq!(found.len(), finds, "{text}");
            assert!(found.iter().all(|hit| hit.masked == "----…---- (27 chars)"));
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

    const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2ln";

    #[test]
    fn odata_cursors_stay_visible() {
        for name in ["$skiptoken", "$deltatoken", "skipToken", "delta_token"] {
            assert!(!is_secret_param(name), "{name}");
        }
        for name in ["skip_access_token", "delta_auth_token"] {
            assert!(is_secret_param(name), "{name}");
        }
    }

    #[test]
    fn jwt_values_are_masked_under_any_name() {
        assert!(is_jwt(JWT));
        // `alg: none` has an empty signature and is still a token.
        assert!(is_jwt("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."));
        assert_eq!(
            mask_url_secrets(&format!("https://a.test/x?t={JWT}&q=1#s={JWT}")),
            "https://a.test/x?t=****&q=1#s=****"
        );
        // Ordinary ids, versions, hashes and images stay visible.
        for plain in [
            "https://a.test/x?id=550e8400-e29b-41d4-a716-446655440000",
            "https://a.test/x?v=1.2.3",
            "https://a.test/x?h=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "https://a.test/x?ref=a.b.c",
            "https://a.test/x?img=iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk",
            // Three parts whose first is not a JSON header with `alg`.
            "https://a.test/x?t=eyJ0eXAiOiJKV1QifQ.eyJzdWIiOiIxIn0.c2ln",
        ] {
            assert!(
                matches!(mask_url_secrets(plain), Cow::Borrowed(_)),
                "{plain}"
            );
        }
    }

    #[test]
    fn urls_inside_parameter_values_are_masked_one_level_deep() {
        for (url, masked) in [
            (
                "https://a.test/login?redirect_uri=https%3A%2F%2Fb.test%2Fcb%3Faccess_token%3Dabc%26x%3D1",
                "https://a.test/login?redirect_uri=https%3A%2F%2Fb.test%2Fcb%3Faccess_token%3D****%26x%3D1",
            ),
            (
                "https://a.test/login?next=/cb?token=abc&q=1",
                "https://a.test/login?next=/cb?token=****&q=1",
            ),
            (
                "https://a.test/login?returnTo=%2Fcb%23id_token%3Dabc",
                "https://a.test/login?returnTo=%2Fcb%23id_token%3D****",
            ),
            (
                "https://a.test/go?url=https%3A%2F%2Fu%3Ap%40b.test%2F",
                "https://a.test/go?url=https%3A%2F%2F****%40b.test%2F",
            ),
            (
                "https://a.test/cb?continue=https%3A%2F%2Fb.test%2Fdone%3Fcode%3Dc1%26state%3Ds",
                "https://a.test/cb?continue=https%3A%2F%2Fb.test%2Fdone%3Fcode%3D****%26state%3Ds",
            ),
        ] {
            assert_eq!(mask_url_secrets(url), masked, "{url}");
        }
        // A URL value with nothing to hide is left as it came.
        let plain = "https://a.test/login?continue=https%3A%2F%2Fb.test%2Fx%3Fq%3D1";
        assert!(matches!(mask_url_secrets(plain), Cow::Borrowed(_)));
        // A URL two levels down is not looked into.
        let deep = "https://a.test/a?next=https%3A%2F%2Fb.test%2F%3Fnext%3Dhttps%253A%252F%252Fc.test%252F%253Fq%253D1";
        assert!(matches!(mask_url_secrets(deep), Cow::Borrowed(_)));
    }

    #[test]
    fn token_path_segments_are_masked() {
        for (url, masked) in [
            (
                "https://a.test/reset/AbCdEfGh1jKlMnOpQrStUv?lang=ko",
                "https://a.test/reset/****?lang=ko",
            ),
            (
                "https://a.test/auth/Magic/0123456789abcdefghij/confirm",
                "https://a.test/auth/Magic/****/confirm",
            ),
            ("/invite/0123456789abcdefghij", "/invite/****"),
            (
                &format!("https://a.test/users/{JWT}/profile"),
                "https://a.test/users/****/profile",
            ),
            (
                "https://a.test/email/unsubscribe/0123456789abcdefghij0",
                "https://a.test/email/unsubscribe/****",
            ),
            // Django: the uid first, the token after it.
            (
                "https://a.test/reset/MQ/c4f5ki-0123456789abcdef0123/",
                "https://a.test/reset/MQ/****/",
            ),
            (
                "https://a.test/reset-password/k3j9x2m8q7w1e5r6t4y0",
                "https://a.test/reset-password/****",
            ),
            (
                "https://a.test/account/confirm-email/k3j9x2m8q7w1e5r6t4y0",
                "https://a.test/account/confirm-email/****",
            ),
            (
                "https://a.test/activate/k3j9x2m8q7w1e5r6t4y0",
                "https://a.test/activate/****",
            ),
            (
                "https://a.test/invitations/k3j9x2m8q7w1e5r6t4y0",
                "https://a.test/invitations/****",
            ),
        ] {
            assert_eq!(mask_url_secrets(url), masked, "{url}");
        }
        for plain in [
            "https://a.test/reset/short-one",
            "https://a.test/api/0123456789abcdefghijklmnop",
            "https://a.test/token/",
            "https://a.test/verify",
            "https://a.test/static/js/main.0123456789abcdef.chunk.js",
            // A chain address is public, a slug has no digits.
            "https://a.test/token/0xdac17f958d2ee523a2206206994597c13d831ec7",
            "https://a.test/verify/how-to-verify-your-account-email",
            "https://a.test/magic/the-gathering-card-names",
            // Three segments past the word is out of reach.
            "https://a.test/reset/a/b/k3j9x2m8q7w1e5r6t4y0",
        ] {
            assert!(
                matches!(mask_url_secrets(plain), Cow::Borrowed(_)),
                "{plain}"
            );
        }
    }

    #[test]
    fn jwt_under_any_key_with_a_bearer_prefix_or_encrypted_is_masked() {
        let jwe = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..aXY.Y2lwaGVy.dGFn";
        assert!(is_jwt(jwe));
        assert!(is_jwt(&format!("Bearer {JWT}")));
        assert!(is_jwt(&format!("bearer {JWT}")));
        // Four parts, or a JWE with no ciphertext, is not a token.
        assert!(!is_jwt(&format!("{JWT}.x")));
        assert!(!is_jwt(
            "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..aXY..dGFn"
        ));
        let mut value = serde_json::json!({
            "requestHeaders": {
                "x-session-jwt": JWT,
                "authorization-ish": format!("Bearer {JWT}"),
                "x-enc": jwe,
                "accept": "*/*",
            },
            "list": [JWT],
        });
        mask_urls_in(&mut value);
        assert_eq!(
            value,
            serde_json::json!({
                "requestHeaders": {
                    "x-session-jwt": "****",
                    "authorization-ish": "****",
                    "x-enc": "****",
                    "accept": "*/*",
                },
                "list": ["****"],
            })
        );
    }

    #[test]
    fn a_long_pair_value_starting_with_a_slash_is_not_read_as_a_url() {
        let jpeg = format!("/9j/{}?token=x", "A".repeat(MAX_RELATIVE_URL));
        let mut value = serde_json::json!([{ "name": "img", "value": jpeg }]);
        mask_urls_in(&mut value);
        assert_eq!(value[0]["value"], jpeg.as_str());
    }

    #[test]
    fn pairs_mask_jwt_values_and_relative_urls() {
        let mut value = serde_json::json!([
            { "name": "t", "value": JWT },
            { "name": "next", "value": "/cb?token=abc" },
            { "name": "q", "value": "1" },
        ]);
        mask_urls_in(&mut value);
        assert_eq!(
            value,
            serde_json::json!([
                { "name": "t", "value": "****" },
                { "name": "next", "value": "/cb?token=****" },
                { "name": "q", "value": "1" },
            ])
        );
    }

    #[test]
    fn secret_field_words_are_whole_words() {
        for name in [
            "otp_code",
            "otpCode",
            "verificationCode",
            "sms_code",
            "pinNumber",
            "cardNumber",
            "card_no",
            "cvc",
            "mfa_token",
            "oneTimeCode",
            "pw",
            "userPw",
            "mb_pw",
            "userPwd",
            "user_pwd",
            "ssn",
            "cardnumber",
            "ccNumber",
            "cc_number",
        ] {
            assert!(is_secret_param_among(name, &[]), "{name}");
        }
        for name in [
            "footprint",
            "shipping",
            "countryCode",
            "code",
            "card_type",
            "promo_code",
            "opinion",
            "withCredentials",
            "pwa",
            "cc_email",
        ] {
            assert!(!is_secret_param_among(name, &[]), "{name}");
        }
    }

    #[test]
    fn form_and_json_login_bodies_keep_their_shape() {
        assert_eq!(
            mask_body_secrets("username=kim&password=hunter2&remember=1"),
            "username=kim&password=****&remember=1"
        );
        assert_eq!(
            mask_body_secrets("email=a%40b.test&otp_code=482193"),
            "email=a%40b.test&otp_code=****"
        );
        let json = r#"{"user":{"email":"a@b.test","password":"hunter2","mfa":{"code":"1","otpCode":482193}},"items":[{"accessToken":"t-1"}],"page":2}"#;
        assert_eq!(
            mask_body_secrets(json),
            r#"{"user":{"email":"a@b.test","password":"****","mfa":{"code":"****","otpCode":"****"}},"items":[{"accessToken":"****"}],"page":2}"#
        );
        // A token response.
        assert_eq!(
            mask_body_secrets(
                r#"{"access_token":"at-1","refresh_token":"rt-1","expires_in":3600,"id_token":"x"}"#
            ),
            r#"{"access_token":"****","refresh_token":"****","expires_in":3600,"id_token":"****"}"#
        );
        // Nothing to hide: the same text, not a re-serialized copy.
        let plain = "{ \"q\": \"shoes\",  \"page\": 2 }";
        assert!(matches!(mask_body_secrets(plain), Cow::Borrowed(_)));
    }

    #[test]
    fn text_bodies_get_the_url_and_jwt_rules_and_nothing_else() {
        let text = format!(
            "<a href=\"https://a.test/cb?access_token=s3cr3t\">x</a> {JWT} password: hunter2"
        );
        assert_eq!(
            mask_body_secrets(&text),
            "<a href=\"https://a.test/cb?access_token=****\">x</a> **** password: hunter2"
        );
        let multipart = "--b\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nabc\r\n--b--";
        assert!(matches!(mask_body_secrets(multipart), Cow::Borrowed(_)));
        // Base64 with `=` padding is not a form.
        let binary = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";
        assert!(matches!(mask_body_secrets(binary), Cow::Borrowed(_)));
    }

    #[test]
    fn bodies_and_frames_are_masked_by_key_in_a_tool_result() {
        let mut value = serde_json::json!({
            "requestPostData": "password=hunter2&user=kim",
            "responseBody": r#"{"token":"t-1","ok":true}"#,
            "frames": [{ "opcode": 1, "payloadData": r#"{"type":"auth","password":"p-1"}"# }],
            "content": { "text": r#"{"session":"s-1"}"# },
            "title": "password=visible-in-a-title",
        });
        mask_urls_in(&mut value);
        assert_eq!(
            value,
            serde_json::json!({
                "requestPostData": "password=****&user=kim",
                "responseBody": r#"{"token":"****","ok":true}"#,
                "frames": [{ "opcode": 1, "payloadData": r#"{"type":"auth","password":"****"}"# }],
                "content": { "text": r#"{"session":"****"}"# },
                "title": "password=visible-in-a-title",
            })
        );
    }

    #[test]
    fn json_that_does_not_parse_still_masks_quoted_secret_keys() {
        // A frame cut at 1KB, SSE lines and state inlined in HTML.
        let cut = r#"{"type":"auth","password":"hunter2","note":"aaaa"#;
        assert_eq!(
            mask_body_secrets(cut),
            r#"{"type":"auth","password":"****","note":"aaaa"#
        );
        let cut_inside = r#"{"user":"kim","password":"hunt"#;
        assert_eq!(
            mask_body_secrets(cut_inside),
            r#"{"user":"kim","password":"****""#
        );
        let sse = "data: {\"access_token\": \"at-1\", \"n\": 1}\n\ndata: {\"pin\": 1234}\n";
        assert_eq!(
            mask_body_secrets(sse),
            "data: {\"access_token\": \"****\", \"n\": 1}\n\ndata: {\"pin\": \"****\"}\n"
        );
        let html = r#"<script id="__NEXT_DATA__">{"props":{"accessToken":"at-2","max_tokens":5}}</script>"#;
        assert_eq!(
            mask_body_secrets(html),
            r#"<script id="__NEXT_DATA__">{"props":{"accessToken":"****","max_tokens":5}}</script>"#
        );
    }

    #[test]
    fn form_body_with_a_line_ending_is_still_a_form() {
        assert_eq!(
            mask_body_secrets("api_key=k-1&page=2\n"),
            "api_key=****&page=2\n"
        );
        assert_eq!(
            mask_body_secrets(" user=kim&password=p-1\r\n"),
            " user=kim&password=****\r\n"
        );
        let plain = "page=2&sort=new\r\n";
        assert!(matches!(mask_body_secrets(plain), Cow::Borrowed(_)));
    }

    #[test]
    fn html_fields_relative_links_and_script_values_are_masked() {
        let html = concat!(
            "<meta name='csrf-token' content='c-1'><meta name='viewport' content='w'>",
            "<a href='/welcome?token=t-1&amp;page=1'>Open</a>",
            "<form action=\"/login?state=x&amp;access_token=t-1\">",
            "<input type='hidden' name='csrf_token' value='c-1'>",
            "<input type=password value=p-1><input name=q value=shoes></form>",
            "<script>send({password: 'p-1', note: 'n'}, {body: 'user=kit&password=p-1'});</script>",
        );
        assert_eq!(
            mask_body_secrets(html),
            concat!(
                "<meta name='csrf-token' content='****'><meta name='viewport' content='w'>",
                "<a href='/welcome?token=****&amp;page=1'>Open</a>",
                "<form action=\"/login?state=x&amp;access_token=****\">",
                "<input type='hidden' name='csrf_token' value='****'>",
                "<input type=password value=****><input name=q value=shoes></form>",
                "<script>send({password: '****', note: 'n'}, {body: 'user=kit&password=****'});</script>",
            )
        );
        let plain = "<a href='/items?page=2&amp;sort=new'>Next</a><script>go({note: 'n'})</script>";
        assert!(matches!(mask_body_secrets(plain), Cow::Borrowed(_)));
    }

    #[test]
    fn script_keys_and_wording_stay_visible_and_secrets_do_not() {
        let bundle = concat!(
            "cols=[{title:'Name',dataIndex:'name',key:'name'}];keys={key:\"Enter\"};",
            "h(Row,{key:\"item-1\"});t={forgotPassword:'Forgot your password?',",
            "sessionExpired:'Your session expired.'};",
        );
        assert!(matches!(mask_body_secrets(bundle), Cow::Borrowed(_)));
        assert_eq!(
            mask_body_secrets("const cfg = {apiKey:'sk_live_abc123',password:'hunter2'};"),
            "const cfg = {apiKey:'****',password:'****'};"
        );
    }

    #[test]
    fn absolute_urls_in_attributes_are_read_with_html_separators() {
        assert_eq!(
            mask_body_secrets("<a href=\"https://idp.test/cb?state=s&amp;code=abc\">Back</a>"),
            "<a href=\"https://idp.test/cb?state=s&amp;code=****\">Back</a>"
        );
        let long = format!(
            "<a href='/cb?state=s&amp;code=abc&amp;x={}'>",
            "y".repeat(9_000)
        );
        assert!(matches!(mask_body_secrets(&long), Cow::Borrowed(_)));
    }

    #[test]
    fn xssi_jsonp_and_json_lines_are_unwrapped() {
        assert_eq!(
            mask_body_secrets(")]}',\n{\"token\":\"t-1\",\"q\":1}"),
            ")]}',\n{\"token\":\"****\",\"q\":1}"
        );
        assert_eq!(
            mask_body_secrets("for(;;);{\"session\":{\"id\":\"s-1\"}}"),
            "for(;;);{\"session\":{\"id\":\"****\"}}"
        );
        assert_eq!(
            mask_body_secrets("cb_1({\"password\":\"p-1\",\"ok\":true});"),
            "cb_1({\"password\":\"****\",\"ok\":true});"
        );
        assert_eq!(
            mask_body_secrets("{\"a\":1}\r\n{\"token\":\"t-1\"}\r\n"),
            "{\"a\":1}\r\n{\"token\":\"****\"}\r\n"
        );
        assert_eq!(
            mask_body_secrets("\u{feff}{\"password\":\"p\"}"),
            "\u{feff}{\"password\":\"****\"}"
        );
        // Nothing to hide: the same text back.
        let plain = ")]}'\n{\"q\":1}";
        assert!(matches!(mask_body_secrets(plain), Cow::Borrowed(_)));
    }

    #[test]
    fn json_is_read_in_the_shapes_that_are_masked() {
        use serde_json::json;
        for (body, values) in [
            ("\u{feff})]}',\n{\"a\":1}", Some(vec![json!({ "a": 1 })])),
            (" cb({\"a\":1});\n", Some(vec![json!({ "a": 1 })])),
            (
                "{\"a\":1}\n\n[2]\n",
                Some(vec![json!({ "a": 1 }), json!([2])]),
            ),
            ("{\"a\":1}\nnot json", None),
            ("404", None),
        ] {
            assert_eq!(json_values(body), values, "{body}");
        }
    }

    #[test]
    fn multipart_masks_secret_parts_and_keeps_headers_and_files() {
        let body = "------b1\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nkim\r\n------b1\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n------b1\r\nContent-Disposition: form-data; name=\"token\"; filename=\"token.txt\"\r\nContent-Type: text/plain\r\n\r\nfile body\r\n------b1--\r\n";
        assert_eq!(
            mask_body_secrets(body),
            "------b1\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nkim\r\n------b1\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n****\r\n------b1\r\nContent-Disposition: form-data; name=\"token\"; filename=\"token.txt\"\r\nContent-Type: text/plain\r\n\r\nfile body\r\n------b1--\r\n"
        );
    }

    #[test]
    fn secret_containers_pairs_numbers_and_cookies_in_json_bodies() {
        let mut value = serde_json::json!({
            "tokens": ["t-1", "t-2"],
            "token": { "value": "t-3", "expires": 3600 },
            "card": { "number": "4111111111111111", "brand": "visa" },
            "fields": [
                { "key": "password", "value": "p-1" },
                { "key": "sort_order", "value": "asc" },
                { "field": "pin", "value": 1234 },
            ],
            "headers": { "cookie": "sid=s-1", "Set-Cookie": ["a=1"] },
            "cookies": [{ "name": "sid", "value": "s-2" }],
            "usage": { "max_tokens": 1024, "prompt_tokens": 12, "session_count": 3 },
            "error": { "code": 404, "state": "missing" },
            "key": "k-1",
        });
        mask_body_fields(&mut value);
        assert_eq!(
            value,
            serde_json::json!({
                "tokens": ["****", "****"],
                "token": { "value": "****", "expires": 3600 },
                "card": { "number": "****", "brand": "visa" },
                "fields": [
                    { "key": "password", "value": "****" },
                    { "key": "sort_order", "value": "asc" },
                    { "field": "pin", "value": "****" },
                ],
                "headers": { "cookie": "****", "Set-Cookie": "****" },
                "cookies": "****",
                "usage": { "max_tokens": 1024, "prompt_tokens": 12, "session_count": 3 },
                "error": { "code": 404, "state": "missing" },
                "key": "****",
            })
        );
    }

    fn b64(text: &str) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(text)
    }

    #[test]
    fn xml_masks_secret_elements_and_attributes() {
        let soap = r#"<?xml version="1.0"?><soap:Envelope><soap:Header><wsse:Security><wsse:UsernameToken><wsse:Username>kim</wsse:Username><wsse:Password Type="PasswordText">hunter2 pass</wsse:Password></wsse:UsernameToken></wsse:Security></soap:Header><soap:Body><GetUser><id>7</id></GetUser></soap:Body></soap:Envelope>"#;
        let masked = mask_body_secrets(soap);
        assert!(!masked.contains("hunter2"), "{masked}");
        assert!(masked.contains(r#"<wsse:Password Type="PasswordText">****</wsse:Password>"#));
        assert!(masked.contains("<wsse:Username>kim</wsse:Username>"));
        assert!(masked.contains("<id>7</id>"));

        let sts = "<Credentials><AccessKeyId>AKIDEXAMPLE</AccessKeyId><SecretAccessKey>s3cr3t/key</SecretAccessKey><SessionToken><![CDATA[made-up-session]]></SessionToken><Expiration>2026-12-19</Expiration></Credentials>";
        assert_eq!(
            mask_body_secrets(sts),
            "<Credentials><AccessKeyId>AKIDEXAMPLE</AccessKeyId><SecretAccessKey>****</SecretAccessKey><SessionToken>****</SessionToken><Expiration>2026-12-19</Expiration></Credentials>"
        );

        let attrs = r#"<config><auth user="kim" api_key="made-up-key" retries="3"/><entry key="password" value="p@ss"/><entry key="theme" value="dark"/></config>"#;
        assert_eq!(
            mask_body_secrets(attrs),
            r#"<config><auth user="kim" api_key="****" retries="3"/><entry key="password" value="****"/><entry key="theme" value="dark"/></config>"#
        );
        // Every XML value is text, so digits under a secret name go as the
        // JSON string `"482913"` does.
        let digits = r#"<otp><token>482913</token><pin>1234</pin><retries>3</retries><auth code="9" session="42"/></otp>"#;
        assert_eq!(
            mask_body_secrets(digits),
            r#"<otp><token>****</token><pin>****</pin><retries>3</retries><auth code="9" session="****"/></otp>"#
        );
        // A SOAP body without a declaration, cut off before its end.
        let cut = "<soap:Envelope><soap:Body><Login><user>kim</user><password>hunter2</password><remember>tr";
        let masked = mask_body_secrets(cut);
        assert!(!masked.contains("hunter2"), "{masked}");
        assert!(masked.contains("<user>kim</user>"), "{masked}");
    }

    #[test]
    fn namespace_declarations_and_html_fragments_stay_readable() {
        let soap = r#"<soap:Envelope xmlns:soap="http://schemas.test/soap" xmlns:auth="http://schemas.test/auth" xmlns:session="urn:session"><soap:Body><auth:Ping/></soap:Body></soap:Envelope>"#;
        assert!(matches!(mask_body_secrets(soap), Cow::Borrowed(_)));
        let form = r#"<form><input name="password" value=""><li key="a">x</li></form>"#;
        assert!(matches!(mask_body_secrets(form), Cow::Borrowed(_)));
    }

    /// XML bodies built to make masking slow, by shape, with about `n` openers:
    /// every `<![CDATA[` left open (the leaf pattern rescanned to the end), and
    /// many openers sharing one `]]>` with a long run of spaces after the closing
    /// name or before the `]]>` (each opener re-read the run).
    fn hostile_xml_bodies(n: usize) -> [(&'static str, String); 3] {
        let openers = "<a><![CDATA[".repeat(n);
        let spaces = " ".repeat(13 * n);
        [
            (
                "unclosed",
                format!(
                    "<r>{}<password>hunter2</password></r>",
                    "<a><![CDATA[<b>x</b>".repeat(n)
                ),
            ),
            (
                "spaces after the closer",
                format!("{openers}]]></a{spaces}"),
            ),
            (
                "spaces before the closer",
                format!("{openers}{spaces}]]></a>"),
            ),
        ]
    }

    /// The processor time this thread has used. A wall clock also counts the time in which
    /// other threads and programs had the processor.
    fn thread_time() -> std::time::Duration {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: the call only writes the time into `now`.
        let failed = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut now) };
        assert_eq!(failed, 0);
        std::time::Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
    }

    fn time_to_mask(body: &str) -> std::time::Duration {
        let started = thread_time();
        let masked = mask_body_secrets(body);
        let took = thread_time() - started;
        assert!(!masked.contains("hunter2"));
        took
    }

    #[test]
    fn hostile_xml_bodies_are_masked_in_linear_time() {
        let masked = mask_body_secrets(&hostile_xml_bodies(1_000)[0].1).into_owned();
        assert!(masked.ends_with("<password>****</password></r>"));

        // A body 16 times as long takes 16 times as long, and 256 times when the time is
        // quadratic. The limit lies between: a busy processor, or a slower core for one of
        // the two, does not reach it. The second pair ends at 1.7 MB for the first shape
        // and 80,000 openers and 1 MB of spaces for the others. Before the fixes that took
        // minutes, so the short pair is first.
        const TIMES: usize = 16;
        for n in [500, 5_000] {
            let (small, large) = (hostile_xml_bodies(n), hostile_xml_bodies(n * TIMES));
            for ((shape, small), (_, large)) in small.iter().zip(&large) {
                let best = |body: &str| (0..3).map(|_| time_to_mask(body)).min().unwrap();
                let (once, more) = (best(small), best(large));
                assert!(
                    more < once * TIMES as u32 * 4,
                    "{shape}: {once:?} at {n}, {more:?} at {TIMES} times that"
                );
            }
        }
    }

    #[test]
    fn ordinary_xml_stays_readable() {
        let rss = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Release notes</title><link>https://blog.test/</link><item><title>Session tips</title><guid isPermaLink="false">post-42</guid><description><![CDATA[<p>How to keep a session</p>]]></description><pubDate>Fri, 18 Dec 2026 10:00:00 GMT</pubDate></item></channel></rss>"#;
        assert!(matches!(mask_body_secrets(rss), Cow::Borrowed(_)));
        let sitemap = r#"<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://shop.test/a</loc><lastmod>2026-12-01</lastmod><changefreq>daily</changefreq><priority>0.8</priority></url></urlset>"#;
        assert!(matches!(mask_body_secrets(sitemap), Cow::Borrowed(_)));
        let svg = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><title>Key</title><path id="pin" d="M12 2a10 10 0 1 0 0 20" fill="#000"/><animate attributeName="opacity" keyTimes="0;1" values="0;1"/></svg>"##;
        assert!(matches!(mask_body_secrets(svg), Cow::Borrowed(_)));
        let plist = "<plist><dict><key>CFBundleName</key><string>Demo</string></dict></plist>";
        assert!(matches!(mask_body_secrets(plist), Cow::Borrowed(_)));
        // S3 errors carry a `Code` that is not an OAuth code.
        let error = "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";
        assert!(matches!(mask_body_secrets(error), Cow::Borrowed(_)));
    }

    #[test]
    fn graphql_masks_secret_arguments_in_the_query_and_the_variables() {
        let envelope = r#"{"operationName":"Login","query":"mutation Login($remember: Boolean) { login(email: \"kim@shop.test\", password: \"hunter2 pass\", remember: $remember) { token } }","variables":{"remember":true,"otp":"123456"}}"#;
        let masked = mask_body_secrets(envelope);
        assert!(!masked.contains("hunter2"), "{masked}");
        assert!(!masked.contains("123456"), "{masked}");
        assert!(masked.contains(r#"password: \"****\""#), "{masked}");
        assert!(masked.contains("kim@shop.test"), "{masked}");
        assert!(masked.contains("{ token }"), "{masked}");

        let raw =
            "mutation { verify(input: {phone: \"010\", pin: 4321, smsCode: \"998877\"}) { ok } }";
        assert_eq!(
            mask_body_secrets(raw),
            "mutation { verify(input: {phone: \"010\", pin: \"****\", smsCode: \"****\"}) { ok } }"
        );

        let batch = r#"[{"query":"query { me { id } }"},{"query":"mutation { reset(token: \"t0k3n\") { ok } }"}]"#;
        assert!(!mask_body_secrets(batch).contains("t0k3n"));
    }

    #[test]
    fn graphql_without_secret_arguments_stays_readable() {
        let envelope = r#"{"query":"query Products($first: Int = 10) { products(first: $first, after: \"cursor1\", key: \"home.title\") { edges { node { id name } } } }","variables":{"first":10}}"#;
        assert!(matches!(mask_body_secrets(envelope), Cow::Borrowed(_)));
        let raw = "{ product(id: \"42\") { title price } }";
        assert!(matches!(mask_body_secrets(raw), Cow::Borrowed(_)));
        // A search box query is not a GraphQL document.
        let search = r#"{"query":"password manager","page":1}"#;
        assert!(matches!(mask_body_secrets(search), Cow::Borrowed(_)));
    }

    #[test]
    fn base64_of_text_holding_a_secret_is_masked_whole() {
        let json = b64(r#"{"user":"kim","password":"hunter2"}"#);
        assert_eq!(mask_body_secrets(&json), "****");
        let form = b64("user=kim&access_token=made-up-token");
        assert_eq!(mask_body_secrets(&form), "****");
        let jwt = b64("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl");
        assert_eq!(mask_body_secrets(&jwt), "****");
        // Wrapped at 76 columns, as MIME writes it.
        let long = b64(&format!(r#"{{"note":"{}","secret":"x"}}"#, "a".repeat(200)));
        let wrapped: Vec<String> = long
            .as_bytes()
            .chunks(76)
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .collect();
        assert_eq!(mask_body_secrets(&wrapped.join("\r\n")), "****");

        let value = format!(
            r#"{{"state":"{}","page":2}}"#,
            b64(r#"{"sessionId":"s-1"}"#)
        );
        assert_eq!(mask_body_secrets(&value), r#"{"state":"****","page":2}"#);
        let plain = b64(r#"{"theme":"dark","lang":"ko"}"#);
        let listed = format!(
            r#"{{"items":["{}","{plain}"]}}"#,
            b64(r#"{"password":"hunter2"}"#)
        );
        let masked = mask_body_secrets(&listed);
        assert!(masked.starts_with(r#"{"items":["****",""#), "{masked}");
        assert!(masked.contains(&plain), "{masked}");
    }

    #[test]
    fn a_binary_answer_is_judged_by_its_bytes_and_not_by_its_transport() {
        use base64::Engine as _;
        // The engine has undone the encoding of the transport.
        let gzip = Some(("Content-Encoding", "gzip"));
        let grpc = Some(("content-type", "application/grpc-web+proto"));
        for (bytes, header, shown) in [
            (&b"\x08\x96\x01\x12\x03abc\xff"[..], gzip, true),
            (b"\xff{\"password\":\"s3cr3t\"}", gzip, false),
            (b"\x1f\x8b\x08\0\xff", None, false),
            (b"\0\0\0\0\x02\x08\x96", grpc, true),
            (b"\x01\0\0\0\x02\x08\x96", grpc, false),
            (b"\x01\0\0\0\x02\x08\x96", None, true),
            (b"\0asm\x01\0\0\0\xff{\"password\":\"s3cr3t\"}", None, true),
            // zlib, and a message that starts with an `x` as well.
            (b"\x78\x9c\xab\xff", None, false),
            (b"\x78\x01\xab\xff", None, false),
            (b"\x78\x05\x01\xff", None, true),
        ] {
            let body = base64::engine::general_purpose::STANDARD.encode(bytes);
            let headers = header.map(|(name, value)| (name.to_owned(), value.to_owned()));
            let entry = StoredRequest {
                response_body: Some(body.clone()),
                response_body_base64: Some(true),
                response_headers: Some(headers.into_iter().collect()),
                ..StoredRequest::default()
            };
            let seen = masked_response_body(&entry).unwrap();
            assert_eq!(seen, if shown { &body } else { "****" }, "{header:?}");
        }
        assert_eq!(masked_response_body(&StoredRequest::default()), None);
    }

    #[test]
    fn what_is_marked_as_base64_and_does_not_decode_is_hidden() {
        let secret = b64(r#"{"password":"s3cr3t"}"#);
        let wrapped = format!("{}\r\n{}", &secret[..8], &secret[8..]);
        let plain = b64(r#"{"theme":"dark"}"#);
        for (body, shown) in [
            (secret.as_str(), false),
            (wrapped.as_str(), false),
            (r#"{"password":"s3cr3t"}"#, false),
            ("the password is s3cr3t", false),
            (plain.as_str(), true),
            // A copy that was cut inside of three bytes.
            (&plain[..plain.len() - 3], true),
            ("", true),
        ] {
            let seen = mask_binary_body(body);
            assert_eq!(seen, if shown { body } else { "****" });
        }
    }

    #[test]
    fn a_body_in_utf_16_is_judged_by_its_text() {
        use base64::Engine as _;
        for (text, shown) in [
            (r#"{"password":"s3cr3t"}"#, false),
            (r#"{"theme":"dark"}"#, true),
        ] {
            let units = || std::iter::once('\u{feff}').chain(text.chars());
            let units = || units().map(|letter| u16::try_from(u32::from(letter)).unwrap());
            let little: Vec<u8> = units().flat_map(u16::to_le_bytes).collect();
            let big: Vec<u8> = units().flat_map(u16::to_be_bytes).collect();
            for bytes in [little, big] {
                let body = base64::engine::general_purpose::STANDARD.encode(bytes);
                let seen = mask_binary_body(&body);
                assert_eq!(seen, if shown { &body } else { "****" });
            }
        }
    }

    /// The type says that the body is base64, and the store keeps an answer of a type that is no
    /// text as base64 once more.
    #[test]
    fn a_grpc_web_text_body_is_judged_by_the_message_in_it() {
        use base64::Engine as _;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let kind = "application/grpc-web-text+proto".to_owned();
        let headers: Headers = [("Content-Type".to_owned(), kind)].into();
        let note = b"\0\0\0\0\x07\x0a\x05hello";
        let secret = b"\0\0\0\0\x18\x0a\x15{\"password\":\"s3cr3t\"}\xff";
        let pieces = |second: &[u8]| format!("{}{}", encode(note), encode(second));
        for (text, shown) in [
            (encode(note), true),
            (pieces(note), true),
            (encode(secret), false),
            (pieces(secret), false),
            // Its first byte says that it is compressed.
            (encode(b"\x01\0\0\0\x02\x08\x96"), false),
            ("no base64 at all!".to_owned(), false),
        ] {
            let sent = StoredRequest {
                request_post_data: Some(text.clone()),
                request_headers: Some(headers.clone()),
                ..StoredRequest::default()
            };
            let seen = masked_request_body(&sent).unwrap();
            assert_eq!(seen, if shown { &text } else { "****" });
            let kept = encode(text.as_bytes());
            let answered = StoredRequest {
                response_body: Some(kept.clone()),
                response_body_base64: Some(true),
                response_headers: Some(headers.clone()),
                ..StoredRequest::default()
            };
            let seen = masked_response_body(&answered).unwrap();
            assert_eq!(seen, if shown { &kept } else { "****" }, "{text}");
        }
    }

    #[test]
    fn base64_without_a_secret_and_binary_base64_stay_readable() {
        let plain = b64(r#"{"theme":"dark","lang":"ko"}"#);
        assert!(matches!(mask_body_secrets(&plain), Cow::Borrowed(_)));
        // A PNG and a WOFF2 font decode to bytes that are not text.
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend((0..=255u8).cycle().take(6_000));
        let png = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(&png)
        };
        assert!(png.len() > 4_096);
        assert!(matches!(mask_body_secrets(&png), Cow::Borrowed(_)));
        let font = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .encode(b"wOF2\x00\x01\x00\x00\x00\x00\x10\x00password")
        };
        assert!(matches!(mask_body_secrets(&font), Cow::Borrowed(_)));
        let image = format!(r#"{{"avatar":"{png}","id":"123e4567-e89b-12d3-a456-426614174000"}}"#);
        assert!(matches!(mask_body_secrets(&image), Cow::Borrowed(_)));
        // A data URI is not bare base64.
        let uri = format!(r#"{{"icon":"data:image/png;base64,{png}"}}"#);
        assert!(matches!(mask_body_secrets(&uri), Cow::Borrowed(_)));
    }
}
