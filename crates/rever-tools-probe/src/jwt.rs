//! `jwt_probe` — offline analysis of a JWT the browser captured (an
//! `Authorization: Bearer` token, a cookie value or a token in the body).
//!
//! Pure analysis: it decodes the header and payload without verifying, flags
//! weaknesses, and tries a tiny built-in secret wordlist against HS* signatures
//! with an OFFLINE HMAC check. It sends NOTHING — no network, no forged-and-sent
//! token — so it needs no loopback / lab fence (there is no traffic to gate).
//!
//! JWT testing methodology adapted from Claude-BugHunter (CC-BY-4.0),
//! github.com/elementalsouls/Claude-BugHunter — our own Rust, their checklist of
//! techniques (alg:none, HS/RS confusion, kid/jku/x5u/jwk header injection, weak
//! HMAC secret, expiry handling, sensitive claims).

use std::sync::{LazyLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use regex::Regex;
use rever_analysis::token_decode::decode_token;
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{build_request_spec, restore_marker};
use serde_json::{Value, json};
use sha2::{Sha256, Sha384, Sha512};

use crate::args::{text, validate};
use crate::{pretty, schema};

/// A token whose `exp` is more than this far from its `iat` (or from now, when
/// there is no `iat`) is flagged as long-lived: a stolen one stays usable for
/// weeks, so the blast radius of any leak is large.
const LONG_LIVED_SECS: i64 = 7 * 24 * 3600;

/// A tiny, in-code secret list for the OFFLINE HMAC check. This is NOT a
/// brute-force campaign: just the handful of secrets and framework defaults a
/// careless app ships with, so a hit is a real finding, not noise. No large
/// lists, no network, no file reads.
const SECRETS: &[&str] = &[
    "secret",
    "secretkey",
    "secret_key",
    "secretOrPrivateKey",
    "SECRET_KEY",
    "password",
    "passw0rd",
    "changeme",
    "change_me",
    "admin",
    "administrator",
    "root",
    "test",
    "testing",
    "default",
    "example",
    "demo",
    "key",
    "private",
    "privatekey",
    "jwt",
    "jwtsecret",
    "jwt_secret",
    "jwtSecret",
    "token",
    "mysecret",
    "my_secret",
    "mysecretkey",
    "supersecret",
    "super_secret",
    "s3cr3t",
    "s3cret",
    "shhhh",
    "shh",
    "signature",
    "signingkey",
    "signing_key",
    "qwerty",
    "123456",
    "12345678",
    "password123",
    "letmein",
    "welcome",
    "hello",
    "keyboard cat",
    "your-256-bit-secret",
    "your_jwt_secret",
    "your-secret-key",
    "CHANGE_THIS",
    "null",
];

/// Claim names that should never travel inside a token a client can read.
const SENSITIVE_CLAIMS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "privatekey",
    "client_secret",
    "ssn",
    "credit_card",
    "card_number",
    "cvv",
    "pin",
];

/// A JWT in free text: `eyJ...` (base64url of `{"`) then two more base64url
/// segments. The signature segment may be empty (`alg:none`).
static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"eyJ[0-9A-Za-z_-]{2,}\.[0-9A-Za-z_-]{2,}\.[0-9A-Za-z_-]*").expect("valid")
});

/// `Date.now()` in milliseconds.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Decode a base64url (or base64) segment to raw bytes; `None` when it is not
/// valid base64url. Unlike the text decoder, this keeps the exact signature
/// bytes an HMAC check needs.
fn b64url_bytes(segment: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(segment.trim_end_matches('=')).ok()
}

fn is_none_alg(alg: &str) -> bool {
    alg.is_empty() || alg.eq_ignore_ascii_case("none")
}

fn is_hmac_alg(alg: &str) -> bool {
    matches!(alg, "HS256" | "HS384" | "HS512")
}

/// Verify an HS* signature over `signing_input` with `secret`, in constant time.
fn hmac_verify(alg: &str, signing_input: &[u8], signature: &[u8], secret: &[u8]) -> bool {
    fn check<M: Mac>(mut mac: M, signing_input: &[u8], signature: &[u8]) -> bool {
        mac.update(signing_input);
        mac.verify_slice(signature).is_ok()
    }
    let Ok(s256) = Hmac::<Sha256>::new_from_slice(secret) else {
        return false;
    };
    match alg {
        "HS256" => check(s256, signing_input, signature),
        "HS384" => {
            Hmac::<Sha384>::new_from_slice(secret).is_ok_and(|m| check(m, signing_input, signature))
        }
        "HS512" => {
            Hmac::<Sha512>::new_from_slice(secret).is_ok_and(|m| check(m, signing_input, signature))
        }
        _ => false,
    }
}

/// Try the built-in wordlist against an HS* token's signature, offline. Returns
/// the recovered secret, or `None` when none verifies.
fn crack_hmac(raw: &str, alg: &str) -> Option<&'static str> {
    if !is_hmac_alg(alg) {
        return None;
    }
    let [header, payload, signature] = *raw.split('.').collect::<Vec<_>>().as_slice() else {
        return None;
    };
    let signing_input = format!("{header}.{payload}");
    let signature = b64url_bytes(signature)?;
    SECRETS
        .iter()
        .copied()
        .find(|secret| hmac_verify(alg, signing_input.as_bytes(), &signature, secret.as_bytes()))
}

/// One weakness found in a token.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Issue {
    /// Stable id, also the dedupe key within a token and the finding tag.
    id: &'static str,
    severity: &'static str,
    /// finding_add category: `auth`, `vuln` or `secret`.
    category: &'static str,
    /// `true` when the risk is a candidate to verify by forging + sending;
    /// `false` when it is already proven offline (a recovered secret).
    candidate: bool,
    title: String,
    detail: String,
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

/// A short, non-reversible tag for a token, for the dedupe key and the summary.
fn token_fingerprint(raw: &str) -> String {
    let head: String = raw.chars().take(12).collect();
    let tail: String = raw
        .chars()
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

/// A claim value as a one-line string for the summary.
fn claim_str(payload: &Value, key: &str) -> Option<String> {
    payload.get(key).map(|v| match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    })
}

/// The lifetime of the token in seconds: `exp - iat` when both are present, else
/// `exp - now`. `None` when there is no numeric `exp`.
fn lifetime_secs(payload: &Value, now_s: i64) -> Option<i64> {
    let exp = payload.get("exp").and_then(Value::as_i64)?;
    let base = payload.get("iat").and_then(Value::as_i64).unwrap_or(now_s);
    Some(exp - base)
}

/// Analyze one decoded JWT and return the weaknesses it carries. `now_ms` is the
/// clock (injected so the expiry logic is testable).
fn analyze_token(raw: &str, now_ms: u64) -> (Value, Vec<Issue>) {
    let decoded = decode_token(raw, now_ms);
    if decoded["type"] != "jwt" {
        let summary = json!({
            "fingerprint": token_fingerprint(raw),
            "note": "not a decodable JWT (3 base64url segments with a JSON header+payload); skipped",
        });
        return (summary, Vec::new());
    }
    let header = &decoded["header"];
    let payload = &decoded["payload"];
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    let now_s = (now_ms / 1000) as i64;
    let mut issues = Vec::new();

    if is_none_alg(alg) {
        issues.push(Issue {
            id: "jwt_alg_none",
            severity: "critical",
            category: "vuln",
            candidate: true,
            title: format!("JWT accepts alg \"{}\" (signature stripping)", if alg.is_empty() { "<empty>" } else { alg }),
            detail: "The token's own `alg` header selects the verifier. A verifier that honours \"none\" accepts an unsigned token: set header {\"alg\":\"none\"}, edit the payload (e.g. role:\"admin\" or another user's id), drop the signature but KEEP the trailing dot (header.payload.), and replay. Try case variants None/NONE/nOnE. Candidate: forge offline, then send once to confirm the server honours it."
                .to_owned(),
        });
    } else if is_hmac_alg(alg) {
        issues.push(Issue {
            id: "jwt_alg_confusion",
            severity: "medium",
            category: "vuln",
            candidate: true,
            title: format!("JWT is HMAC ({alg}): test RS/HS key confusion"),
            detail: "This token is symmetric (HMAC). If the app's real tokens are RS256/ES256 and the verifier still accepts HS256, an attacker re-signs an edited payload with HS256 using the server's PUBLIC key as the HMAC secret (the public key is, by definition, public). Do NOT auto-exploit: report the risk and the test — obtain the RSA public key (jwks.json / bundle), re-sign an edited payload HS256 with it, send once."
                .to_owned(),
        });
    }

    if let Some(secret) = crack_hmac(raw, alg) {
        issues.push(Issue {
            id: "jwt_weak_secret",
            severity: "critical",
            category: "secret",
            candidate: false,
            title: format!("JWT HMAC secret recovered offline: \"{secret}\""),
            detail: format!(
                "The {alg} signature verifies against the built-in weak-secret list with secret \"{secret}\". This is proven offline (no request sent). With the secret, an attacker forges ANY token: edit the payload (role/id), re-sign {alg} with \"{secret}\". Rotate the secret to a long random value immediately."
            ),
        });
    }

    if let Some(kid) = header.get("kid").and_then(Value::as_str) {
        let traversal =
            kid.contains("../") || kid.contains("..\\") || kid.contains('/') || kid.contains('\\');
        let lower = kid.to_ascii_lowercase();
        let injection = kid.contains('\'')
            || kid.contains("--")
            || kid.contains(';')
            || lower.contains("union")
            || lower.contains("select");
        if traversal || injection {
            issues.push(Issue {
                id: "jwt_kid_injection",
                severity: "high",
                category: "vuln",
                candidate: true,
                title: format!("JWT `kid` looks attacker-controllable: \"{kid}\""),
                detail: "`kid` names the key the verifier loads. A path (../../dev/null) can traverse to a known-content file (empty → sign HS256 with an empty secret), and quote/`--`/`union` hints suggest the lookup hits a DB or shell (SQLi / command injection) or a URL (SSRF). Candidate: craft the kid, sign accordingly, send once."
                    .to_owned(),
            });
        }
    }

    for key in ["jku", "x5u"] {
        if let Some(url) = header.get(key).and_then(Value::as_str) {
            issues.push(Issue {
                id: if key == "jku" { "jwt_jku_injection" } else { "jwt_x5u_injection" },
                severity: "high",
                category: "vuln",
                candidate: true,
                title: format!("JWT header `{key}` points the verifier at a key URL: {url}"),
                detail: format!(
                    "`{key}` tells the verifier where to fetch the signing key. If it is not strictly allowlisted to the app's own origin, host a JWKS you control, set `{key}` to it, and sign an edited payload with your matching key. Candidate: confirm the origin is off-site and that the verifier fetches it."
                ),
            });
        }
    }

    if header.get("jwk").is_some() {
        issues.push(Issue {
            id: "jwt_jwk_embedded",
            severity: "high",
            category: "vuln",
            candidate: true,
            title: "JWT header embeds a `jwk` public key".to_owned(),
            detail: "A verifier that trusts a `jwk` embedded in the header lets an attacker generate their own RSA keypair, embed the public key, and sign with the private key. Candidate: embed your key, sign an edited payload, send once."
                .to_owned(),
        });
    }

    if payload.get("exp").and_then(Value::as_i64).is_none() {
        issues.push(Issue {
            id: "jwt_exp_missing",
            severity: "medium",
            category: "auth",
            candidate: true,
            title: "JWT has no numeric `exp` claim".to_owned(),
            detail: "Without an expiry, a captured or leaked token is valid forever unless the server tracks revocation. Many validators skip the expiry check when `exp` is absent. Confirm the server does not accept an indefinitely old token."
                .to_owned(),
        });
    } else if let Some(ttl) = lifetime_secs(payload, now_s)
        && ttl > LONG_LIVED_SECS
    {
        issues.push(Issue {
            id: "jwt_exp_long_lived",
            severity: "medium",
            category: "auth",
            candidate: true,
            title: format!("JWT is long-lived: ~{} days", ttl / 86400),
            detail: format!(
                "The token stays valid for about {} days ({ttl}s from iat/now to exp). A stolen token is usable for that whole window. Shorten the lifetime and add refresh-token rotation.",
                ttl / 86400
            ),
        });
    }

    let mut sensitive: Vec<String> = Vec::new();
    if let Some(object) = payload.as_object() {
        for (key, _) in object {
            if SENSITIVE_CLAIMS
                .iter()
                .any(|name| key.eq_ignore_ascii_case(name))
            {
                sensitive.push(key.clone());
            }
        }
    }
    if !sensitive.is_empty() {
        issues.push(Issue {
            id: "jwt_sensitive_claims",
            severity: "medium",
            category: "vuln",
            candidate: true,
            title: format!("JWT payload carries sensitive claims: {}", sensitive.join(", ")),
            detail: format!(
                "The payload is only base64url, readable by anyone who holds the token. It should never carry secrets or credentials. Sensitive claim(s): {}. Move them server-side.",
                sensitive.join(", ")
            ),
        });
    }

    let summary = json!({
        "fingerprint": token_fingerprint(raw),
        "alg": alg,
        "typ": header.get("typ").and_then(Value::as_str),
        "kid": header.get("kid"),
        "iss": claim_str(payload, "iss"),
        "sub": claim_str(payload, "sub"),
        "iat": payload.get("iat"),
        "nbf": payload.get("nbf"),
        "exp": payload.get("exp"),
        "note": decoded["note"],
    });
    (summary, issues)
}

/// A token found in the request, with every place it was seen.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FoundToken {
    locations: Vec<String>,
    raw: String,
}

/// Extract the distinct JWTs from the given sources, deduped by the raw token
/// and keeping every location it appeared in (the `(token)` half of the
/// `(token, issue)` dedupe key).
fn collect_tokens(sources: &[(&str, &str)]) -> Vec<FoundToken> {
    let mut found: Vec<FoundToken> = Vec::new();
    for (location, text) in sources {
        for m in JWT_RE.find_iter(text) {
            let raw = m.as_str().to_owned();
            if decode_token(&raw, 0)["type"] != "jwt" {
                continue;
            }
            match found.iter_mut().find(|t| t.raw == raw) {
                Some(existing) => {
                    if !existing.locations.iter().any(|l| l == location) {
                        existing.locations.push((*location).to_owned());
                    }
                }
                None => found.push(FoundToken {
                    locations: vec![(*location).to_owned()],
                    raw,
                }),
            }
        }
    }
    found
}

/// The request's token-carrying places, filtered to `location` when given.
fn request_sources<'a>(
    authorization: Option<&'a str>,
    cookie: Option<&'a str>,
    body: Option<&'a str>,
    location: Option<&str>,
) -> Vec<(&'a str, &'a str)> {
    [
        ("authorization", authorization),
        ("cookie", cookie),
        ("body", body),
    ]
    .into_iter()
    .filter(|(name, _)| location.is_none_or(|want| want == *name))
    .filter_map(|(name, value)| value.map(|v| (name, v)))
    .collect()
}

fn header_value<'a>(headers: &'a rever_core::traffic::Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Build the `{summary, findings, findingsCount}` result for a set of tokens.
fn report(tokens: &[FoundToken], now_ms: u64) -> Value {
    let mut summaries = Vec::new();
    let mut findings: Vec<Value> = Vec::new();
    for token in tokens {
        let (mut summary, mut issues) = analyze_token(&token.raw, now_ms);
        summary["locations"] = json!(token.locations);
        summaries.push(summary);
        // Highest severity first; ids are already unique per token.
        issues.sort_by_key(|i| std::cmp::Reverse(severity_rank(i.severity)));
        for issue in issues {
            findings.push(json!({
                "tag": issue.id,
                "severity": issue.severity,
                "category": issue.category,
                "status": if issue.candidate { "candidate" } else { "validated" },
                "title": issue.title,
                "detail": issue.detail,
                "token": token.locations,
            }));
        }
    }
    json!({
        // A top-level boolean so the scan's `probe_fired` sees this machine probe
        // fire when it found something; false otherwise (nothing to record).
        "vulnerable": !findings.is_empty(),
        "tokens": summaries,
        "findings": findings,
        "findingsCount": findings.len(),
        "note": if findings.is_empty() {
            "No JWT weaknesses found offline. Decode-only analysis; absence here is not proof the verifier is safe."
        } else {
            "Offline analysis only — nothing was sent. Record each with finding_add; forge-and-send to confirm a candidate (jwt_weak_secret is already proven)."
        },
    })
}

pub struct JwtProbe;

impl Tool for JwtProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "jwt_probe",
            "Analyze a captured JWT fully OFFLINE (no network, no forged-and-sent token; needs no loopback/lab fence). Decodes header+payload without verifying and flags: alg \"none\"/empty (signature stripping, critical), HMAC alg (RS/HS key-confusion test, candidate), a weak HMAC secret recovered against a tiny built-in wordlist (critical, PROVEN offline), kid path-traversal / SQLi / command-injection hints, jku/x5u off-origin key URLs and an embedded jwk header (key injection), a missing or very long-lived exp, and sensitive claims in the payload. Reads the token from the captured request's Authorization bearer, a cookie or the body (or pass token= directly). One finding per distinct (token, issue); forging and sending is left to the operator. JWT methodology adapted from Claude-BugHunter (CC-BY-4.0).",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured request whose Authorization bearer / cookie / body carries a JWT" },
                    "token": { "type": "string", "description": "Analyze this token directly instead of reading it from the request" },
                    "location": {
                        "type": "string",
                        "description": "Restrict extraction to one place",
                        "enum": ["authorization", "cookie", "body"]
                    }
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
            let now = now_ms();
            // An explicit token is analyzed directly — no request needed.
            if let Some(token) = text(&args, "token").filter(|t| !t.is_empty()) {
                let tokens = vec![FoundToken {
                    locations: vec!["arg".to_owned()],
                    raw: token.to_owned(),
                }];
                return ok(pretty(&report(&tokens, now)));
            }

            let request_id = text(&args, "requestId").unwrap_or_default().to_owned();
            let location = text(&args, "location");
            let base = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                match build_request_spec(&store, Some(&request_id), None) {
                    Ok(spec) => restore_marker(spec),
                    Err(error) => return err(error),
                }
            };
            let authorization = header_value(&base.headers, "authorization");
            let cookie = header_value(&base.headers, "cookie");
            let sources = request_sources(authorization, cookie, base.body.as_deref(), location);
            let tokens = collect_tokens(&sources);
            if tokens.is_empty() {
                return ok(
                    "no JWT found in the captured request (no eyJ… token in the Authorization header, a cookie or the body). Pass token= to analyze one directly.",
                );
            }
            ok(pretty(&report(&tokens, now)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors from a reference run of PyJWT (see the probe's test fixtures).
    const HS256_WEAK: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiIsImlhdCI6MTcwMDAwMDAwMH0.ztIzSB-ISt3hA70purkJJ6gVjU9G8ak5yScieFQnf2A";
    const HS256_STRONG: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSIsImV4cCI6MTcwMDAwMDAwMH0.DkcxCo0rSxcjVfrixK8X6h_Jj4NIaN4EUdUmopuENUI";
    const ALG_NONE: &str =
        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.";
    const KID_TRAVERSAL: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6Ii4uLy4uLy4uLy4uL2Rldi9udWxsIn0.eyJzdWIiOiJhZG1pbmlzdHJhdG9yIn0.E7QTVFgU8xa-WlvjKUkVdsWwd-_c-uozICJCqUwPYa0";
    const LONG_LIVED: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoyMDE1MzYwMDAwfQ.WRgFcBfKcYciHnqPZDk86u_irnQtt4tEHYQ5yVma7kU";
    const NO_EXP: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSIsImlhdCI6MTcwMDAwMDAwMH0.B4SAyL-YXwFAdvtvNOtkuNejKtnJtuaAosmNTJfTvIY";
    const JKU: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImprdSI6Imh0dHBzOi8vZXZpbC5leGFtcGxlL2p3a3MuanNvbiJ9.eyJzdWIiOiJhZG1pbiJ9.WTvVkm0cwC3pp4WYm_uD3i8WEqv7oH1SSQiGYGLwE6A";
    const SENSITIVE: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSIsInBhc3N3b3JkIjoiaHVudGVyMiIsImlhdCI6MTcwMDAwMDAwMH0.p_UvkQW-5kEsMPH1256isxYFfsq4C2tU-kHOLpwVnT8";

    const NOW_MS: u64 = 1_700_000_001_000;

    fn ids(raw: &str, now_ms: u64) -> Vec<&'static str> {
        analyze_token(raw, now_ms)
            .1
            .into_iter()
            .map(|i| i.id)
            .collect()
    }

    fn issue(raw: &str, now_ms: u64, id: &str) -> Option<Issue> {
        analyze_token(raw, now_ms)
            .1
            .into_iter()
            .find(|i| i.id == id)
    }

    #[test]
    fn b64url_bytes_decodes_url_safe_no_pad_and_rejects_non_base64() {
        assert_eq!(b64url_bytes("aGVsbG8").as_deref(), Some(&b"hello"[..]));
        // URL-safe alphabet (`-` `_`) decodes; a dot is not base64.
        assert!(b64url_bytes("a-_b").is_some());
        assert_eq!(b64url_bytes("a.b"), None);
    }

    #[test]
    fn hmac_alg_detection_covers_hs256_384_512_and_none() {
        assert!(is_hmac_alg("HS256") && is_hmac_alg("HS384") && is_hmac_alg("HS512"));
        assert!(!is_hmac_alg("RS256") && !is_hmac_alg("none"));
        assert!(is_none_alg("none") && is_none_alg("NONE") && is_none_alg(""));
        assert!(!is_none_alg("HS256"));
    }

    #[test]
    fn crack_hmac_recovers_a_wordlist_secret_and_misses_a_strong_one() {
        assert_eq!(crack_hmac(HS256_WEAK, "HS256"), Some("secret"));
        assert_eq!(crack_hmac(HS256_STRONG, "HS256"), None);
        // A non-HMAC alg is never cracked.
        assert_eq!(crack_hmac(JKU, "RS256"), None);
    }

    #[test]
    fn flags_alg_none_as_critical_signature_stripping() {
        let i = issue(ALG_NONE, NOW_MS, "jwt_alg_none").expect("alg none flagged");
        assert_eq!(i.severity, "critical");
        assert!(i.candidate);
        // A `none` token is not HMAC, so no confusion / secret issue.
        assert!(!ids(ALG_NONE, NOW_MS).contains(&"jwt_alg_confusion"));
    }

    #[test]
    fn flags_hmac_token_for_key_confusion_and_recovered_secret() {
        let got = ids(HS256_WEAK, NOW_MS);
        assert!(got.contains(&"jwt_alg_confusion"));
        let weak = issue(HS256_WEAK, NOW_MS, "jwt_weak_secret").expect("weak secret");
        assert_eq!(weak.severity, "critical");
        // A recovered secret is proven offline, not a candidate.
        assert!(!weak.candidate);
        assert!(weak.title.contains("\"secret\""));
    }

    #[test]
    fn strong_secret_token_has_confusion_candidate_but_no_recovered_secret() {
        let got = ids(HS256_STRONG, NOW_MS);
        assert!(got.contains(&"jwt_alg_confusion"));
        assert!(!got.contains(&"jwt_weak_secret"));
    }

    #[test]
    fn flags_missing_and_long_lived_expiry() {
        assert!(ids(NO_EXP, NOW_MS).contains(&"jwt_exp_missing"));
        let long = issue(LONG_LIVED, NOW_MS, "jwt_exp_long_lived").expect("long lived");
        assert_eq!(long.severity, "medium");
        assert!(!ids(LONG_LIVED, NOW_MS).contains(&"jwt_exp_missing"));
    }

    #[test]
    fn flags_kid_traversal_and_jku_header() {
        let kid = issue(KID_TRAVERSAL, NOW_MS, "jwt_kid_injection").expect("kid");
        assert_eq!(kid.severity, "high");
        assert!(ids(JKU, NOW_MS).contains(&"jwt_jku_injection"));
    }

    #[test]
    fn flags_sensitive_claim_in_payload() {
        let s = issue(SENSITIVE, NOW_MS, "jwt_sensitive_claims").expect("sensitive");
        assert!(s.title.to_lowercase().contains("password"));
    }

    #[test]
    fn non_jwt_input_yields_no_issues() {
        assert!(analyze_token("not.a.jwt", NOW_MS).1.is_empty());
        assert!(analyze_token("plain-opaque-token", NOW_MS).1.is_empty());
    }

    #[test]
    fn collect_tokens_dedupes_the_same_token_across_locations() {
        let bearer = format!("Bearer {HS256_WEAK}");
        let cookie = format!("session=abc; access_token={HS256_WEAK}");
        let found = collect_tokens(&[("authorization", &bearer), ("cookie", &cookie)]);
        assert_eq!(found.len(), 1, "the same token in two places is one entry");
        assert_eq!(found[0].raw, HS256_WEAK);
        assert_eq!(found[0].locations, ["authorization", "cookie"]);
    }

    #[test]
    fn collect_tokens_finds_distinct_tokens_and_skips_non_jwt() {
        let body = format!("{{\"a\":\"{HS256_WEAK}\",\"b\":\"{ALG_NONE}\",\"c\":\"eyJnotajwt\"}}");
        let found = collect_tokens(&[("body", &body)]);
        let raws: Vec<&str> = found.iter().map(|t| t.raw.as_str()).collect();
        assert!(raws.contains(&HS256_WEAK) && raws.contains(&ALG_NONE));
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn request_sources_filters_by_location_and_drops_absent_ones() {
        let all = request_sources(Some("a"), Some("c"), Some("b"), None);
        assert_eq!(all.len(), 3);
        let only_cookie = request_sources(Some("a"), Some("c"), Some("b"), Some("cookie"));
        assert_eq!(only_cookie, vec![("cookie", "c")]);
        let no_body = request_sources(Some("a"), None, None, None);
        assert_eq!(no_body, vec![("authorization", "a")]);
    }

    #[test]
    fn report_counts_findings_and_marks_recovered_secret_validated() {
        let tokens = collect_tokens(&[("authorization", HS256_WEAK)]);
        let out = report(&tokens, NOW_MS);
        let findings = out["findings"].as_array().unwrap();
        assert_eq!(out["findingsCount"], json!(findings.len()));
        // A top-level `vulnerable:true` so the scan's probe_fired sees it fire.
        assert_eq!(out["vulnerable"], json!(true));
        let secret = findings
            .iter()
            .find(|f| f["tag"] == "jwt_weak_secret")
            .expect("weak secret in report");
        assert_eq!(secret["status"], "validated");
        // Findings are ordered most severe first.
        assert_eq!(findings[0]["severity"], "critical");
    }

    // RS256, short-lived exp, no kid/jku/jwk, no sensitive claims: nothing to flag.
    const RS256_CLEAN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoxNzAwMDAzNjAwfQ.ZHVtbXlzaWc";

    #[test]
    fn report_marks_not_vulnerable_when_no_findings() {
        assert!(analyze_token(RS256_CLEAN, NOW_MS).1.is_empty());
        let tokens = collect_tokens(&[("authorization", RS256_CLEAN)]);
        let out = report(&tokens, NOW_MS);
        assert_eq!(out["findingsCount"], json!(0));
        assert_eq!(out["vulnerable"], json!(false));
    }
}
