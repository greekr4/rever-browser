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
//!   4. Active confirm (optional, ONE request): replay with a cross-site `Origin`
//!      and no `Referer`; if the server still answers 2xx it does not validate
//!      the origin, so CSRF is confirmed (`vulnerable: true`). The single send
//!      goes through [`rever_tools_http::send`], so the capture-not-send fence
//!      gates it exactly like `cors_probe`; off a loopback / lab target the
//!      state-changing request is recorded, not sent, and the verdict stays a
//!      candidate.
//!
//! Output carries a top-level `vulnerable` boolean (true only when confirmed).
//!
//! CSRF methodology adapted from Claude-BugHunter (CC-BY-4.0),
//! github.com/elementalsouls/Claude-BugHunter — our own Rust, their checklist:
//! state-changing request, session cookie, missing token, and no Origin/Referer
//! validation, with `SameSite` read as a first-class defense.

use std::sync::PoisonError;
use std::time::Duration;

use rever_core::traffic::Headers;
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{RequestSpec, build_request_spec, send};
use serde_json::{Value, json};

use crate::args::{text, validate};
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
fn is_session_cookie_name(name: &str) -> bool {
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
            "an active replay with a cross-site Origin and no Referer still returned 2xx: the server does not validate the origin, CSRF confirmed".to_owned(),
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
        .map(|(_, value)| value.clone())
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
    confirmed: bool,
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
    let verdict = assess(
        is_state_changing(method),
        has_cookie,
        has_token,
        form_style,
        samesite,
        active.confirmed,
    );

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
            "No CSRF weakness found: the request is read-only, cookie-less, token-protected, or SameSite=Strict."
        } else if verdict.confirmed {
            "Record with finding_add, dedup by (endpoint). The active replay confirmed the server does not validate the request origin."
        } else {
            "Record with finding_add, dedup by (endpoint). Candidate: confirm on a loopback / lab target where the active replay can send a cross-site-origin request."
        },
    })
}

pub struct CsrfProbe;

impl Tool for CsrfProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "csrf_probe",
            "Decide whether a state-changing request (POST/PUT/PATCH/DELETE) is protected against CSRF. OFFLINE it reads the captured request and its Set-Cookie responses and flags: no anti-CSRF token (no csrf/xsrf/_token/authenticity_token field in body or query and no X-CSRF-Token/X-XSRF-Token header) on a request that carries session cookies (candidate medium); the session cookie's SameSite (Strict defeats CSRF so no finding, Lax mitigates a cross-site POST so low, None or a missing attribute raises severity); and the classic form-POST case (urlencoded/multipart body with cookies and no token). It then optionally sends ONE replay with a cross-site Origin and no Referer; if the server still answers 2xx it does not validate the origin, so CSRF is confirmed and `vulnerable` is true. That single send goes through the capture-not-send fence like cors_probe, so off a loopback / lab target it is recorded, not sent, and the verdict stays a candidate. Dedupe by (endpoint) and return a top-level `vulnerable` boolean. CSRF methodology adapted from Claude-BugHunter (CC-BY-4.0).",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured state-changing request (a form POST/PUT/PATCH/DELETE) that carries session cookies" },
                    "activeConfirm": { "type": "boolean", "description": "Send the one cross-site-origin confirm request (default true); false to analyze the capture only" }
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

            // The active confirm only makes sense for a candidate (state-changing,
            // cookies, no token, not Strict). Mirror cors: call send() and let the
            // fence record-not-send off a loopback / lab target.
            let offline = assess(
                is_state_changing(&base.method),
                has_cookie,
                has_token,
                form_style,
                samesite,
                false,
            );
            let active = if active_confirm && offline.candidate {
                let mut variant = base.clone();
                set_header(&mut variant, "Origin", ATTACKER_ORIGIN);
                drop_header(&mut variant, "Referer");
                let out = send(&variant, SEND_TIMEOUT).await;
                let sent = out.status != 0 && out.error.is_none();
                let confirmed = sent && (200..300).contains(&out.status);
                ActiveResult {
                    confirmed,
                    summary: json!({
                        "attempted": true,
                        "sent": sent,
                        "attackerOrigin": ATTACKER_ORIGIN,
                        "status": out.status,
                        "note": out.error.unwrap_or_else(|| if sent {
                            "sent one cross-site-Origin replay".to_owned()
                        } else {
                            "request not sent (fence blocked a state-changing request off a loopback / lab target, or the transport failed); offline analysis only".to_owned()
                        }),
                    }),
                }
            } else {
                ActiveResult {
                    confirmed: false,
                    summary: json!({
                        "attempted": false,
                        "note": if !active_confirm {
                            "active confirm disabled (activeConfirm=false)"
                        } else {
                            "no candidate to confirm (read-only, cookie-less, token-protected, or SameSite=Strict)"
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
                confirmed: true,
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
                confirmed: false,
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
                confirmed: false,
                summary: json!({ "attempted": false }),
            },
        );
        assert_eq!(clean["vulnerable"], json!(false));
        assert_eq!(clean["verdict"], "not_vulnerable");
        assert_eq!(clean["findingsCount"], json!(0));
    }
}
