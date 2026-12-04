//! `oauth_probe` — inspect a captured OAuth2 / OIDC request (an authorization
//! request or a token exchange) for common misconfiguration. The analysis is
//! offline: it reads the captured request's query and body and reports what it
//! can determine without sending anything. One optional active variant (a
//! modified `redirect_uri`, to see whether the server accepts an attacker
//! redirect) is sent only when the loopback / lab fence allows it, exactly like
//! `noauth_probe` / the CORS send.
//!
//! Checklist adapted from elementalsouls/Claude-BugHunter `hunt-oauth`
//! (CC-BY, credited in NOTICE); the Rust here is our own.

use std::time::Duration;

use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{
    RequestSpec, build_raw_request, build_request_spec, parse_raw_response, restore_marker,
    send_raw_over_socket,
};
use serde_json::{Value, json};
use url::Url;

use crate::args::{text, validate};
use crate::{pretty, schema};

const RAW_TIMEOUT: Duration = Duration::from_secs(8);

/// The attacker redirect target for the one active variant. `.invalid` is
/// reserved (RFC 2606) so this can never resolve to a real host.
const ATTACKER_REDIRECT: &str = "https://attacker.rever.invalid/callback";
const ATTACKER_HOST: &str = "attacker.rever.invalid";

// ── Parsing ──────────────────────────────────────────────────────────────────

/// The OAuth2 / OIDC parameters read off a request, each from the query (an
/// authorization request) or the body (a token exchange).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Params {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub scope: Option<String>,
    pub grant_type: Option<String>,
    /// `client_secret` carried in the front channel (the query), which leaks it
    /// to the browser; a token-exchange body carrying it is normal and not here.
    pub client_secret_in_query: bool,
    /// A fragment on the request URL carrying a token (`#access_token=…`), the
    /// implicit-flow response captured on the redirect back.
    pub fragment_has_token: bool,
}

/// Split a `key=value&…` string into decoded pairs. Used for both a query and a
/// form-urlencoded body.
fn form_pairs(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(k), decode(v))
        })
        .collect()
}

/// `decodeURIComponent` enough for parameter values: `+` to space, then percent
/// decoding, leaving an invalid escape as-is.
fn decode(s: &str) -> String {
    let bytes = s.replace('+', " ");
    percent_encoding::percent_decode_str(&bytes)
        .decode_utf8_lossy()
        .into_owned()
}

/// Read every OAuth parameter from the URL's query and the body (form or JSON).
pub(crate) fn parse(url: &str, body: Option<&str>) -> Params {
    let parsed = Url::parse(url).ok();
    let query: Vec<(String, String)> = parsed
        .as_ref()
        .map(|u| u.query().map(form_pairs).unwrap_or_default())
        .unwrap_or_default();
    let body_pairs = body_pairs(body);
    let get = |key: &str| {
        query
            .iter()
            .chain(body_pairs.iter())
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };
    let fragment_has_token = parsed
        .as_ref()
        .and_then(|u| u.fragment())
        .is_some_and(|f| f.contains("access_token=") || f.contains("id_token="));
    Params {
        response_type: get("response_type"),
        client_id: get("client_id"),
        redirect_uri: get("redirect_uri"),
        state: get("state"),
        code_challenge: get("code_challenge"),
        scope: get("scope"),
        grant_type: get("grant_type"),
        client_secret_in_query: query.iter().any(|(k, _)| k == "client_secret"),
        fragment_has_token,
    }
}

/// Body parameters: a form-urlencoded body as pairs, or a flat JSON object's
/// string fields as pairs. Anything else yields nothing.
fn body_pairs(body: Option<&str>) -> Vec<(String, String)> {
    let Some(body) = body.map(str::trim).filter(|b| !b.is_empty()) else {
        return Vec::new();
    };
    if body.starts_with('{') {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(body) {
            return map
                .into_iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_owned())))
                .collect();
        }
        return Vec::new();
    }
    form_pairs(body)
}

// ── The matcher (narrow, so scan invariants stay green) ───────────────────────

/// Whether a request looks like an OAuth2 / OIDC authorization request, token
/// exchange, or discovery document. Kept narrow: a known OAuth path, or the
/// three parameters that only an authorization request carries together, or the
/// OIDC discovery path.
pub fn is_oauth_endpoint(url: &str, body: Option<&str>) -> bool {
    let path = Url::parse(url)
        .ok()
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_default();
    const PATHS: [&str; 6] = [
        "/authorize",
        "/oauth",
        "/oauth2",
        "/connect/authorize",
        "/token",
        "/.well-known/openid-configuration",
    ];
    if PATHS.iter().any(|needle| path.contains(needle)) {
        return true;
    }
    let p = parse(url, body);
    p.response_type.is_some() && p.client_id.is_some() && p.redirect_uri.is_some()
}

// ── Offline checks ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    pub issue: &'static str,
    pub severity: &'static str,
    /// A confirmed misconfiguration flips `vulnerable`; a candidate does not.
    pub confirmed: bool,
    pub note: String,
}

/// `redirect_uri` misconfiguration visible offline: a cleartext scheme or a
/// wildcard, either of which lets a code / token be redirected to an attacker.
pub(crate) fn redirect_uri_risk(uri: &str) -> Option<Finding> {
    let lower = uri.to_ascii_lowercase();
    if lower.starts_with("http://") {
        return Some(Finding {
            issue: "redirect_uri_cleartext",
            severity: "high",
            confirmed: true,
            note: format!(
                "redirect_uri uses cleartext http ({uri}); an authorization code or token sent there can be intercepted on the network"
            ),
        });
    }
    if uri.contains('*') {
        return Some(Finding {
            issue: "redirect_uri_wildcard",
            severity: "high",
            confirmed: true,
            note: format!(
                "redirect_uri contains a wildcard ({uri}); a wildcard match lets an attacker-controlled host receive the code or token"
            ),
        });
    }
    None
}

/// A `state` value is weak when it is short or has almost no variety: it cannot
/// bind the request to the user's session, so it does not stop login CSRF.
pub(crate) fn is_weak_state(state: &str) -> bool {
    let trimmed = state.trim();
    if trimmed.len() < 8 {
        return true;
    }
    let distinct = trimmed
        .chars()
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    distinct <= 2
}

/// The `state` risk: missing, or present but weak.
pub(crate) fn state_risk(state: Option<&str>) -> Option<Finding> {
    match state {
        None => Some(Finding {
            issue: "state_missing",
            severity: "medium",
            confirmed: true,
            note: "no state parameter on the authorization request; without it the callback cannot be bound to the user's session (CSRF / login CSRF)".to_owned(),
        }),
        Some(value) if is_weak_state(value) => Some(Finding {
            issue: "state_weak",
            severity: "medium",
            confirmed: true,
            note: format!(
                "state is short or predictable ({value:?}); a guessable state does not prevent login CSRF"
            ),
        }),
        Some(_) => None,
    }
}

/// Whether a response_type runs the authorization-code flow (`code`, possibly
/// hybrid like `code id_token`).
fn is_code_flow(response_type: &str) -> bool {
    response_type
        .split([' ', '+'])
        .any(|t| t.eq_ignore_ascii_case("code"))
}

/// PKCE missing for a code flow with no client secret (a public client): the
/// authorization code can be intercepted and replayed.
pub(crate) fn pkce_risk(
    response_type: Option<&str>,
    has_code_challenge: bool,
    has_client_secret: bool,
) -> Option<Finding> {
    let response_type = response_type?;
    if is_code_flow(response_type) && !has_code_challenge && !has_client_secret {
        return Some(Finding {
            issue: "pkce_missing",
            severity: "medium",
            confirmed: true,
            note: "authorization-code flow with no code_challenge and no client_secret (public client): PKCE is missing, so an intercepted code can be exchanged by an attacker".to_owned(),
        });
    }
    None
}

/// Implicit / hybrid flow leaks a token through the URL fragment (referer,
/// history, logs). Fired by `response_type=token`/`id_token`, or by a token seen
/// in the captured redirect fragment.
pub(crate) fn implicit_flow_risk(
    response_type: Option<&str>,
    fragment_has_token: bool,
) -> Option<Finding> {
    let typed = response_type.is_some_and(|rt| {
        rt.split([' ', '+'])
            .any(|t| t.eq_ignore_ascii_case("token") || t.eq_ignore_ascii_case("id_token"))
    });
    if typed || fragment_has_token {
        return Some(Finding {
            issue: "implicit_flow_token_in_fragment",
            severity: "medium",
            confirmed: true,
            note: "an access or id token is returned in the URL fragment (implicit / hybrid flow); fragments leak through referer, browser history and logs".to_owned(),
        });
    }
    None
}

/// A `client_secret` in the front channel (the authorization request query) is
/// exposed to the browser and anyone who sees the URL.
pub(crate) fn client_secret_frontchannel_risk(in_query: bool) -> Option<Finding> {
    in_query.then(|| Finding {
        issue: "client_secret_in_frontchannel",
        severity: "high",
        confirmed: true,
        note: "client_secret is sent in the authorization request query (front channel); it is exposed to the browser and should never leave the back channel".to_owned(),
    })
}

/// Scopes beyond what a public client should hold are a candidate for scope
/// escalation; the real authority of the client is not knowable offline, so this
/// never flips `vulnerable`.
pub(crate) fn scope_candidate(scope: Option<&str>, has_client_secret: bool) -> Option<Finding> {
    if has_client_secret {
        return None; // a confidential client may legitimately hold broad scopes
    }
    let scope = scope?;
    const BENIGN: [&str; 5] = ["openid", "profile", "email", "offline_access", "address"];
    let broad: Vec<&str> = scope
        .split([' ', '+'])
        .filter(|s| !s.is_empty() && !BENIGN.contains(&s.to_ascii_lowercase().as_str()))
        .collect();
    if broad.is_empty() {
        return None;
    }
    Some(Finding {
        issue: "scope_escalation",
        severity: "candidate",
        confirmed: false,
        note: format!(
            "public client requests scopes beyond the usual OIDC set: {}; confirm the client is authorized for them",
            broad.join(" ")
        ),
    })
}

/// Every offline finding for a parsed request, deduplicated.
pub(crate) fn analyze(p: &Params) -> Vec<Finding> {
    let has_secret = p.client_secret_in_query;
    let mut findings = Vec::new();
    if let Some(uri) = p.redirect_uri.as_deref() {
        findings.extend(redirect_uri_risk(uri));
    }
    // state and PKCE apply to the authorization request, keyed by response_type.
    if p.response_type.is_some() {
        findings.extend(state_risk(p.state.as_deref()));
        findings.extend(pkce_risk(
            p.response_type.as_deref(),
            p.code_challenge.is_some(),
            has_secret,
        ));
    }
    findings.extend(implicit_flow_risk(
        p.response_type.as_deref(),
        p.fragment_has_token,
    ));
    findings.extend(client_secret_frontchannel_risk(p.client_secret_in_query));
    findings.extend(scope_candidate(p.scope.as_deref(), has_secret));
    dedup(findings)
}

/// Keep the first finding of each `issue` (the endpoint is fixed within one
/// probe call, so `(endpoint, issue)` reduces to `issue`).
pub(crate) fn dedup(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen = std::collections::BTreeSet::new();
    findings
        .into_iter()
        .filter(|f| seen.insert(f.issue))
        .collect()
}

/// `vulnerable` is true when any confirmed misconfiguration was found.
pub(crate) fn vulnerable(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.confirmed)
}

// ── The one active variant ────────────────────────────────────────────────────

/// Replace one query parameter's value, keeping the rest of the URL. Appends the
/// parameter if absent.
fn set_query_param(url: &str, key: &str, value: &str) -> String {
    let Ok(parsed) = Url::parse(url) else {
        return url.to_owned();
    };
    let mut pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut replaced = false;
    for pair in &mut pairs {
        if pair.0 == key {
            pair.1 = value.to_owned();
            replaced = true;
        }
    }
    if !replaced {
        pairs.push((key.to_owned(), value.to_owned()));
    }
    let mut out = parsed.clone();
    out.query_pairs_mut().clear().extend_pairs(pairs);
    out.to_string()
}

/// Whether the server accepted the attacker `redirect_uri`: a 3xx redirect whose
/// Location points at the attacker host, or a 2xx consent / login page served
/// for it instead of a validation error.
pub(crate) fn redirect_accepted(status: u16, location: Option<&str>, attacker_host: &str) -> bool {
    if (300..400).contains(&status) {
        return location.is_some_and(|loc| loc.contains(attacker_host));
    }
    (200..300).contains(&status)
}

/// The value of header `name` (headers come lowercased from `parse_raw_response`).
fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Send the captured request once with the `redirect_uri` swapped for the
/// attacker URL, over a raw socket. `None` if it could not be sent.
fn send_attacker_redirect(base: &RequestSpec, u: &Url) -> Option<(u16, Option<String>)> {
    let host = u.host_str()?;
    let port = u
        .port_or_known_default()
        .unwrap_or(if u.scheme() == "https" { 443 } else { 80 });
    let tls = u.scheme() == "https";
    let swapped = set_query_param(&base.url, "redirect_uri", ATTACKER_REDIRECT);
    let swapped_url = Url::parse(&swapped).ok()?;
    let path_and_search = match swapped_url.query() {
        Some(q) => format!("{}?{q}", swapped_url.path()),
        None => swapped_url.path().to_owned(),
    };
    let headers: Vec<(String, String)> = base
        .headers
        .iter()
        .filter(|(name, _)| {
            !matches!(
                name.to_ascii_lowercase().as_str(),
                "host" | "content-length" | "connection"
            )
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let payload = build_raw_request(
        &base.method,
        &path_and_search,
        &headers,
        base.body.as_deref(),
        &format!("{host}:{port}"),
    );
    let bytes: Vec<u8> = payload.chars().map(|c| c as u8).collect();
    let raw = send_raw_over_socket(host, port, &bytes, tls, RAW_TIMEOUT).ok()?;
    let parsed = parse_raw_response(&raw);
    let location = header(&parsed.headers, "location").map(str::to_owned);
    Some((parsed.status, location))
}

fn finding_json(f: &Finding) -> Value {
    json!({
        "issue": f.issue,
        "severity": f.severity,
        "confirmed": f.confirmed,
        "note": f.note,
    })
}

pub struct OauthProbe;

impl Tool for OauthProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "oauth_probe",
            "Inspect a captured OAuth2 / OIDC request (an authorization request or a token exchange) for misconfiguration. Mostly OFFLINE: it reads the captured request's query and body and reports redirect_uri risks (cleartext http or wildcard), a missing or weak state (CSRF / login CSRF), a missing PKCE code_challenge for a public-client code flow, implicit / hybrid flow returning a token in the URL fragment, a client_secret leaked in the front channel, and candidate scope escalation. It sends ONE active variant — the authorization request with the redirect_uri swapped for an attacker host, to see whether the server accepts it (account takeover) — only when the target is a loopback / lab host (same fence as noauth_probe). Output carries a top-level `vulnerable` boolean, a findings list and a summary. Pass a requestId of the captured /authorize or /token request.",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured OAuth2/OIDC request (an /authorize request or a /token exchange)" }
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
            let base = {
                let store = ctx
                    .traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match build_request_spec(&store, Some(&request_id), None) {
                    Ok(spec) => restore_marker(spec),
                    Err(error) => return err(error),
                }
            };
            let Ok(u) = Url::parse(&base.url) else {
                return err(format!("captured request has no valid URL: {}", base.url));
            };
            if !is_oauth_endpoint(&base.url, base.body.as_deref()) {
                return err(format!(
                    "{} does not look like an OAuth2/OIDC request (no OAuth path and no response_type+client_id+redirect_uri); oauth_probe needs a captured /authorize or /token request.",
                    base.url
                ));
            }

            let params = parse(&base.url, base.body.as_deref());
            let mut findings = analyze(&params);

            // The one active variant, gated to loopback / lab like noauth_probe.
            let lab = is_loopback_host(&base.url) || is_lab_host(&base.url);
            let active_note = if !lab {
                "skipped (target is not a loopback / lab host)".to_owned()
            } else if params.redirect_uri.is_none() {
                "skipped (no redirect_uri to vary)".to_owned()
            } else {
                match send_attacker_redirect(&base, &u) {
                    Some((status, location)) => {
                        if redirect_accepted(status, location.as_deref(), ATTACKER_HOST) {
                            findings.push(Finding {
                                issue: "redirect_uri_accepted",
                                severity: "high",
                                confirmed: true,
                                note: format!(
                                    "the server accepted an attacker redirect_uri ({ATTACKER_REDIRECT}): HTTP {status}{} — authorization codes / tokens can be redirected to the attacker (account takeover)",
                                    location.as_deref().map(|l| format!(", Location: {l}")).unwrap_or_default()
                                ),
                            });
                            findings = dedup(findings);
                            format!("sent; attacker redirect_uri ACCEPTED (HTTP {status})")
                        } else {
                            format!(
                                "sent; attacker redirect_uri rejected (HTTP {status}), validation appears enforced"
                            )
                        }
                    }
                    None => "attempted but the request could not be sent".to_owned(),
                }
            };

            let vulnerable = vulnerable(&findings);
            let summary = if findings.is_empty() {
                "no OAuth2/OIDC misconfiguration found in the captured request".to_owned()
            } else {
                format!(
                    "{} issue(s): {}",
                    findings.len(),
                    findings
                        .iter()
                        .map(|f| f.issue)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            ok(pretty(&json!({
                "vulnerable": vulnerable,
                "summary": summary,
                "findingsCount": findings.len(),
                "findings": findings.iter().map(finding_json).collect::<Vec<_>>(),
                "activeVariant": active_note,
            })))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_reads_query_and_body_parameters() {
        let p = parse(
            "https://idp.test/oauth/authorize?response_type=code&client_id=abc&redirect_uri=https%3A%2F%2Fapp.test%2Fcb&state=xyz123456&scope=openid+email",
            None,
        );
        assert_eq!(p.response_type.as_deref(), Some("code"));
        assert_eq!(p.client_id.as_deref(), Some("abc"));
        assert_eq!(p.redirect_uri.as_deref(), Some("https://app.test/cb"));
        assert_eq!(p.state.as_deref(), Some("xyz123456"));
        assert_eq!(p.scope.as_deref(), Some("openid email"));
    }

    #[test]
    fn parse_reads_form_and_json_body_for_token_exchange() {
        let form = parse(
            "https://idp.test/oauth/token",
            Some("grant_type=authorization_code&client_id=abc&redirect_uri=https://app.test/cb"),
        );
        assert_eq!(form.grant_type.as_deref(), Some("authorization_code"));
        assert_eq!(form.redirect_uri.as_deref(), Some("https://app.test/cb"));
        let jsonb = parse(
            "https://idp.test/oauth/token",
            Some(r#"{"grant_type":"authorization_code","client_id":"abc"}"#),
        );
        assert_eq!(jsonb.grant_type.as_deref(), Some("authorization_code"));
        assert_eq!(jsonb.client_id.as_deref(), Some("abc"));
    }

    #[test]
    fn matcher_fires_on_oauth_paths_and_the_three_parameters_only() {
        assert!(is_oauth_endpoint(
            "https://idp.test/oauth/authorize?x=1",
            None
        ));
        assert!(is_oauth_endpoint(
            "https://idp.test/connect/authorize",
            None
        ));
        assert!(is_oauth_endpoint("https://idp.test/oauth2/token", None));
        assert!(is_oauth_endpoint(
            "https://idp.test/.well-known/openid-configuration",
            None
        ));
        // Not an OAuth path, but the three parameters together are.
        assert!(is_oauth_endpoint(
            "https://idp.test/go?response_type=code&client_id=a&redirect_uri=https://x/cb",
            None
        ));
        // A plain endpoint stays out, even with one OAuth-looking parameter.
        assert!(!is_oauth_endpoint("https://app.test/api/orders?id=1", None));
        assert!(!is_oauth_endpoint(
            "https://app.test/api/items?client_id=a",
            None
        ));
        assert!(!is_oauth_endpoint("https://app.test/api/login", None));
    }

    #[test]
    fn redirect_uri_flags_cleartext_and_wildcard() {
        assert_eq!(
            redirect_uri_risk("http://app.test/cb").map(|f| f.issue),
            Some("redirect_uri_cleartext")
        );
        assert_eq!(
            redirect_uri_risk("https://*.app.test/cb").map(|f| f.issue),
            Some("redirect_uri_wildcard")
        );
        assert!(redirect_uri_risk("https://app.test/cb").is_none());
    }

    #[test]
    fn weak_state_is_short_or_low_variety() {
        assert!(is_weak_state("xyz"));
        assert!(is_weak_state("0000000000")); // long but one distinct char
        assert!(is_weak_state("ababababab")); // two distinct chars
        assert!(!is_weak_state("a7Kf93mZ2qPx"));
    }

    #[test]
    fn state_risk_reports_missing_then_weak_then_clears() {
        assert_eq!(state_risk(None).map(|f| f.issue), Some("state_missing"));
        assert_eq!(state_risk(Some("123")).map(|f| f.issue), Some("state_weak"));
        assert!(state_risk(Some("a7Kf93mZ2qPx")).is_none());
    }

    #[test]
    fn pkce_missing_only_for_a_public_code_flow() {
        assert_eq!(
            pkce_risk(Some("code"), false, false).map(|f| f.issue),
            Some("pkce_missing")
        );
        // A confidential client (has a secret) does not need PKCE to be flagged.
        assert!(pkce_risk(Some("code"), false, true).is_none());
        // A code_challenge present is fine.
        assert!(pkce_risk(Some("code"), true, false).is_none());
        // Implicit flow is not a code flow.
        assert!(pkce_risk(Some("token"), false, false).is_none());
    }

    #[test]
    fn implicit_flow_fires_on_response_type_or_fragment_token() {
        assert!(implicit_flow_risk(Some("token"), false).is_some());
        assert!(implicit_flow_risk(Some("code id_token"), false).is_some());
        assert!(implicit_flow_risk(None, true).is_some());
        assert!(implicit_flow_risk(Some("code"), false).is_none());
    }

    #[test]
    fn client_secret_in_the_query_is_high() {
        let f = client_secret_frontchannel_risk(true).unwrap();
        assert_eq!(f.severity, "high");
        assert!(client_secret_frontchannel_risk(false).is_none());
    }

    #[test]
    fn scope_candidate_only_for_broad_public_scopes() {
        assert!(scope_candidate(Some("openid email profile"), false).is_none());
        let f = scope_candidate(Some("openid admin:write"), false).unwrap();
        assert_eq!(f.severity, "candidate");
        assert!(!f.confirmed);
        // A confidential client is not flagged for broad scopes.
        assert!(scope_candidate(Some("admin:write"), true).is_none());
    }

    #[test]
    fn dedup_keeps_one_finding_per_issue() {
        let f = |issue| Finding {
            issue,
            severity: "high",
            confirmed: true,
            note: String::new(),
        };
        let out = dedup(vec![f("a"), f("b"), f("a")]);
        assert_eq!(out.iter().map(|f| f.issue).collect::<Vec<_>>(), ["a", "b"]);
    }

    #[test]
    fn analyze_finds_the_whole_set_and_flips_vulnerable() {
        // Public code flow, no state, no PKCE, cleartext redirect, broad scope.
        let p = parse(
            "http://idp.test/oauth/authorize?response_type=code&client_id=a&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&scope=openid+admin",
            None,
        );
        let findings = analyze(&p);
        let issues: Vec<&str> = findings.iter().map(|f| f.issue).collect();
        assert!(issues.contains(&"redirect_uri_cleartext"));
        assert!(issues.contains(&"state_missing"));
        assert!(issues.contains(&"pkce_missing"));
        assert!(issues.contains(&"scope_escalation"));
        assert!(vulnerable(&findings));
    }

    #[test]
    fn analyze_is_clean_for_a_well_formed_request() {
        let p = parse(
            "https://idp.test/oauth/authorize?response_type=code&client_id=a&redirect_uri=https%3A%2F%2Fapp.test%2Fcb&state=a7Kf93mZ2qPx&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&scope=openid+email",
            None,
        );
        let findings = analyze(&p);
        assert!(findings.is_empty(), "{findings:?}");
        assert!(!vulnerable(&findings));
    }

    #[test]
    fn set_query_param_replaces_or_appends() {
        assert_eq!(
            set_query_param(
                "https://x.test/a?redirect_uri=https://app/cb&b=2",
                "redirect_uri",
                "https://evil/cb"
            ),
            "https://x.test/a?redirect_uri=https%3A%2F%2Fevil%2Fcb&b=2"
        );
        assert_eq!(
            set_query_param("https://x.test/a?b=2", "redirect_uri", "https://evil/cb"),
            "https://x.test/a?b=2&redirect_uri=https%3A%2F%2Fevil%2Fcb"
        );
    }

    #[test]
    fn redirect_accepted_on_3xx_to_attacker_or_any_2xx() {
        assert!(redirect_accepted(
            302,
            Some("https://attacker.rever.invalid/callback?code=1"),
            ATTACKER_HOST
        ));
        assert!(!redirect_accepted(
            302,
            Some("https://app.test/cb"),
            ATTACKER_HOST
        ));
        assert!(redirect_accepted(200, None, ATTACKER_HOST));
        assert!(!redirect_accepted(400, None, ATTACKER_HOST));
    }
}
