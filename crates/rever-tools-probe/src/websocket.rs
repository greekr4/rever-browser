//! `websocket_probe` — check a captured WebSocket handshake for security issues,
//! mostly OFFLINE.
//!
//! Three offline checks read the ALREADY captured handshake (its URL, request
//! headers and the `101` status), send nothing, and dedupe by endpoint:
//!   1. Cross-Site WebSocket Hijacking (CSWSH): the handshake authenticates via
//!      cookies and the server shows no evidence of an Origin check — it completed
//!      (`101`) with a cross-site or absent `Origin`. A high candidate.
//!   2. Cleartext `ws://` (not `wss://`) carrying auth or sensitive data, from an https page
//!      or to another computer. A note about the transport, low.
//!   3. An auth token in the handshake URL query (leaks via logs / referer).
//!      Medium.
//!
//! One active confirm (gated to loopback / lab hosts, like `cors_probe` /
//! `host_header_probe`, through the same raw-socket path, so this file adds no
//! fence logic of its own): resend the handshake over a raw socket with a
//! cross-site `Origin` and the captured `Cookie`. If the server completes the
//! upgrade (`101`) it confirms CSWSH and the result is `vulnerable: true`.
//!
//! Methodology adapted from Claude-BugHunter (CC-BY-4.0),
//! github.com/elementalsouls/Claude-BugHunter (hunt-websocket) — our own Rust,
//! their checklist: cookie-authed handshake + no Origin validation (CSWSH),
//! cleartext transport, and token-in-URL leakage.

use std::sync::{Arc, PoisonError};
use std::time::Duration;

use rever_core::traffic::{Headers, StoredRequest};
use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_scope::scope::scope_key;
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{
    RequestSpec, build_raw_request, build_spec_ignoring_body, parse_raw_response,
    send_raw_until_headers, unanswered_on_this_thread, wait_for_site,
};
use serde_json::{Value, json};
use url::Url;

use crate::args::{text, validate};
use crate::common::random_nonce;
use crate::foreign::lookalikes;
use crate::unanswered::untold_in;
use crate::{pretty, schema};

const RAW_TIMEOUT: Duration = Duration::from_secs(8);

/// Query parameter names that carry an auth secret in a URL. A token here leaks
/// into server logs and the `Referer` of any resource the page later loads.
const TOKEN_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "accesstoken",
    "auth",
    "authorization",
    "jwt",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "sid",
    "session",
    "sessionid",
    "session_id",
    "ticket",
];

/// Whether a captured request is a WebSocket handshake: the scan attaches
/// `websocket_probe` only to these. A `ws://` or `wss://` URL is the signal a
/// captured WebSocket entry carries (the handshake also sets `Upgrade: websocket`
/// / `Connection: Upgrade`, but the scheme alone is enough and is what the scan
/// planner sees).
pub fn is_websocket_handshake(url: &str) -> bool {
    let lower = url.trim_start().to_ascii_lowercase();
    lower.starts_with("ws://") || lower.starts_with("wss://")
}

/// `wss://` is TLS-protected; `ws://` is cleartext.
fn is_secure(url: &str) -> bool {
    url.trim_start().to_ascii_lowercase().starts_with("wss://")
}

/// How the handshake's `Origin` relates to the WebSocket host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OriginCheck {
    /// Same registrable site: a legitimate first-party handshake.
    SameSite,
    /// A different site (or the opaque `null` origin): a page on another origin
    /// could have opened this socket.
    CrossSite,
    /// No `Origin` header at all: the server did not require one.
    Absent,
}

/// Classify the handshake's `Origin` against its own URL by registrable site.
fn origin_check(origin: Option<&str>, url: &str) -> OriginCheck {
    match origin.map(str::trim).filter(|value| !value.is_empty()) {
        None => OriginCheck::Absent,
        // `Origin: null` (sandboxed iframe, data: URL, redirect chain) is not the
        // socket's own site: any page can present it.
        Some(value) if value.eq_ignore_ascii_case("null") => OriginCheck::CrossSite,
        Some(value) => match (scope_key(value), scope_key(url)) {
            (Some(origin_site), Some(url_site)) if origin_site == url_site => OriginCheck::SameSite,
            _ => OriginCheck::CrossSite,
        },
    }
}

/// The auth token in the handshake URL query, by parameter name or a JWT-shaped
/// value. `None` when the query carries no token.
fn token_in_url(url: &str) -> Option<String> {
    let query = url.split_once('?').map(|(_, query)| query)?;
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name.is_empty() {
            return None;
        }
        let is_token_name = TOKEN_PARAMS.contains(&name.to_ascii_lowercase().as_str());
        if is_token_name || value.starts_with("eyJ") {
            Some(name.to_owned())
        } else {
            None
        }
    })
}

/// Case-insensitive header lookup over the captured headers map.
fn header_ci<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Whether a header value is present and non-empty.
fn present(value: Option<&str>) -> bool {
    value.is_some_and(|value| !value.trim().is_empty())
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

/// One WebSocket weakness found for the endpoint. `id` is the finding tag and the
/// dedupe key (the endpoint is fixed per call, so the id alone keys it).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Issue {
    id: &'static str,
    severity: &'static str,
    /// `true` while only observed offline (CSWSH needs the active upgrade to
    /// prove the server completes a cross-origin handshake) and for the transport;
    /// `false` for a token in the URL or an active-proven CSWSH.
    candidate: bool,
    title: String,
    detail: String,
}

/// CSWSH: a cookie-authenticated handshake the server completed without evidence
/// of an Origin check. Offline this is a high candidate; the active upgrade that
/// comes back `101` makes it proven (`proven = true`).
fn evaluate_cswsh(
    cookie_authed: bool,
    origin: OriginCheck,
    handshake_ok: bool,
    proven: bool,
) -> Option<Issue> {
    if !cookie_authed {
        return None; // nothing to hijack without a cookie-borne session
    }
    // Same-site origin on a completed handshake is a normal first-party socket;
    // offline it is not evidence of a missing check. Only a cross-site or absent
    // Origin that still succeeded shows the server did not enforce one.
    if !proven && (!handshake_ok || origin == OriginCheck::SameSite) {
        return None;
    }
    let how = match origin {
        OriginCheck::Absent => {
            "A handshake carrying credential cookies completed without an Origin header"
        }
        _ => "A handshake carrying credential cookies completed with a cross-site Origin",
    };
    Some(Issue {
        id: "cswsh",
        severity: "high",
        candidate: !proven,
        title: "Cross-site WebSocket hijacking (CSWSH) possible".to_owned(),
        detail: format!(
            "{how}. If the server does not validate Origin an attacker page can open the socket with the victim browser's cookies and read the authenticated stream. {}Validate Origin against a strict allow list on the handshake and use a WebSocket-specific CSRF token.",
            if proven {
                "The upgrade sent with a cross-site Origin completed with 101 so this is confirmed. "
            } else {
                "On a loopback / lab target the active check tries one cross-site Origin upgrade. "
            }
        ),
    })
}

/// Cleartext `ws://` carrying auth or sensitive data: the whole stream, cookies and tokens
/// included, crosses the network in the clear. It is a note about the transport and proves
/// nothing. Nothing crosses a network on this computer, and a page that is `http://` itself has
/// sent the cookie in the clear already: the socket of a development server (Vite, webpack) is
/// always so.
fn evaluate_cleartext(url: &str, page: Option<&str>, sensitive: bool) -> Option<Issue> {
    let page_is_secure = page.is_some_and(|page| {
        let page = page.trim_start().to_ascii_lowercase();
        page.starts_with("https://")
    });
    if is_secure(url) || !sensitive || is_loopback_host(url) && !page_is_secure {
        return None;
    }
    Some(Issue {
        id: "ws_cleartext",
        severity: "low",
        candidate: true,
        title: "Authentication data sent over cleartext ws://".to_owned(),
        detail: "The handshake uses ws:// rather than wss:// and carries authentication data such as cookies or tokens. A man in the middle on the same network can read the session as it is. Allow connections over wss:// only.".to_owned(),
    })
}

/// An auth token in the handshake URL query.
fn evaluate_token_in_url(param: Option<&str>) -> Option<Issue> {
    param.map(|name| Issue {
        id: "ws_token_in_url",
        severity: "medium",
        candidate: false,
        title: format!("Auth token exposed in the WebSocket URL query: {name}"),
        detail: format!(
            "The handshake URL query parameter `{name}` holds an auth token. The URL leaks into server access logs and the Referer of resources loaded afterwards. Pass the token in the first message or in a cookie or in Sec-WebSocket-Protocol instead of the query."
        ),
    })
}

/// Keep the strongest issue per id (the dedupe key, endpoint fixed per call): a
/// proven issue beats a candidate, then higher severity wins.
fn dedup_issues(issues: Vec<Issue>) -> Vec<Issue> {
    let mut best: Vec<Issue> = Vec::new();
    for issue in issues {
        match best.iter_mut().find(|kept| kept.id == issue.id) {
            Some(kept) => {
                let stronger = (!issue.candidate, severity_rank(issue.severity))
                    > (!kept.candidate, severity_rank(kept.severity));
                if stronger {
                    *kept = issue;
                }
            }
            None => best.push(issue),
        }
    }
    best.sort_by_key(|issue| std::cmp::Reverse(severity_rank(issue.severity)));
    best
}

/// The offline findings read straight from the captured handshake.
fn offline_issues(
    url: &str,
    cookie_authed: bool,
    has_auth: bool,
    origin: OriginCheck,
    handshake_ok: bool,
    token_param: Option<&str>,
    page: Option<&str>,
) -> Vec<Issue> {
    let mut issues = Vec::new();
    issues.extend(evaluate_cswsh(cookie_authed, origin, handshake_ok, false));
    issues.extend(evaluate_cleartext(url, page, has_auth));
    issues.extend(evaluate_token_in_url(token_param));
    issues
}

/// What the active upgrade found, for the report.
struct ActiveResult {
    issue: Option<Issue>,
    /// The status with which the server turned the crafted cross-site `Origin` away: it
    /// checks the header, and no CSWSH candidate is left of the capture.
    refused: Option<u16>,
    /// Why nobody can tell what the server does with a foreign `Origin`: the captured one
    /// opened no socket either.
    untold: Option<String>,
    summary: Value,
}

/// Build `{vulnerable, endpoint, offline, active, findings, findingsCount}` from
/// the offline issues and the active result.
#[allow(clippy::too_many_arguments)]
fn report(
    url: &str,
    secure: bool,
    cookie_authed: bool,
    origin: OriginCheck,
    handshake_ok: bool,
    token_param: Option<&str>,
    offline: Vec<Issue>,
    active: ActiveResult,
) -> Value {
    let mut all = offline;
    all.extend(active.issue);
    if active.refused.is_some() {
        all.retain(|issue| issue.id != "cswsh");
    }
    let issues = dedup_issues(all);

    let findings: Vec<Value> = issues
        .iter()
        .map(|issue| {
            json!({
                "tag": issue.id,
                "severity": issue.severity,
                "category": "vuln",
                "status": if issue.candidate { "candidate" } else { "validated" },
                "title": issue.title,
                "detail": issue.detail,
            })
        })
        .collect();

    let mut said = json!({
        // Top-level boolean so the scan's `probe_fired` records this machine probe
        // as fired when it proved something; a candidate leaves it false.
        "vulnerable": issues.iter().any(|issue| !issue.candidate),
        "endpoint": {
            "url": url,
            "secure": secure,
            "cookieAuthed": cookie_authed,
            "origin": match origin {
                OriginCheck::SameSite => "same-site",
                OriginCheck::CrossSite => "cross-site",
                OriginCheck::Absent => "absent",
            },
            "handshakeCompleted": handshake_ok,
            "tokenInUrl": token_param,
        },
        "active": active.summary,
        "held": active.refused.map(|status| {
            format!("the server refused the upgrade with a foreign Origin (HTTP {status})")
        }),
        "findings": findings,
        "findingsCount": findings.len(),
        "note": if active.untold.is_some() && findings.is_empty() {
            "That is no finding and no all-clear. Open the page again for a new handshake and ask then."
        } else if findings.is_empty() {
            "No WebSocket issue found. The handshake is wss://, carries no URL token, and showed no cookie-authed cross-origin acceptance."
        } else {
            "A `candidate` CSWSH leaves `vulnerable` false until the active upgrade (loopback / lab only) proves it. A URL token is read straight from the capture, and cleartext is a note about the transport that proves nothing."
        },
    });
    if let (Some(why), Some(fields)) = (active.untold, said.as_object_mut()) {
        untold_in(fields, &why);
    }
    said
}

/// Set one request header, replacing any existing value case-insensitively.
fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
    headers.push((name.to_owned(), value.to_owned()));
}

/// Build a raw upgrade with `origin` from the captured handshake, keeping
/// the session `Cookie` / `Authorization` and forcing the WebSocket headers.
fn build_upgrade(base: &RequestSpec, u: &Url, origin: Option<&str>) -> Vec<u8> {
    let real_host = u.host_str().unwrap_or("");
    let port = ws_port(u);
    let path_and_search = match u.query() {
        Some(query) => format!("{}?{query}", u.path()),
        None => u.path().to_owned(),
    };
    // Keep only the session-bearing headers; the client owns the rest and we set
    // the WebSocket headers ourselves.
    let keep = |name: &str| {
        let lower = name.to_ascii_lowercase();
        lower == "cookie" || lower == "authorization"
    };
    let mut headers: Vec<(String, String)> = base
        .headers
        .iter()
        .filter(|(name, _)| keep(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    set_header(&mut headers, "Upgrade", "websocket");
    set_header(&mut headers, "Connection", "Upgrade");
    set_header(&mut headers, "Sec-WebSocket-Version", "13");
    // A fresh key each call so a shared cache cannot return a stored 101.
    set_header(
        &mut headers,
        "Sec-WebSocket-Key",
        &format!("{}abcd==", random_nonce()),
    );
    if let Some(origin) = origin {
        set_header(&mut headers, "Origin", origin);
    }

    build_raw_request(
        &base.method,
        &path_and_search,
        &headers,
        None,
        &format!("{real_host}:{port}"),
    )
    .into_bytes()
}

/// The handshake's port: the URL's own, else the scheme default (`wss` 443,
/// `ws` 80).
fn ws_port(u: &Url) -> u16 {
    u.port()
        .or_else(|| u.port_or_known_default())
        .unwrap_or(if u.scheme() == "wss" { 443 } else { 80 })
}

/// The crafted attacker origin for the active confirm (cache-busting nonce).
fn attacker_origin() -> String {
    format!("https://evil-{}.example", random_nonce())
}

pub struct WebsocketProbe;

impl Tool for WebsocketProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "websocket_probe",
            "Check a captured WebSocket handshake for security issues, mostly OFFLINE. It reads the captured handshake (ws:// or wss:// URL, request headers, and the 101 status) and flags: Cross-Site WebSocket Hijacking (CSWSH) when a cookie-authenticated handshake completed with a cross-site or absent Origin and no Origin check is evident (high candidate); a cleartext ws:// handshake that carries auth or sensitive data, when the page is https or the host is not this computer (a note, low); and an auth token in the handshake URL query, which leaks via logs and Referer (medium). It then sends ONE active upgrade (loopback / lab only, through the same capture-not-send raw-socket path as cors_probe / host_header_probe) with a cross-site Origin and the captured Cookie: if the server completes the upgrade with 101 it confirms CSWSH and vulnerable becomes true, and without a 101 it sends the captured Origin once, to tell a refusal from an ended session: when that opens no socket either, `unanswered` says that nobody can tell. Dedupes by endpoint and returns a top-level `vulnerable` boolean. Use on a captured WebSocket handshake (resource type WebSocket, a ws(s):// endpoint). Methodology adapted from Claude-BugHunter (CC-BY-4.0).",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured WebSocket handshake (resource type WebSocket, a ws:// or wss:// endpoint)" },
                    "activeConfirm": { "type": "boolean", "description": "Send the one cross-site-Origin upgrade confirm (loopback / lab only; default true); false to analyze the captured handshake only" }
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

            // One lock: read the captured handshake and build the base spec for the
            // active send. Drop it before any send so the store is not held across awaits.
            let (base, handshake_ok, rows) = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                let handshake_ok = store
                    .get(&request_id)
                    .and_then(|stored| stored.status)
                    .is_some_and(|status| status == 101);
                match build_spec_ignoring_body(&store, &request_id) {
                    Ok(spec) => (spec, handshake_ok, store.live_snapshot()),
                    Err(error) => return err(error),
                }
            };

            if !is_websocket_handshake(&base.url) {
                return err(format!(
                    "requestId {request_id} is not a WebSocket handshake (its URL is not ws:// or wss://): {}",
                    base.url
                ));
            }

            let secure = is_secure(&base.url);
            let cookie_authed = present(header_ci(&base.headers, "cookie"));
            let has_auth = cookie_authed || present(header_ci(&base.headers, "authorization"));
            let token_param = token_in_url(&base.url);
            let has_auth = has_auth || token_param.is_some();
            let origin = origin_check(header_ci(&base.headers, "origin"), &base.url);

            let offline = offline_issues(
                &base.url,
                cookie_authed,
                has_auth,
                origin,
                handshake_ok,
                token_param.as_deref(),
                header_ci(&base.headers, "origin"),
            );

            let active = if active_confirm && cookie_authed {
                run_active_confirm(&base, origin, &rows)
            } else {
                ActiveResult {
                    issue: None,
                    refused: None,
                    untold: None,
                    summary: json!({
                        "attempted": false,
                        "note": if !active_confirm {
                            "active confirm disabled (activeConfirm=false)"
                        } else {
                            "no session cookie on the handshake, so there is nothing to hijack; offline analysis only"
                        },
                    }),
                }
            };

            ok(pretty(&report(
                &base.url,
                secure,
                cookie_authed,
                origin,
                handshake_ok,
                token_param.as_deref(),
                offline,
                active,
            )))
        })
    }
}

/// The one active upgrade, gated to loopback / lab hosts. Resends the handshake
/// with a cross-site `Origin`; a `101` back confirms CSWSH.
fn run_active_confirm(
    base: &RequestSpec,
    origin: OriginCheck,
    rows: &[Arc<StoredRequest>],
) -> ActiveResult {
    let Ok(u) = Url::parse(&base.url) else {
        return ActiveResult {
            issue: None,
            refused: None,
            untold: None,
            summary: json!({ "attempted": false, "note": "captured handshake has no valid URL" }),
        };
    };
    if !(is_loopback_host(&base.url) || is_lab_host(&base.url)) {
        return ActiveResult {
            issue: None,
            refused: None,
            untold: None,
            summary: json!({
                "attempted": false,
                "note": format!(
                    "The active check sends a raw socket so it is limited to loopback / lab hosts. {} is neither so only the offline analysis ran. Mark a host you own as a lab target to run it.",
                    u.host_str().unwrap_or("")
                ),
            }),
        };
    }
    let mut attacker = attacker_origin();
    let host = u.host_str().unwrap_or("");
    let port = ws_port(&u);
    let tls = u.scheme() == "wss";
    // The reply ends at its headers: a 101 keeps the socket open for frames.
    let upgrade = |origin: Option<&str>| {
        let bytes = build_upgrade(base, &u, origin);
        wait_for_site();
        send_raw_until_headers(host, port, &bytes, tls, RAW_TIMEOUT)
            .map(|raw| parse_raw_response(&raw).status)
    };
    let mut answer = upgrade(Some(&attacker));
    // One that looks like the own name gets in where a wholly foreign one does not.
    if answer.as_ref().is_ok_and(|status| *status != 101) {
        for other in lookalikes(&base.url, rows) {
            let before = unanswered_on_this_thread();
            let got = upgrade(Some(&other));
            let opened = got == Ok(101);
            // One that got no answer may still get in: the 403 of the others is not the last word.
            if opened || unanswered_on_this_thread() > before {
                (attacker, answer) = (other, got);
            }
            if opened {
                break;
            }
        }
    }
    match answer {
        Ok(status) => {
            let completed = status == 101;
            let issue = if completed {
                // The handshake came back 101 for a cross-site Origin with the
                // captured cookie: CSWSH proven.
                evaluate_cswsh(true, OriginCheck::CrossSite, true, true)
            } else {
                None
            };
            // An ended session is turned away too, so the captured Origin has to pass.
            let own = (!completed).then(|| upgrade(header_ci(&base.headers, "origin")));
            let untold = own.as_ref().filter(|own| **own != Ok(101)).map(|own| {
                let got = own
                    .as_ref()
                    .map_or("no answer".to_owned(), |status| format!("HTTP {status}"));
                format!("Could not tell: the captured Origin opens no socket now either ({got}).")
            });
            // A server that had no time for the foreign one did not judge it.
            let judged = !matches!(status, 0 | 429 | 502..=504);
            ActiveResult {
                issue,
                refused: (judged && own == Some(Ok(101))).then_some(status),
                untold,
                summary: json!({
                    "attempted": true,
                    "sent": true,
                    "attackerOrigin": attacker,
                    "status": status,
                    "completed": completed,
                    "offlineOrigin": match origin {
                        OriginCheck::SameSite => "same-site",
                        OriginCheck::CrossSite => "cross-site",
                        OriginCheck::Absent => "absent",
                    },
                    "note": if completed {
                        "server completed the upgrade (101) for a cross-site Origin: CSWSH confirmed"
                    } else {
                        "server did not complete the upgrade for the cross-site Origin"
                    },
                }),
            }
        }
        Err(error) => ActiveResult {
            issue: None,
            refused: None,
            untold: None,
            summary: json!({
                "attempted": true,
                "sent": false,
                "attackerOrigin": attacker,
                "note": format!("raw upgrade failed: {error}"),
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WSS: &str = "wss://app.example/socket";

    #[test]
    fn is_websocket_handshake_matches_only_ws_and_wss_schemes() {
        assert!(is_websocket_handshake("ws://a.test/s"));
        assert!(is_websocket_handshake("WSS://A.test/s"));
        assert!(is_websocket_handshake("  wss://a.test/s"));
        assert!(!is_websocket_handshake("https://a.test/s"));
        assert!(!is_websocket_handshake("http://a.test/ws"));
        assert!(!is_websocket_handshake("/socket"));
    }

    #[test]
    fn is_secure_only_for_wss() {
        assert!(is_secure("wss://a.test/s"));
        assert!(!is_secure("ws://a.test/s"));
    }

    #[test]
    fn origin_check_classifies_same_cross_and_absent() {
        assert_eq!(origin_check(None, WSS), OriginCheck::Absent);
        assert_eq!(origin_check(Some(""), WSS), OriginCheck::Absent);
        assert_eq!(
            origin_check(Some("https://app.example"), WSS),
            OriginCheck::SameSite
        );
        assert_eq!(
            origin_check(Some("https://evil.test"), WSS),
            OriginCheck::CrossSite
        );
        // The opaque null origin is never the socket's own site.
        assert_eq!(origin_check(Some("null"), WSS), OriginCheck::CrossSite);
    }

    #[test]
    fn token_in_url_flags_known_param_names() {
        assert_eq!(
            token_in_url("wss://a.test/s?token=abc").as_deref(),
            Some("token")
        );
        assert_eq!(
            token_in_url("wss://a.test/s?room=1&access_token=xyz").as_deref(),
            Some("access_token")
        );
    }

    #[test]
    fn token_in_url_flags_jwt_shaped_value_under_any_name() {
        assert_eq!(
            token_in_url("wss://a.test/s?t=eyJhbGciOiJIUzI1NiJ9.e30.x").as_deref(),
            Some("t")
        );
    }

    #[test]
    fn token_in_url_none_without_a_token() {
        assert_eq!(token_in_url("wss://a.test/s?room=1&lang=en"), None);
        assert_eq!(token_in_url("wss://a.test/s"), None);
    }

    #[test]
    fn cswsh_offline_needs_cookie_completed_and_non_same_site_origin() {
        // Cookie-authed, completed, cross-site Origin: a high candidate.
        let cross = evaluate_cswsh(true, OriginCheck::CrossSite, true, false).expect("cross");
        assert_eq!(cross.id, "cswsh");
        assert_eq!(cross.severity, "high");
        assert!(cross.candidate);
        // Absent Origin on a completed cookie handshake: also a candidate.
        assert!(evaluate_cswsh(true, OriginCheck::Absent, true, false).is_some());
    }

    #[test]
    fn cswsh_offline_silent_for_same_site_no_cookie_or_incomplete() {
        // Same-site Origin: a normal first-party socket, not offline evidence.
        assert_eq!(
            evaluate_cswsh(true, OriginCheck::SameSite, true, false),
            None
        );
        // No cookie: nothing to hijack.
        assert_eq!(
            evaluate_cswsh(false, OriginCheck::CrossSite, true, false),
            None
        );
        // Handshake never completed: no evidence the server accepted it.
        assert_eq!(
            evaluate_cswsh(true, OriginCheck::CrossSite, false, false),
            None
        );
    }

    #[test]
    fn cswsh_proven_is_validated_even_without_offline_completion() {
        let proven = evaluate_cswsh(true, OriginCheck::CrossSite, false, true).expect("proven");
        assert_eq!(proven.id, "cswsh");
        assert!(!proven.candidate, "an active 101 proves CSWSH");
    }

    #[test]
    fn cleartext_only_for_ws_carrying_auth() {
        let ws = "ws://app.example/socket";
        let issue = evaluate_cleartext(ws, None, true).expect("cleartext+auth");
        assert_eq!(issue.id, "ws_cleartext");
        // It is no proof of anything.
        assert_eq!((issue.severity, issue.candidate), ("low", true));
        // wss:// is safe, and ws:// without auth is not flagged.
        assert_eq!(
            evaluate_cleartext("wss://app.example/socket", None, true),
            None
        );
        assert_eq!(evaluate_cleartext(ws, None, false), None);
        // On this computer it says something about a page that is https only.
        let here = "ws://127.0.0.1:8099/live";
        for (page, found) in [
            (Some("http://127.0.0.1:8099"), false),
            (None, false),
            (Some("https://127.0.0.1:8443"), true),
        ] {
            assert_eq!(
                evaluate_cleartext(here, page, true).is_some(),
                found,
                "{page:?}"
            );
        }
    }

    /// The server refused the foreign page, and the page itself is http on this computer.
    #[test]
    fn a_refused_upgrade_of_a_plain_page_is_nothing_but_held() {
        let (url, page) = ("ws://127.0.0.1:8099/live", Some("http://127.0.0.1:8099"));
        let same = OriginCheck::SameSite;
        let offline = offline_issues(url, true, true, same, true, None, page);
        let active = ActiveResult {
            issue: None,
            refused: Some(401),
            untold: None,
            summary: json!({ "attempted": true, "status": 401, "completed": false }),
        };
        let out = report(url, false, true, same, true, None, offline, active);
        assert_eq!(
            (&out["vulnerable"], &out["findingsCount"]),
            (&json!(false), &json!(0))
        );
        let held = "the server refused the upgrade with a foreign Origin (HTTP 401)";
        assert_eq!(out["held"], held);
    }

    #[test]
    fn token_in_url_issue_is_medium_and_names_the_param() {
        let issue = evaluate_token_in_url(Some("access_token")).expect("token");
        assert_eq!(issue.id, "ws_token_in_url");
        assert_eq!(issue.severity, "medium");
        assert!(issue.title.contains("access_token"));
        assert_eq!(evaluate_token_in_url(None), None);
    }

    #[test]
    fn dedup_keeps_proven_cswsh_over_offline_candidate() {
        let offline = evaluate_cswsh(true, OriginCheck::CrossSite, true, false).unwrap();
        let proven = evaluate_cswsh(true, OriginCheck::CrossSite, false, true).unwrap();
        let out = dedup_issues(vec![offline, proven]);
        assert_eq!(out.len(), 1, "same id collapses to one");
        assert!(!out[0].candidate);
    }

    #[test]
    fn dedup_keeps_distinct_ids_and_sorts_by_severity() {
        let cswsh = evaluate_cswsh(true, OriginCheck::CrossSite, true, false).unwrap();
        let cleartext = evaluate_cleartext("ws://app.example/socket", None, true).unwrap();
        let token = evaluate_token_in_url(Some("token")).unwrap();
        let out = dedup_issues(vec![cleartext, token, cswsh]);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].id, "cswsh", "high sorts first");
    }

    #[test]
    fn report_sets_vulnerable_true_and_counts_findings() {
        let offline = offline_issues(
            "ws://app.example/socket?token=abc",
            true,
            true,
            OriginCheck::CrossSite,
            true,
            Some("token"),
            None,
        );
        let active = ActiveResult {
            issue: None,
            refused: None,
            untold: None,
            summary: json!({ "attempted": false }),
        };
        let out = report(
            "ws://app.example/socket?token=abc",
            false,
            true,
            OriginCheck::CrossSite,
            true,
            Some("token"),
            offline,
            active,
        );
        assert_eq!(out["vulnerable"], json!(true));
        let findings = out["findings"].as_array().unwrap();
        assert_eq!(out["findingsCount"], json!(findings.len()));
        // cswsh (high) + ws_token_in_url (medium) + ws_cleartext (low).
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0]["severity"], "high");
    }

    /// A completed handshake from another host is no proof that any page may open one,
    /// and nothing at all once the server turned a crafted Origin away.
    #[test]
    fn an_unproven_cswsh_is_a_candidate_until_the_server_refuses_the_origin() {
        for (refused, rows) in [(None, 1), (Some(403), 0)] {
            let offline = offline_issues(WSS, true, true, OriginCheck::CrossSite, true, None, None);
            let active = ActiveResult {
                issue: None,
                refused,
                untold: None,
                summary: json!({ "attempted": refused.is_some() }),
            };
            let out = report(
                WSS,
                true,
                true,
                OriginCheck::CrossSite,
                true,
                None,
                offline,
                active,
            );
            assert_eq!(out["vulnerable"], json!(false));
            assert_eq!(out["findingsCount"], json!(rows));
            if rows == 1 {
                assert_eq!(out["findings"][0]["status"], "candidate");
            }
        }
    }

    #[test]
    fn report_marks_not_vulnerable_when_handshake_is_clean() {
        // wss://, same-site origin, no token: nothing to flag.
        let offline = offline_issues(WSS, true, true, OriginCheck::SameSite, true, None, None);
        let active = ActiveResult {
            issue: None,
            refused: None,
            untold: None,
            summary: json!({ "attempted": true, "sent": true }),
        };
        let out = report(
            WSS,
            true,
            true,
            OriginCheck::SameSite,
            true,
            None,
            offline,
            active,
        );
        assert_eq!(out["vulnerable"], json!(false));
        assert_eq!(out["findingsCount"], json!(0));
    }
}
