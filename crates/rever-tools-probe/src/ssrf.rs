//! `ssrf_probe` — decide whether a URL-bearing parameter makes the SERVER fetch
//! an attacker-chosen address (Server-Side Request Forgery). Two stages:
//!
//! 1. Offline: read the captured request for an SSRF-prone parameter
//!    (url/uri/dest/target/fetch/feed/proxy/webhook/... see [`is_ssrf_param`])
//!    whose value is, or can be, a URL the server dereferences. That is a
//!    candidate (medium).
//! 2. In-band confirm (loopback / lab hosts ONLY for the active fetch): set the
//!    parameter to an internal / metadata target and replay once over a raw
//!    socket, with a benign external control for comparison. Confirmation is read
//!    from the application's OWN response only: internal content reflected back, a
//!    clear status differential against the control, or an error that discloses an
//!    internal fetch. The signal is reproduced against a new reading of the control
//!    before promotion. No out-of-band / collaborator / callback host is ever used.
//!
//! The active fetch fires ONLY when the TARGET host is loopback or a lab host
//! (the same `is_loopback_host` / `is_lab_host` fence as `race_probe` and
//! `open_redirect_probe`), so a production server is never made to reach into its
//! own internal network. On any other target the probe sends nothing and records
//! a candidate note.
//!
//! Distinct from `open_redirect_probe`: an open redirect is a 3xx `Location`
//! sending the BROWSER off-site; SSRF is the SERVER itself fetching the value.
//! A 3xx that merely reflects the payload into `Location` is NOT an SSRF signal.
//!
//! Output carries a top-level `vulnerable` boolean (true only when confirmed).

use std::time::Duration;

use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{
    build_raw_request, build_request_spec, parse_raw_response, restore_marker, send_raw_over_socket,
};
use serde_json::{Value, json};
use url::Url;

use crate::args::{text, validate};
use crate::common::{
    apply_payload, field_name, is_form_urlencoded, json_fields, mark_param, param_value,
};
use crate::{pretty, schema};

const RAW_TIMEOUT: Duration = Duration::from_secs(8);

/// A benign external control the server would try to fetch but which carries no
/// internal content, so the internal target's response can be compared against a
/// baseline. It is not a collaborator: nothing listens on it and no out-of-band
/// signal is read, it is a non-resolving placeholder host used only for the
/// in-band status differential.
const CONTROL_URL: &str = "http://control.reverorp.example/";

/// Internal / metadata targets the active fetch points the parameter at. The
/// cloud metadata IP is the canonical SSRF confirmation; the loopback forms catch
/// a server that proxies to its own host.
const METADATA_URL: &str = "http://169.254.169.254/latest/meta-data/";
const LOOPBACK_URL: &str = "http://127.0.0.1/";
const IPV6_LOOPBACK_URL: &str = "http://[::1]/";

/// Parameter names that commonly carry a URL the server dereferences. Narrower
/// in intent than a redirect list: these name a server-side fetch target, not a
/// browser navigation target. `callback` is included for the server-fetched-URL
/// sense (a webhook-style callback), not a JS callback name.
pub fn is_ssrf_param(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "url"
            | "uri"
            | "dest"
            | "destination"
            | "target"
            | "redirect_to"
            | "fetch"
            | "feed"
            | "host"
            | "port"
            | "to"
            | "out"
            | "view"
            | "dir"
            | "path"
            | "image"
            | "imageurl"
            | "img"
            | "source"
            | "src"
            | "callback"
            | "webhook"
            | "proxy"
            | "remote"
            | "link"
            | "domain"
            | "site"
            | "open"
            | "api"
    )
}

/// Whether a parameter value is, or can be, a URL the server would fetch: an
/// absolute URL with a fetchable scheme, a scheme-relative `//host/...`, or a
/// bare `host[:port]`. A relative path (`/x`), a plain word, or a non-fetch
/// scheme (`javascript:`, `data:`, `mailto:`) is not.
pub fn looks_like_url_value(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    if let Ok(u) = Url::parse(v) {
        return match u.scheme() {
            // file:// is server-fetchable and host-less; the others need a host.
            "file" => true,
            "http" | "https" | "ftp" | "gopher" | "dict" => u.host_str().is_some(),
            _ => false,
        };
    }
    if let Some(rest) = v.strip_prefix("//") {
        return host_like(rest.split(['/', '?', '#']).next().unwrap_or(""));
    }
    if !v.starts_with('/') && !v.contains(char::is_whitespace) {
        return host_like(v.split(['/', '?', '#']).next().unwrap_or(""));
    }
    false
}

/// Whether `hostport` is a plausible network host: `localhost`, an IP literal
/// (v4, or v6 in brackets), or a dotted domain. A bare word with no dot is not.
fn host_like(hostport: &str) -> bool {
    if hostport.is_empty() {
        return false;
    }
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        match stripped.split_once(']') {
            Some((inner, _)) => inner,
            None => return false,
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => h,
            _ => hostport,
        }
    };
    if host.is_empty() {
        return false;
    }
    let h = host.to_ascii_lowercase();
    if h == "localhost" || h.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    h.contains('.')
        && !h.starts_with('.')
        && !h.ends_with('.')
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// SSRF-prone parameter names the request carries whose value already looks like
/// a server-fetched URL (query first, then body). This is the narrow matcher: a
/// parameter whose name is in [`is_ssrf_param`] but whose value is not URL-like
/// is left out, so a plain `redirect=/home` (an open-redirect concern) is not
/// treated as SSRF.
pub fn ssrf_url_params(url: &str, body: Option<&str>) -> Vec<String> {
    let mut names = Vec::new();
    let mut consider = |name: String, value: &str| {
        if is_ssrf_param(field_name(&name)) && looks_like_url_value(value) && !names.contains(&name)
        {
            names.push(name);
        }
    };
    if let Ok(parsed) = Url::parse(url) {
        for (name, value) in parsed.query_pairs() {
            consider(name.into_owned(), &value);
        }
    }
    if let Some(fields) = body.and_then(json_fields) {
        for (name, value) in fields {
            consider(name, &value);
        }
    } else if let Some(body) = body {
        for pair in body.split('&') {
            if let Some((name, value)) = pair.split_once('=') {
                consider(name.to_owned(), value);
            }
        }
    }
    names
}

/// One raw-socket reply reduced to what the in-band decision reads.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FetchReply {
    status: u16,
    body: String,
}

/// The in-band signal that the server fetched the internal target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Confirm {
    /// Internal / metadata content came back in the application's own response.
    ReflectedContent,
    /// An error disclosing that the server tried to reach the internal target.
    ErrorLeak,
    /// The internal target was reachable (2xx) while the external control was not.
    Differential,
    None,
}

/// Markers that a cloud metadata or internal-only resource was reflected into the
/// response body. Specific enough that a page does not print them on their own.
/// No marker is part of [`METADATA_URL`] itself: an app that echoes the address
/// it was asked to fetch (as good as every fetch error does) would otherwise read
/// as if it had returned the content.
fn body_leaks_internal(body: &str) -> bool {
    let b = body.to_ascii_lowercase();
    [
        "ami-id",
        "instance-id",
        "iam/security-credentials",
        "placement/availability-zone",
        "accesskeyid",
        "computemetadata",
        "metadata.google.internal",
        "ssh-public-keys",
    ]
    .iter()
    .any(|marker| b.contains(marker))
}

/// Whether the response is an error that names an internal fetch the server
/// attempted (connection refused to a private / metadata address, an unresolved
/// internal host). A 5xx alone is not enough, the internal target must be named.
fn error_discloses_fetch(_status: u16, body: &str) -> bool {
    let b = body.to_ascii_lowercase();
    let names_internal = b.contains("127.0.0.1")
        || b.contains("169.254.169.254")
        || b.contains("::1")
        || b.contains("localhost");
    let fetch_error = b.contains("connection refused")
        || b.contains("econnrefused")
        || b.contains("no route to host")
        || b.contains("failed to connect")
        || b.contains("could not resolve")
        || b.contains("name or service not known")
        || b.contains("connection timed out");
    // The fetch error decides, not the status: a 5xx alone never counted.
    fetch_error && names_internal
}

/// The in-band signal for one internal reply against the external control.
/// Content reflection is strongest, then an error that leaks the fetch, then a
/// clear reachable-vs-unreachable status differential. A non-2xx redirect that
/// merely echoes the payload is NOT a signal (that is open-redirect territory).
fn confirm_signal(internal: &FetchReply, control: &FetchReply) -> Confirm {
    if body_leaks_internal(&internal.body) && !body_leaks_internal(&control.body) {
        return Confirm::ReflectedContent;
    }
    if error_discloses_fetch(internal.status, &internal.body)
        && !error_discloses_fetch(control.status, &control.body)
    {
        return Confirm::ErrorLeak;
    }
    if internal.status != control.status
        && (200..300).contains(&internal.status)
        && !(200..300).contains(&control.status)
    {
        return Confirm::Differential;
    }
    Confirm::None
}

/// Whether two readings of the same internal target agree on a non-empty signal,
/// so a one-off fluke is not promoted to a confirmation.
fn reproduced(first: Confirm, second: Confirm) -> bool {
    first != Confirm::None && first == second
}

/// Whether the active internal fetch may fire against this target: only loopback
/// or an explicitly marked lab host, so a production server is never driven to
/// reach into its own internal network.
fn should_active_fetch(base_url: &str) -> bool {
    is_loopback_host(base_url) || is_lab_host(base_url)
}

/// The internal targets in the order to try them. The cloud metadata address is
/// the canonical confirmation, so it goes first, except on a loopback target:
/// that is this machine, where nothing answers at the metadata address but a
/// fetch to it waits for the app's own timeout. The loopback forms answer there
/// at once, so they come first and the probe stops at the first confirmation.
fn target_order(base_url: &str) -> [&'static str; 3] {
    let mut targets = [METADATA_URL, LOOPBACK_URL, IPV6_LOOPBACK_URL];
    if is_loopback_host(base_url) {
        targets.rotate_left(1);
    }
    targets
}

/// Replay `spec` once over a raw socket and reduce the reply to status + body.
fn raw_fetch(spec: &rever_tools_http::RequestSpec, u: &Url) -> Option<FetchReply> {
    let host = u.host_str()?;
    let port = u
        .port_or_known_default()
        .unwrap_or(if u.scheme() == "https" { 443 } else { 80 });
    let tls = u.scheme() == "https";
    let path_and_search = match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_owned(),
    };
    let headers: Vec<(String, String)> = spec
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
        &spec.method,
        &path_and_search,
        &headers,
        spec.body.as_deref(),
        &format!("{host}:{port}"),
    );
    let raw = send_raw_over_socket(host, port, payload.as_bytes(), tls, RAW_TIMEOUT).ok()?;
    let parsed = parse_raw_response(&raw);
    Some(FetchReply {
        status: parsed.status,
        body: parsed.body,
    })
}

/// Set the marked parameter to `payload` and replay once.
fn fetch_with(
    attack: &rever_tools_http::RequestSpec,
    base: &rever_tools_http::RequestSpec,
    payload: &str,
) -> Option<FetchReply> {
    let variant = apply_payload(attack, payload, is_form_urlencoded(base));
    let u = Url::parse(&variant.url).ok()?;
    raw_fetch(&variant, &u)
}

pub struct SsrfProbe;

impl Tool for SsrfProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "ssrf_probe",
            "Decide whether a URL-bearing parameter (url/uri/dest/target/fetch/feed/proxy/webhook/host/port/image/src/... see is_ssrf_param) makes the SERVER fetch an attacker-chosen address (Server-Side Request Forgery). Offline: finds an SSRF-prone parameter whose value is, or can be, a URL the server dereferences and reports it as a candidate. In-band confirm (ONE-plus-reproduce request, gated to loopback / lab hosts like race_probe): sets the parameter to an internal / metadata target (169.254.169.254, 127.0.0.1, [::1]) and replays over a raw socket with a benign external control for comparison; confirmation is read ONLY from the application's own response (internal content reflected, a clear status differential against the control, or an error disclosing an internal fetch) and is reproduced against a second reading of the control before promotion. NO out-of-band / collaborator / callback host is ever used. On a non-loopback target no active fetch is sent and a candidate note is left. Distinct from open_redirect_probe: an open redirect sends the browser off-site via a 3xx Location, SSRF is the server itself fetching the value, so a 3xx that merely echoes the payload is not an SSRF signal. Output carries a top-level `vulnerable` boolean (true only when confirmed in-band).",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured request carrying a URL-bearing parameter" },
                    "param": { "type": "string", "description": "The URL-bearing query or form parameter to test (defaults to the first one found)" }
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

            let present = ssrf_url_params(&base.url, base.body.as_deref());
            let param = match text(&args, "param") {
                Some(param) => param.to_owned(),
                None => match present.first() {
                    Some(param) => param.clone(),
                    None => {
                        return ok(pretty(&json!({
                            "vulnerable": false,
                            "verdict": "not_vulnerable",
                            "note": "this request carries no URL-bearing parameter whose value is a server-fetched URL (url/uri/dest/target/fetch/feed/proxy/webhook/host/port/image/src/...).",
                        })));
                    }
                },
            };
            let captured_value =
                param_value(&base.url, base.body.as_deref(), &param).unwrap_or_default();
            let value_is_url = looks_like_url_value(&captured_value);

            let lab = should_active_fetch(&base.url);
            let mut attack = base.clone();
            let marked = mark_param(&mut attack.url, &mut attack.body, &param);

            // In-band active confirm: loopback / lab only. Fetch the external
            // control, then each internal target once. On a signal, the target and
            // then the control again: outside, inside, inside, outside, so neither a
            // page that changed once nor one that alternates holds.
            let mut confirmed: Option<(&str, Confirm)> = None;
            let mut sent = 0usize;
            if lab
                && marked
                && value_is_url
                && let Some(mut control) = fetch_with(&attack, &base, CONTROL_URL)
            {
                sent += 1;
                for target in target_order(&base.url) {
                    let Some(first) = fetch_with(&attack, &base, target) else {
                        continue;
                    };
                    sent += 1;
                    let signal = confirm_signal(&first, &control);
                    if signal == Confirm::None {
                        continue;
                    }
                    let Some(second) = fetch_with(&attack, &base, target) else {
                        continue;
                    };
                    sent += 1;
                    let Some(outside) = fetch_with(&attack, &base, CONTROL_URL) else {
                        continue;
                    };
                    sent += 1;
                    control = outside;
                    let again = confirm_signal(&second, &control);
                    if reproduced(signal, again) {
                        confirmed = Some((target, signal));
                        break;
                    }
                }
            }

            let (vulnerable, verdict_str, severity, note) = match confirmed {
                Some((target, signal)) => (
                    true,
                    "confirmed",
                    "high",
                    format!(
                        "the {param} parameter made the server fetch the internal target {target}: {}. SSRF confirmed in-band from the application's own response (no out-of-band host used). dedup by (endpoint, param).",
                        describe(signal)
                    ),
                ),
                None if !value_is_url => (
                    false,
                    "not_vulnerable",
                    "none",
                    format!(
                        "the {param} value is not a server-fetched URL, so SSRF does not apply."
                    ),
                ),
                None if !lab => (
                    false,
                    "candidate",
                    "medium",
                    format!(
                        "the {param} value is a server-fetched URL but the internal request was not sent on a production target. Mark it a lab target to confirm in-band. dedup by (endpoint, param)."
                    ),
                ),
                None => (
                    false,
                    "candidate",
                    "medium",
                    format!(
                        "the {param} value is a server-fetched URL, but the internal fetch produced no in-band signal (the server may not have followed it). Candidate: confirm on a lab target. dedup by (endpoint, param)."
                    ),
                ),
            };

            let active_json = if !value_is_url {
                json!({ "sent": false, "note": "the parameter value is not a server-fetched URL." })
            } else if !lab {
                json!({
                    "sent": false,
                    "note": "active fetch skipped: not a loopback / lab host (the internal request is not sent on a production target). Mark it a lab target to confirm.",
                })
            } else if !marked {
                json!({ "sent": false, "note": "no parameter slot to inject." })
            } else {
                json!({
                    "sent": true,
                    "requests": sent,
                    "confirmedTarget": confirmed.map(|(t, _)| t),
                    "signal": confirmed.map(|(_, s)| describe(s)),
                })
            };

            ok(pretty(&json!({
                "vulnerable": vulnerable,
                "verdict": verdict_str,
                "param": param,
                "severity": severity,
                "offline": {
                    "capturedValue": captured_value,
                    "valueIsServerFetchedUrl": value_is_url,
                },
                "active": active_json,
                "note": note,
            })))
        })
    }
}

/// A short human label for a confirm signal, for the note.
fn describe(signal: Confirm) -> &'static str {
    match signal {
        Confirm::ReflectedContent => "internal / metadata content came back in the response",
        Confirm::ErrorLeak => "an error disclosed the internal fetch",
        Confirm::Differential => {
            "the internal target was reachable while the external control was not"
        }
        Confirm::None => "no signal",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_param_names_are_the_url_bearing_set() {
        for name in [
            "url",
            "uri",
            "dest",
            "destination",
            "target",
            "redirect_to",
            "fetch",
            "feed",
            "host",
            "port",
            "to",
            "out",
            "view",
            "dir",
            "path",
            "image",
            "imageUrl",
            "img",
            "source",
            "src",
            "callback",
            "webhook",
            "proxy",
            "remote",
            "link",
            "domain",
            "site",
            "open",
            "api",
            "URL",
        ] {
            assert!(is_ssrf_param(name), "{name} should be url-bearing");
        }
        // Names the open-redirect / reflection matchers own, not SSRF fetch names.
        for name in [
            "q", "id", "next", "return", "continue", "file", "page", "name",
        ] {
            assert!(!is_ssrf_param(name), "{name} should not be url-bearing");
        }
    }

    #[test]
    fn url_value_classification_accepts_fetchable_urls_and_hosts() {
        for value in [
            "http://169.254.169.254/latest/meta-data/",
            "https://internal.service.local/x",
            "//169.254.169.254/latest",
            "127.0.0.1:8080",
            "169.254.169.254",
            "internal.svc.cluster.local",
            "[::1]:80",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_x",
        ] {
            assert!(
                looks_like_url_value(value),
                "{value} should look like a URL"
            );
        }
    }

    #[test]
    fn url_value_classification_rejects_non_urls() {
        for value in [
            "",
            "/home",
            "/next/page",
            "hello",
            "12345",
            "javascript:alert(1)",
            "data:text/html,x",
            "mailto:a@b.com",
            "two words",
        ] {
            assert!(
                !looks_like_url_value(value),
                "{value} should not look like a URL"
            );
        }
    }

    #[test]
    fn ssrf_url_params_narrows_to_url_bearing_name_and_url_value() {
        // Name in the set AND value is a URL: included.
        assert_eq!(
            ssrf_url_params("https://x/p?url=http://169.254.169.254/&q=1", None),
            vec!["url".to_owned()]
        );
        // Name in the set but a relative value (open-redirect territory): excluded.
        assert!(ssrf_url_params("https://x/p?dest=/home", None).is_empty());
        // Name not in the set even with a URL value: excluded.
        assert!(ssrf_url_params("https://x/p?next=http://evil/", None).is_empty());
        // Body field is covered too.
        assert_eq!(
            ssrf_url_params(
                "https://x/p",
                Some("webhook=https://10.0.0.1/hook&name=bob")
            ),
            vec!["webhook".to_owned()]
        );
        let json = r#"{"name":"bob","hook":{"webhook":"https://10.0.0.1/h","dest":"/home"}}"#;
        assert_eq!(
            ssrf_url_params("https://x/p", Some(json)),
            vec!["/hook/webhook".to_owned()]
        );
        // The items of a list have the name of their list.
        let list = r#"{"hook":{"webhook":["https://10.0.0.1/h"]},"0":"https://10.0.0.1/n"}"#;
        assert_eq!(
            ssrf_url_params("https://x/p", Some(list)),
            vec!["/hook/webhook/0".to_owned()]
        );
    }

    #[test]
    fn open_redirect_is_not_mistaken_for_ssrf() {
        // A redirect param with a relative value is NOT an SSRF match.
        assert!(ssrf_url_params("https://x/login?redirect_to=/dashboard", None).is_empty());
        // A 3xx that reflects the payload into Location is not an SSRF signal:
        // confirm_signal reads only the body / status, not a redirect echo.
        let internal = FetchReply {
            status: 302,
            body: "redirecting to http://169.254.169.254/".to_owned(),
        };
        let control = FetchReply {
            status: 302,
            body: "redirecting to http://control.reverorp.example/".to_owned(),
        };
        assert_eq!(confirm_signal(&internal, &control), Confirm::None);
    }

    #[test]
    fn confirm_signal_flags_reflected_internal_content() {
        let internal = FetchReply {
            status: 200,
            body: "ami-id: ami-0abcd\ninstance-id: i-123".to_owned(),
        };
        let control = FetchReply {
            status: 200,
            body: "not found".to_owned(),
        };
        assert_eq!(
            confirm_signal(&internal, &control),
            Confirm::ReflectedContent
        );
    }

    #[test]
    fn an_echo_of_the_requested_address_is_not_internal_content() {
        // The address is in the reply only because the app echoes what it was
        // asked to fetch. What the reply shows is the fetch attempt and its end.
        let timed_out =
            "Error fetching http://169.254.169.254/latest/meta-data/: connection timed out";
        assert!(!body_leaks_internal(timed_out));
        let internal = FetchReply {
            status: 200,
            body: timed_out.to_owned(),
        };
        let control = FetchReply {
            status: 200,
            body: "Error fetching http://control.reverorp.example/: could not resolve".to_owned(),
        };
        assert_eq!(confirm_signal(&internal, &control), Confirm::ErrorLeak);

        // The content itself does carry the marker.
        assert!(body_leaks_internal("ami-id: ami-0abcd"));
    }

    #[test]
    fn confirm_signal_flags_internal_fetch_error_leak() {
        let internal = FetchReply {
            status: 500,
            body: "Error: connect ECONNREFUSED 127.0.0.1:80".to_owned(),
        };
        let control = FetchReply {
            status: 200,
            body: "<html>ok</html>".to_owned(),
        };
        assert_eq!(confirm_signal(&internal, &control), Confirm::ErrorLeak);
    }

    #[test]
    fn confirm_signal_flags_reachable_vs_unreachable_status_differential() {
        let internal = FetchReply {
            status: 200,
            body: "<html>internal dashboard</html>".to_owned(),
        };
        let control = FetchReply {
            status: 502,
            body: "bad gateway".to_owned(),
        };
        assert_eq!(confirm_signal(&internal, &control), Confirm::Differential);
    }

    #[test]
    fn confirm_signal_is_none_when_internal_and_control_match() {
        let reply = FetchReply {
            status: 200,
            body: "<html>same page</html>".to_owned(),
        };
        assert_eq!(confirm_signal(&reply, &reply), Confirm::None);
    }

    #[test]
    fn error_leak_needs_both_a_fetch_error_and_an_internal_host() {
        // A 500 with no internal host named is not a leak.
        assert!(!error_discloses_fetch(500, "internal server error"));
        // A page that merely contains 127.0.0.1 without a fetch error is not a leak.
        assert!(!error_discloses_fetch(200, "your IP is 127.0.0.1"));
        // Both present: a leak.
        assert!(error_discloses_fetch(
            200,
            "fetch failed: could not resolve 169.254.169.254"
        ));
    }

    #[test]
    fn reproduced_requires_matching_non_empty_signals() {
        assert!(reproduced(Confirm::Differential, Confirm::Differential));
        assert!(!reproduced(Confirm::Differential, Confirm::None));
        assert!(!reproduced(Confirm::None, Confirm::None));
        assert!(!reproduced(
            Confirm::ReflectedContent,
            Confirm::Differential
        ));
    }

    #[test]
    fn active_fetch_is_skipped_on_a_non_loopback_host() {
        // A production target: no active internal fetch is allowed.
        assert!(!should_active_fetch("https://shop.example.com/fetch?url=x"));
        // Loopback is allowed (local dev / benchmark).
        assert!(should_active_fetch("http://127.0.0.1:8080/fetch?url=x"));
        assert!(should_active_fetch("http://localhost/fetch?url=x"));
    }

    #[test]
    fn a_loopback_target_tries_its_own_loopback_forms_before_the_metadata_address() {
        assert_eq!(
            target_order("https://staging.example.com/fetch?url=x"),
            [METADATA_URL, LOOPBACK_URL, IPV6_LOOPBACK_URL]
        );
        assert_eq!(
            target_order("http://127.0.0.1:8099/fetch?url=x"),
            [LOOPBACK_URL, IPV6_LOOPBACK_URL, METADATA_URL]
        );
    }

    #[test]
    fn param_value_reads_query_and_form() {
        assert_eq!(
            param_value("https://x/p?url=http%3A%2F%2Fa%2F&q=1", None, "url").as_deref(),
            Some("http://a/")
        );
        assert_eq!(
            param_value(
                "https://x/p",
                Some("webhook=http%3A%2F%2Fb%2F&n=1"),
                "webhook"
            )
            .as_deref(),
            Some("http%3A%2F%2Fb%2F")
        );
        assert_eq!(param_value("https://x/p?a=1", None, "url"), None);
    }
}
