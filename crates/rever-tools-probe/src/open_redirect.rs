//! `open_redirect_probe` — decide whether a redirect-like parameter sends the
//! browser off-origin. Two stages:
//!
//! 1. Offline: read the captured request's redirect-like parameter and the
//!    captured response (a 3xx `Location`, a `<meta http-equiv=refresh>`, or a JS
//!    `location` assignment). If the parameter value is reflected into that
//!    redirect target, that is a candidate.
//! 2. Active: set the parameter to an attacker origin and replay ONCE over a raw
//!    socket (no redirect following, so the browser is never actually sent to the
//!    attacker and the 3xx `Location` stays visible). Gated to loopback / lab
//!    hosts, like `noauth_probe`. Off-site redirect to the attacker origin → the
//!    vulnerability is confirmed.
//!
//! Output carries a top-level `vulnerable` boolean (true only when confirmed).

use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{
    build_raw_request, build_request_spec, parse_raw_response, restore_marker, send_raw_over_socket,
};
use serde_json::{Value, json};
use url::Url;

use crate::args::{text, validate};
use crate::common::{apply_payload, is_form_urlencoded, mark_param};
use crate::{pretty, schema};

const RAW_TIMEOUT: Duration = Duration::from_secs(8);

/// The attacker origin set into the parameter for the active test. The path
/// marker makes a reflection easy to spot.
const ATTACKER_URL: &str = "https://evil.example/reverorp";
const ATTACKER_HOST: &str = "evil.example";

/// Redirect-like parameter names (narrower than scan's `is_url_param`): the ones
/// that carry a post-action navigation target. `redirect_uri` is included even
/// though OAuth uses it, so a non-OAuth redirect on that name is still caught.
pub fn is_redirect_param(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "url"
            | "next"
            | "return"
            | "returnurl"
            | "returnto"
            | "redirect"
            | "redirect_uri"
            | "callback"
            | "dest"
            | "continue"
            | "u"
    )
}

/// A redirect the response performs, and where to.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Redirect {
    /// `"location"`, `"meta"`, `"js"`, or `"none"`.
    kind: &'static str,
    target: String,
}

impl Redirect {
    fn none() -> Self {
        Self {
            kind: "none",
            target: String::new(),
        }
    }
}

static META_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<meta[^>]*http-equiv\s*=\s*["']?\s*refresh\s*["']?[^>]*content\s*=\s*["']([^"'>]*)["']"#)
        .expect("valid")
});
static META_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)url\s*=\s*['"]?\s*([^'";\s]+)"#).expect("valid"));
static JS_ASSIGN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:window\s*\.\s*)?location(?:\s*\.\s*href)?\s*=\s*["']([^"']+)["']"#)
        .expect("valid")
});
static JS_CALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:location\s*\.\s*(?:replace|assign)|window\s*\.\s*open)\s*\(\s*["']([^"']+)["']"#,
    )
    .expect("valid")
});

/// The redirect a response performs: a 3xx `Location` first, then a meta refresh,
/// then a JS navigation sink. `none` when the response does not redirect.
fn find_redirect(status: u16, location: Option<&str>, body: &str) -> Redirect {
    if (300..400).contains(&status)
        && let Some(loc) = location.map(str::trim).filter(|l| !l.is_empty())
    {
        return Redirect {
            kind: "location",
            target: loc.to_owned(),
        };
    }
    if let Some(content) = META_RE.captures(body).and_then(|c| c.get(1))
        && let Some(target) = META_URL_RE
            .captures(content.as_str())
            .and_then(|c| c.get(1))
    {
        return Redirect {
            kind: "meta",
            target: target.as_str().to_owned(),
        };
    }
    for re in [&*JS_ASSIGN_RE, &*JS_CALL_RE] {
        if let Some(target) = re.captures(body).and_then(|c| c.get(1)) {
            return Redirect {
                kind: "js",
                target: target.as_str().to_owned(),
            };
        }
    }
    Redirect::none()
}

/// The host a redirect target resolves to, against the request URL as base. A
/// scheme-relative (`//evil`), absolute, or relative target all resolve
/// correctly; a `javascript:`/`data:` target has no host and returns `None`.
fn resolved_host(base_url: &str, target: &str) -> Option<String> {
    let base = Url::parse(base_url).ok()?;
    base.join(target)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
}

/// Whether `target` sends the browser to a different host than the request's.
fn is_offsite(base_url: &str, target: &str) -> bool {
    let base_host = Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
    match (base_host, resolved_host(base_url, target)) {
        (Some(base), Some(tgt)) => base != tgt,
        _ => false,
    }
}

/// Whether `needle` (the parameter value) is reflected into the redirect target.
fn reflects(target: &str, needle: &str) -> bool {
    !needle.is_empty() && target.contains(needle)
}

/// The scan's verdict for one parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// The active replay was redirected off-site to the attacker origin.
    Confirmed,
    /// The parameter is reflected into a redirect target but not followed off-site.
    Candidate,
    NotVulnerable,
}

/// Fold the offline and active findings into one verdict. Confirmed only when the
/// active replay resolves the attacker host; a reflection that the server
/// neutralised (same-site), or an offline reflection with no active confirmation,
/// is a candidate.
fn verdict(
    base_url: &str,
    captured_value: &str,
    offline: &Redirect,
    active: Option<&Redirect>,
) -> Verdict {
    if let Some(active) = active.filter(|a| a.kind != "none") {
        if resolved_host(base_url, &active.target).as_deref() == Some(ATTACKER_HOST) {
            return Verdict::Confirmed;
        }
        if active.target.contains(ATTACKER_HOST) {
            return Verdict::Candidate;
        }
    }
    if offline.kind != "none" && reflects(&offline.target, captured_value) {
        return Verdict::Candidate;
    }
    Verdict::NotVulnerable
}

/// The value of `param` in the URL query or the form body, if present.
fn param_value(url: &str, body: Option<&str>, param: &str) -> Option<String> {
    if let Ok(parsed) = Url::parse(url)
        && let Some((_, value)) = parsed.query_pairs().find(|(k, _)| k == param)
    {
        return Some(value.into_owned());
    }
    body.and_then(|body| {
        body.split('&').find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            (name == param).then(|| value.to_owned())
        })
    })
}

/// Redirect-like parameter names carried by the request (query first, then body).
fn redirect_params(url: &str, body: Option<&str>) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(parsed) = Url::parse(url) {
        for (name, _) in parsed.query_pairs() {
            if is_redirect_param(&name) && !names.contains(&name.to_string()) {
                names.push(name.into_owned());
            }
        }
    }
    if let Some(body) = body {
        for pair in body.split('&') {
            if let Some((name, _)) = pair.split_once('=')
                && is_redirect_param(name)
                && !names.iter().any(|n| n == name)
            {
                names.push(name.to_owned());
            }
        }
    }
    names
}

/// A raw-socket replay result (status + `Location` + body), with no redirect
/// following so an off-site `Location` stays visible and the browser is never
/// actually sent to the attacker origin.
struct RawReply {
    status: u16,
    location: Option<String>,
    body: String,
}

/// Replay `spec` once over a raw socket.
fn raw_replay(spec: &rever_tools_http::RequestSpec, u: &Url) -> Option<RawReply> {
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
    // Latin-1 encode, as raw_http does: each char 0..=255 is one byte.
    let bytes: Vec<u8> = payload.chars().map(|c| c as u8).collect();
    let raw = send_raw_over_socket(host, port, &bytes, tls, RAW_TIMEOUT).ok()?;
    let parsed = parse_raw_response(&raw);
    let location = parsed
        .headers
        .iter()
        .find(|(name, _)| name == "location")
        .map(|(_, value)| value.clone());
    Some(RawReply {
        status: parsed.status,
        location,
        body: parsed.body,
    })
}

pub struct OpenRedirectProbe;

impl Tool for OpenRedirectProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "open_redirect_probe",
            "Decide whether a redirect-like parameter (url/next/return/returnUrl/redirect/redirect_uri/callback/dest/continue/u) sends the browser off-site. Offline: reads the captured response's 3xx Location, <meta http-equiv=refresh>, or JS location assignment and checks whether the parameter value is reflected into that redirect target. Active (ONE request, gated to loopback / lab hosts like noauth_probe): sets the parameter to an attacker origin and replays over a raw socket (no redirect following, so the browser is never sent off-site and the Location stays visible); an off-site redirect to the attacker origin confirms the bug. Output carries a top-level `vulnerable` boolean (true only when confirmed off-site). A reflection that is not followed off-site is reported as a candidate, not vulnerable.",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured request carrying a redirect-like parameter" },
                    "param": { "type": "string", "description": "The redirect-like query or form parameter to test (defaults to the first one found)" }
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

            // Pick the parameter: the given one, else the first redirect-like one.
            let present = redirect_params(&base.url, base.body.as_deref());
            let param = match text(&args, "param") {
                Some(param) => param.to_owned(),
                None => match present.first() {
                    Some(param) => param.clone(),
                    None => {
                        return ok(pretty(&json!({
                            "vulnerable": false,
                            "verdict": "not_vulnerable",
                            "note": "this request carries no redirect-like parameter (url/next/return/returnUrl/redirect/redirect_uri/callback/dest/continue/u).",
                        })));
                    }
                },
            };
            let captured_value =
                param_value(&base.url, base.body.as_deref(), &param).unwrap_or_default();

            // Offline: the redirect the captured response already performs.
            let (offline, offline_from) = captured_redirect(ctx, &request_id);

            // Active: set the parameter to the attacker origin and replay once,
            // only on loopback / lab hosts.
            let lab = is_loopback_host(&base.url) || is_lab_host(&base.url);
            let mut attack = base.clone();
            let marked = mark_param(&mut attack.url, &mut attack.body, &param);
            let active = if lab && marked {
                let variant = apply_payload(&attack, ATTACKER_URL, is_form_urlencoded(&base));
                match Url::parse(&variant.url) {
                    Ok(u) => raw_replay(&variant, &u).map(|reply| {
                        find_redirect(reply.status, reply.location.as_deref(), &reply.body)
                    }),
                    Err(_) => None,
                }
            } else {
                None
            };

            let decision = verdict(&base.url, &captured_value, &offline, active.as_ref());
            let (vulnerable, verdict_str, severity, note) = match decision {
                Verdict::Confirmed => (
                    true,
                    "confirmed",
                    "medium",
                    format!(
                        "the {param} parameter is reflected into an off-site redirect to the attacker origin: the server sends the browser to {ATTACKER_HOST}. Open redirect confirmed (phishing, and OAuth/token-theft chaining when this path carries a code or token). dedup by (endpoint, param)."
                    ),
                ),
                Verdict::Candidate => (
                    false,
                    "candidate",
                    "medium",
                    format!(
                        "the {param} value is reflected into a redirect target but was not followed off-site (same-site or neutralised). Candidate: confirm on a lab target, or check a bypass (//host, backslash, @ userinfo)."
                    ),
                ),
                Verdict::NotVulnerable => (
                    false,
                    "not_vulnerable",
                    "none",
                    format!("the {param} parameter does not drive an off-site redirect."),
                ),
            };

            let active_json = match active.as_ref() {
                Some(redirect) => json!({
                    "sent": true,
                    "redirectKind": redirect.kind,
                    "target": redirect.target,
                    "offsite": is_offsite(&base.url, &redirect.target),
                }),
                None if !lab => json!({
                    "sent": false,
                    "note": "active test skipped: not a loopback / lab host. Mark it a lab target to confirm.",
                }),
                None => {
                    json!({ "sent": false, "note": "no parameter slot to inject, or the replay failed." })
                }
            };

            ok(pretty(&json!({
                "vulnerable": vulnerable,
                "verdict": verdict_str,
                "param": param,
                "severity": severity,
                "offline": {
                    "source": offline_from,
                    "redirectKind": offline.kind,
                    "target": offline.target,
                    "reflected": reflects(&offline.target, &captured_value),
                },
                "active": active_json,
                "note": note,
            })))
        })
    }
}

/// The redirect the captured response for `request_id` performs, read from the
/// stored response headers and body. The second value names where it was read.
fn captured_redirect(ctx: &ToolContext, request_id: &str) -> (Redirect, &'static str) {
    let store = ctx
        .traffic
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(request) = store.get(request_id) else {
        return (Redirect::none(), "none");
    };
    let status = request.status.unwrap_or(0);
    let location = request
        .response_headers
        .as_ref()
        .and_then(|headers| {
            headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("location"))
        })
        .map(|(_, value)| value.clone());
    let body = decoded_body(request);
    let redirect = find_redirect(status, location.as_deref(), &body);
    let from = if redirect.kind == "none" {
        "none"
    } else {
        "captured-response"
    };
    (redirect, from)
}

/// The captured response body, base64-decoded when it was stored that way.
fn decoded_body(request: &rever_core::traffic::StoredRequest) -> String {
    let Some(body) = request.response_body.as_deref() else {
        return String::new();
    };
    if request.response_body_base64 == Some(true) {
        use base64::Engine as _;
        return base64::engine::general_purpose::STANDARD
            .decode(body)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default();
    }
    body.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_param_names_are_the_narrow_navigation_set() {
        for name in [
            "url",
            "next",
            "return",
            "returnUrl",
            "returnTo",
            "redirect",
            "redirect_uri",
            "callback",
            "dest",
            "continue",
            "u",
            "REDIRECT",
        ] {
            assert!(is_redirect_param(name), "{name} should be redirect-like");
        }
        // Names scan's broader is_url_param accepts but a redirect probe should skip.
        for name in ["q", "id", "image", "img", "file", "page", "host", "src"] {
            assert!(
                !is_redirect_param(name),
                "{name} should not be redirect-like"
            );
        }
    }

    #[test]
    fn find_redirect_prefers_3xx_location() {
        let r = find_redirect(302, Some("https://evil.example/x"), "ignored body");
        assert_eq!(r.kind, "location");
        assert_eq!(r.target, "https://evil.example/x");
        // A 200 with a Location header is not a redirect.
        assert_eq!(find_redirect(200, Some("https://x/y"), "").kind, "none");
        // An empty Location on a 3xx is no target.
        assert_eq!(find_redirect(301, Some("  "), "").kind, "none");
    }

    #[test]
    fn find_redirect_reads_meta_refresh() {
        let body = r#"<html><head><meta http-equiv="refresh" content="0; url=https://evil.example/p"></head></html>"#;
        let r = find_redirect(200, None, body);
        assert_eq!(r.kind, "meta");
        assert_eq!(r.target, "https://evil.example/p");
        // Case and single quotes inside content.
        let body = r#"<META HTTP-EQUIV='refresh' CONTENT="5;URL=//evil.example">"#;
        assert_eq!(find_redirect(200, None, body).target, "//evil.example");
    }

    #[test]
    fn find_redirect_reads_js_location_sinks() {
        assert_eq!(
            find_redirect(
                200,
                None,
                r#"<script>location.href = "https://evil.example/j"</script>"#
            )
            .target,
            "https://evil.example/j"
        );
        assert_eq!(
            find_redirect(200, None, r#"window.location='//evil.example'"#).kind,
            "js"
        );
        assert_eq!(
            find_redirect(200, None, r#"location.replace("https://evil.example/r")"#).target,
            "https://evil.example/r"
        );
        assert_eq!(
            find_redirect(200, None, r#"window.open("https://evil.example/o")"#).target,
            "https://evil.example/o"
        );
    }

    #[test]
    fn find_redirect_is_none_for_a_plain_page() {
        assert_eq!(
            find_redirect(200, None, "<html>nothing here</html>").kind,
            "none"
        );
    }

    #[test]
    fn resolved_host_follows_absolute_scheme_relative_and_relative_targets() {
        let base = "https://site.test/login?next=x";
        assert_eq!(
            resolved_host(base, "https://evil.example/p").as_deref(),
            Some("evil.example")
        );
        assert_eq!(
            resolved_host(base, "//evil.example/p").as_deref(),
            Some("evil.example")
        );
        assert_eq!(
            resolved_host(base, "/dashboard").as_deref(),
            Some("site.test")
        );
        // At-sign userinfo confusion resolves to the real host.
        assert_eq!(
            resolved_host(base, "https://site.test@evil.example/").as_deref(),
            Some("evil.example")
        );
        // A javascript: target has no host.
        assert_eq!(resolved_host(base, "javascript:alert(1)"), None);
    }

    #[test]
    fn is_offsite_compares_hosts() {
        let base = "https://site.test/login";
        assert!(is_offsite(base, "https://evil.example/"));
        assert!(is_offsite(base, "//evil.example/"));
        assert!(!is_offsite(base, "/account"));
        assert!(!is_offsite(base, "https://site.test/account"));
        assert!(!is_offsite(base, "javascript:void(0)"));
    }

    #[test]
    fn verdict_confirmed_when_active_redirects_to_attacker_host() {
        let base = "https://site.test/login?next=x";
        let active = Redirect {
            kind: "location",
            target: "https://evil.example/reverorp".to_owned(),
        };
        assert_eq!(
            verdict(base, "x", &Redirect::none(), Some(&active)),
            Verdict::Confirmed
        );
        // Scheme-relative reflection is still off-site to the attacker.
        let active = Redirect {
            kind: "js",
            target: "//evil.example/reverorp".to_owned(),
        };
        assert_eq!(
            verdict(base, "x", &Redirect::none(), Some(&active)),
            Verdict::Confirmed
        );
    }

    #[test]
    fn verdict_candidate_when_reflected_but_not_offsite() {
        let base = "https://site.test/login?next=x";
        // Server kept its own host but reflected the attacker string in the path.
        let active = Redirect {
            kind: "location",
            target: "https://site.test/go?to=https://evil.example/reverorp".to_owned(),
        };
        assert_eq!(
            verdict(base, "x", &Redirect::none(), Some(&active)),
            Verdict::Candidate
        );
        // Offline: the captured value is reflected into a same-site redirect target.
        let offline = Redirect {
            kind: "location",
            target: "/next/https://good.test/home".to_owned(),
        };
        assert_eq!(
            verdict(base, "https://good.test/home", &offline, None),
            Verdict::Candidate
        );
    }

    #[test]
    fn verdict_not_vulnerable_without_reflection_or_offsite() {
        let base = "https://site.test/login?next=x";
        let active = Redirect {
            kind: "location",
            target: "/account".to_owned(),
        };
        assert_eq!(
            verdict(base, "x", &Redirect::none(), Some(&active)),
            Verdict::NotVulnerable
        );
        assert_eq!(
            verdict(base, "x", &Redirect::none(), None),
            Verdict::NotVulnerable
        );
    }

    #[test]
    fn redirect_params_collects_query_then_body() {
        assert_eq!(
            redirect_params("https://x/login?next=/a&q=1&redirect=/b", None),
            vec!["next".to_owned(), "redirect".to_owned()]
        );
        assert_eq!(
            redirect_params("https://x/login", Some("return=/a&name=bob")),
            vec!["return".to_owned()]
        );
        assert!(redirect_params("https://x/items?q=1&id=2", None).is_empty());
    }

    #[test]
    fn param_value_reads_query_and_form() {
        assert_eq!(
            param_value("https://x/l?next=%2Fhome&q=1", None, "next").as_deref(),
            Some("/home")
        );
        assert_eq!(
            param_value("https://x/l", Some("return=%2Fa&b=2"), "return").as_deref(),
            Some("%2Fa")
        );
        assert_eq!(param_value("https://x/l?a=1", None, "next"), None);
    }

    #[test]
    fn reflects_needs_a_non_empty_substring() {
        assert!(reflects("https://evil.example/reverorp", "evil.example"));
        assert!(!reflects("https://site.test/", "evil.example"));
        assert!(!reflects("anything", ""));
    }
}
