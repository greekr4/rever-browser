//! `host_header_probe` — Host header injection / password-reset poisoning /
//! routing abuse. Two stages:
//!
//! 1. Offline: read the captured response and report whether the host the request
//!    carried (`X-Forwarded-Host`, else `Host`, else the URL host) is reflected
//!    into the response body as an absolute URL, into a `Location` header, or into
//!    a password-reset-style link.
//! 2. Active (gated to loopback / lab hosts, like `idor_probe`): resend the
//!    captured request over a raw socket with `X-Forwarded-Host: evil.example`,
//!    and a `Host: evil.example` variant, then check whether the attacker host is
//!    reflected into a `Location`, an absolute link, or a reset-style URL.
//!    Reflection into a security-relevant URL is the weakness (reset-link
//!    poisoning, high); a generic one is a medium candidate, as it still needs a
//!    cache or a mail to reach another user. The site's own host in its own links
//!    (stage 1) is a candidate too, until stage 2 shows it does not follow the request.
//!
//! Grounded in the public Host-header literature (password-reset poisoning class;
//! PortSwigger unkeyed `X-Forwarded-Host` cache poisoning), not invented payloads.

use std::sync::PoisonError;
use std::time::Duration;

use rever_core::traffic::Headers;
use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{
    RequestSpec, build_request_spec, parse_raw_response, raw_request_of, restore_marker,
    send_raw_over_socket, turned_away,
};
use serde_json::{Value, json};
use url::Url;

use crate::args::{text, validate};
use crate::{pretty, schema};

/// The attacker host injected in the active stage.
const EVIL_HOST: &str = "evil.example";

const RAW_TIMEOUT: Duration = Duration::from_secs(8);

/// Where a host value was reflected in a response. `location` and `body_url`
/// (an absolute URL in the body) are the ones that matter; `body_plain` (the
/// bare host echoed in text, not in a URL) is recorded but is not on its own a
/// finding, as it is too noisy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Reflection {
    location: bool,
    body_url: bool,
    body_plain: bool,
    /// A reflecting URL (a `Location` or a body link) is a reset / verify flow.
    security_relevant: bool,
}

impl Reflection {
    /// Reflected into a redirect or an absolute link: what a finding needs.
    fn reflects_url(&self) -> bool {
        self.location || self.body_url
    }

    fn severity(&self) -> &'static str {
        if self.security_relevant {
            "high"
        } else {
            "medium"
        }
    }
}

/// Keywords that make a URL security-relevant: a link carrying one is a
/// reset / verify / confirm flow where host poisoning becomes account takeover.
fn is_security_relevant_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    [
        "reset",
        "forgot",
        "token",
        "verify",
        "verification",
        "confirm",
        "activate",
        "activation",
        "password",
        "magic",
        "invite",
        "set-password",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// The absolute `http(s)://host…` URLs in `text` whose authority is `host`, each
/// cut at the first delimiter that cannot be part of a URL.
fn urls_with_host(text: &str, host: &str) -> Vec<String> {
    let delimiter = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | '\\' | '`'
            )
    };
    let mut out = Vec::new();
    for scheme in ["http://", "https://"] {
        let needle = format!("{scheme}{host}");
        let mut from = 0;
        while let Some(at) = text[from..].find(&needle) {
            let start = from + at;
            // The char right after the authority must end the authority (a path,
            // query, port, fragment or a delimiter) so `evil.example` does not
            // match `evil.example.attacker.test`.
            let after = &text[start + needle.len()..];
            let boundary = after
                .chars()
                .next()
                .is_none_or(|c| delimiter(c) || matches!(c, '/' | '?' | '#' | ':'));
            let end = after
                .find(delimiter)
                .map_or(text.len(), |i| start + needle.len() + i);
            if boundary {
                out.push(text[start..end].to_owned());
            }
            from = end.max(start + needle.len());
        }
    }
    out
}

/// Detect reflection of `host` into the response's `Location` header and body.
fn detect_reflection(body: &str, headers: &[(String, String)], host: &str) -> Reflection {
    if host.is_empty() {
        return Reflection::default();
    }
    let host_lower = host.to_ascii_lowercase();
    let location = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("location"))
        .map(|(_, value)| value.clone());
    let location_reflects = location
        .as_deref()
        .is_some_and(|value| value.to_ascii_lowercase().contains(&host_lower));
    let body_urls = urls_with_host(body, host);
    let mut security_relevant = body_urls.iter().any(|url| is_security_relevant_url(url));
    if let Some(location) = &location
        && location_reflects
        && is_security_relevant_url(location)
    {
        security_relevant = true;
    }
    Reflection {
        location: location_reflects,
        body_url: !body_urls.is_empty(),
        body_plain: body.to_ascii_lowercase().contains(&host_lower),
        security_relevant,
    }
}

/// The value of the header named `name`, whatever its case.
fn header<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// The host the captured request carried: `X-Forwarded-Host`, else `Host`, else
/// the URL host. This is the value an offline reflection would echo.
fn request_host(headers: &Headers, url: &str) -> String {
    if let Some(forwarded) = header(headers, "x-forwarded-host") {
        return forwarded.to_owned();
    }
    if let Some(host) = header(headers, "host") {
        return host.to_owned();
    }
    Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_owned))
        .unwrap_or_default()
}

/// A single active-send result.
struct ActiveReply {
    /// The header the attacker host was injected through.
    header: &'static str,
    status: u16,
    reflection: Reflection,
    /// The links still go to the host of the capture, so they do not follow the header.
    own_links: bool,
}

/// One raw replay with `EVIL_HOST` in `inject_header`, `Host` or a forwarded one.
fn inject_and_replay(
    base: &RequestSpec,
    u: &Url,
    inject_header: &'static str,
    own_host: &str,
) -> Option<ActiveReply> {
    let real_host = u.host_str().unwrap_or("");
    let port = u
        .port_or_known_default()
        .unwrap_or(if u.scheme() == "https" { 443 } else { 80 });
    let tls = u.scheme() == "https";
    let path_and_search = match u.query() {
        Some(query) => format!("{}?{query}", u.path()),
        None => u.path().to_owned(),
    };

    const DROP: [&str; 3] = ["content-length", "connection", "x-forwarded-host"];
    let mut headers: Vec<(String, String)> = base
        .headers
        .iter()
        .filter(|(name, _)| {
            let lower = name.to_ascii_lowercase();
            !(DROP.contains(&lower.as_str()) || lower == inject_header.to_ascii_lowercase())
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    // Once: a server turns away a request with two Hosts. build_raw_request adds the real
    // one only when there is none.
    headers.insert(0, (inject_header.to_owned(), EVIL_HOST.to_owned()));

    let host_line = format!("{real_host}:{port}");
    let payload = raw_request_of(base, &path_and_search, &headers, &host_line);
    let raw = send_raw_over_socket(real_host, port, &payload, tls, RAW_TIMEOUT).ok()?;
    let parsed = parse_raw_response(&raw);
    // Every page of a site can have links to it, the one that says no too.
    let own_links = !turned_away(parsed.status, &parsed.headers)
        && detect_reflection(&parsed.body, &parsed.headers, own_host).reflects_url();
    Some(ActiveReply {
        header: inject_header,
        status: parsed.status,
        reflection: detect_reflection(&parsed.body, &parsed.headers, EVIL_HOST),
        own_links,
    })
}

/// A finding row, deduplicated by `(endpoint, header)`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Finding {
    header: String,
    stage: &'static str,
    severity: &'static str,
    /// `false` only for the attacker host in a reset-style URL.
    candidate: bool,
    note: String,
}

/// Which response place the reflection is in, for the note.
fn where_of(reflection: &Reflection) -> &'static str {
    if reflection.location && reflection.body_url {
        "the Location header and an absolute URL in the body"
    } else if reflection.location {
        "the Location header"
    } else {
        "an absolute URL in the body"
    }
}

/// Build the deduplicated findings from the offline reflection and the active
/// replies. Offline is recorded under the header the request actually carried, and
/// only when no active reply says what that header does: a page with links to its own
/// host is most pages.
fn findings_of(request_header: &str, offline: &Reflection, active: &[ActiveReply]) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    let mut push = |header: String, stage: &'static str, reflection: &Reflection| {
        if !reflection.reflects_url() {
            return;
        }
        if out.iter().any(|f| f.header == header) {
            return; // dedup by (endpoint, header); endpoint is fixed per call
        }
        let kind = if reflection.security_relevant {
            "as a password-reset style URL (reset link poisoning possible)"
        } else {
            "as an absolute URL or redirect"
        };
        out.push(Finding {
            header: header.clone(),
            stage,
            severity: reflection.severity(),
            candidate: stage == "offline" || !reflection.security_relevant,
            note: format!("Reflected into {} {kind}: {header}", where_of(reflection)),
        });
    };
    for reply in active {
        push(reply.header.to_owned(), "active", &reply.reflection);
    }
    // An error or a login page has no such links to tell by, so it leaves the candidate.
    let ignored = active
        .iter()
        .any(|reply| reply.header == request_header && reply.own_links);
    if !ignored {
        push(request_header.to_owned(), "offline", offline);
    }
    out
}

pub struct HostHeaderProbe;

impl Tool for HostHeaderProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "host_header_probe",
            "Confirm Host header injection / password-reset poisoning / routing abuse at an auth or reset endpoint. Offline: reads the captured response and reports whether the request host (X-Forwarded-Host, else Host, else the URL host) is reflected into a Location header, an absolute link in the body, or a password-reset-style URL. Active (gated to loopback / lab hosts): resends the captured request over a raw socket with X-Forwarded-Host: evil.example and a Host: evil.example variant, then checks whether the attacker host comes back in a Location, an absolute link, or a reset-style URL — reflection into a security-relevant URL is the finding (reset-link poisoning, high), a generic reflection is a medium candidate. Returns a top-level `vulnerable` boolean, false for candidates. Use on login / reset / forgot-password / account / verify endpoints or any response that already reflects the Host.",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured request to an auth / reset endpoint, or one whose response reflects the Host" },
                    "active": { "type": "boolean", "description": "Also send the two attacker-host variants over a raw socket (loopback / lab only); default true" }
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
            let want_active = args.get("active").and_then(Value::as_bool).unwrap_or(true);

            // Offline: the captured request host and the captured response.
            let (base, host, offline, request_header) = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                let base = match build_request_spec(&store, Some(&request_id), None) {
                    Ok(spec) => restore_marker(spec),
                    Err(error) => return err(error),
                };
                let stored = store.get(&request_id);
                let host = request_host(&base.headers, &base.url);
                let request_header = if header(&base.headers, "x-forwarded-host").is_some() {
                    "X-Forwarded-Host"
                } else {
                    "Host"
                };
                let offline = match stored {
                    Some(stored) => {
                        let body = stored.response_body.as_deref().unwrap_or_default();
                        let empty = Headers::new();
                        let headers = stored.response_headers.as_ref().unwrap_or(&empty);
                        let pairs: Vec<(String, String)> = headers
                            .iter()
                            .map(|(name, value)| (name.clone(), value.clone()))
                            .collect();
                        detect_reflection(body, &pairs, &host)
                    }
                    None => Reflection::default(),
                };
                (base, host, offline, request_header)
            };

            let Ok(u) = Url::parse(&base.url) else {
                return err(format!("captured request has no valid URL: {}", base.url));
            };

            // Active: gated to loopback / lab hosts, like idor_probe.
            let mut active = Vec::new();
            let mut active_note = String::new();
            if want_active {
                if is_loopback_host(&base.url) || is_lab_host(&base.url) {
                    active.extend(
                        ["X-Forwarded-Host", "Host"]
                            .into_iter()
                            .filter_map(|header| inject_and_replay(&base, &u, header, &host)),
                    );
                } else {
                    let host = u.host_str().unwrap_or("");
                    active_note = format!(
                        "The active stage sends a raw socket so it is limited to loopback / lab hosts. {host} is neither so only the offline analysis ran. Mark a host you own as a lab target to run it."
                    );
                }
            }

            let findings = findings_of(request_header, &offline, &active);
            let vulnerable = findings.iter().any(|finding| !finding.candidate);

            ok(pretty(&json!({
                "vulnerable": vulnerable,
                "findingsCount": findings.len(),
                "requestHost": host,
                "offline": {
                    "header": request_header,
                    "reflectedIntoLocation": offline.location,
                    "reflectedIntoBodyUrl": offline.body_url,
                    "reflectedInBodyText": offline.body_plain,
                    "securityRelevant": offline.security_relevant,
                },
                "active": active
                    .iter()
                    .map(|reply| json!({
                        "header": reply.header,
                        "injected": EVIL_HOST,
                        "status": reply.status,
                        "reflectedIntoLocation": reply.reflection.location,
                        "reflectedIntoBodyUrl": reply.reflection.body_url,
                        "securityRelevant": reply.reflection.security_relevant,
                        "confirmed": reply.reflection.reflects_url() && reply.reflection.security_relevant,
                        "severity": reply.reflection.severity(),
                    }))
                    .collect::<Vec<_>>(),
                "activeNote": active_note,
                "findings": findings
                    .iter()
                    .map(|finding| json!({
                        "header": finding.header,
                        "stage": finding.stage,
                        "severity": finding.severity,
                        "status": if finding.candidate { "candidate" } else { "validated" },
                        "note": finding.note,
                    }))
                    .collect::<Vec<_>>(),
            })))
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

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn request_host_prefers_x_forwarded_host_then_host_then_url() {
        assert_eq!(
            request_host(
                &headers(&[("Host", "app.test"), ("X-Forwarded-Host", "fwd.test")]),
                "https://url.test/a"
            ),
            "fwd.test"
        );
        assert_eq!(
            request_host(&headers(&[("Host", "app.test")]), "https://url.test/a"),
            "app.test"
        );
        assert_eq!(
            request_host(&headers(&[("Accept", "json")]), "https://url.test/a"),
            "url.test"
        );
    }

    #[test]
    fn urls_with_host_extracts_only_absolute_urls_of_that_authority() {
        // Extraction groups http:// before https://; order does not affect the
        // finding logic, which only asks whether any URL matched.
        let body = "visit http://evil.example:8080/x and https://evil.example/reset?token=abc done";
        assert_eq!(
            urls_with_host(body, "evil.example"),
            vec![
                "http://evil.example:8080/x".to_owned(),
                "https://evil.example/reset?token=abc".to_owned(),
            ]
        );
        // A look-alike suffix host is not a match.
        assert!(urls_with_host("https://evil.example.attacker.test/x", "evil.example").is_empty());
        // The bare host in text, not in a URL, is not a URL match.
        assert!(urls_with_host("the host is evil.example here", "evil.example").is_empty());
    }

    #[test]
    fn is_security_relevant_url_flags_reset_and_verify_flows() {
        assert!(is_security_relevant_url(
            "https://x.test/reset-password?token=1"
        ));
        assert!(is_security_relevant_url("https://x.test/verify/email"));
        assert!(is_security_relevant_url("https://x.test/account/confirm"));
        assert!(!is_security_relevant_url("https://x.test/static/app.js"));
        assert!(!is_security_relevant_url("https://x.test/home"));
    }

    #[test]
    fn detect_reflection_finds_host_in_location_header() {
        let r = detect_reflection(
            "",
            &pairs(&[("location", "https://evil.example/login")]),
            "evil.example",
        );
        assert!(r.location);
        assert!(r.reflects_url());
        assert!(!r.security_relevant);
        assert_eq!(r.severity(), "medium");
    }

    #[test]
    fn detect_reflection_flags_reset_link_in_body_as_security_relevant() {
        let body = r#"{"resetUrl":"https://evil.example/reset-password?token=xyz"}"#;
        let r = detect_reflection(body, &[], "evil.example");
        assert!(r.body_url);
        assert!(r.security_relevant);
        assert!(r.reflects_url());
        assert_eq!(r.severity(), "high");
    }

    #[test]
    fn detect_reflection_plain_body_echo_is_not_a_url_reflection() {
        // The host appears in text but not inside any absolute URL.
        let r = detect_reflection("welcome to evil.example", &[], "evil.example");
        assert!(r.body_plain);
        assert!(!r.body_url);
        assert!(!r.location);
        assert!(!r.reflects_url());
    }

    #[test]
    fn detect_reflection_empty_host_reflects_nothing() {
        let r = detect_reflection("anything https://x.test/", &[], "");
        assert_eq!(r, Reflection::default());
        assert!(!r.reflects_url());
    }

    fn reply(header: &'static str, own_links: bool, reflection: Reflection) -> ActiveReply {
        ActiveReply {
            header,
            status: 200,
            reflection,
            own_links,
        }
    }

    fn link(security_relevant: bool) -> Reflection {
        Reflection {
            body_url: true,
            security_relevant,
            ..Reflection::default()
        }
    }

    /// One row per header. The attacker host in a reset link is the weakness, in any
    /// other link a candidate, and the active reply speaks for its header.
    #[test]
    fn findings_dedup_by_header_and_keep_the_active_one() {
        let active = [
            reply("X-Forwarded-Host", false, link(true)),
            reply("Host", false, link(false)),
        ];
        let rows: Vec<_> = findings_of("Host", &link(true), &active)
            .into_iter()
            .map(|row| (row.header, row.stage, row.severity, row.candidate))
            .collect();
        assert_eq!(
            rows,
            [
                ("X-Forwarded-Host".to_owned(), "active", "high", false),
                ("Host".to_owned(), "active", "medium", true),
            ]
        );
    }

    /// A page that links to its own host is a candidate at most, and none once an
    /// attacker host was sent and the links did not follow it.
    #[test]
    fn own_links_are_a_candidate_until_the_page_ignored_an_attacker_host() {
        let own = link(true);
        for (active, rows) in [
            (vec![], 1),
            (vec![reply("Host", true, Reflection::default())], 0),
            // A login page, and the answer to another header.
            (vec![reply("Host", false, Reflection::default())], 1),
            (
                vec![reply("X-Forwarded-Host", true, Reflection::default())],
                1,
            ),
        ] {
            let findings = findings_of("Host", &own, &active);
            assert_eq!(findings.len(), rows);
            assert!(findings.iter().all(|row| row.candidate));
        }
    }

    #[test]
    fn findings_empty_when_nothing_reflects_into_a_url() {
        let offline = Reflection {
            body_plain: true,
            ..Reflection::default()
        };
        assert!(findings_of("Host", &offline, &[]).is_empty());
    }
}
