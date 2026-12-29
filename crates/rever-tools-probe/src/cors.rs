//! `cors_probe` — check a captured endpoint for a CORS misconfiguration that
//! lets a foreign origin read the response cross-origin.
//!
//! Two parts:
//!   1. Offline (always): read the ALREADY captured response's
//!      `Access-Control-Allow-Origin` / `-Allow-Credentials` headers and the
//!      request's own `Origin`, and classify the grant (reflects a non-self
//!      origin, `null`, or `*` with credentials). Sends nothing.
//!   2. Active confirm: re-send the request with a crafted attacker `Origin`, and a read
//!      that refuses it with those that look like the own name ([`crate::foreign`]), and
//!      see whether the response reflects it in ACAO and sets ACAC `true`. It goes through
//!      [`rever_tools_http::send_fenced`], so the capture-not-send fence (loopback / lab)
//!      gates a call that writes, in a scan or not: this file adds no fence logic of its own.
//!
//! CORS methodology adapted from Claude-BugHunter (CC-BY-4.0),
//! github.com/elementalsouls/Claude-BugHunter — our own Rust, their checklist:
//! reflect-any-origin + credentials (high), `null`-origin trust, and the hard
//! browser rule that `ACAO: *` cannot be combined with credentials.

use std::sync::PoisonError;
use std::time::Duration;

use rever_core::traffic::Headers;
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{
    RequestSpec, SendOutcome, build_request_spec, build_spec_ignoring_body, send_fenced,
};
use serde_json::{Value, json};

use crate::args::{text, validate};
use crate::common::random_nonce;
use crate::foreign::lookalikes;
use crate::{pretty, schema};

const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// One CORS weakness found for the endpoint. `id` is the finding tag and the
/// `(endpoint, issue)` dedupe key's issue half.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Issue {
    id: &'static str,
    severity: &'static str,
    /// `true` while only observed offline (a specific foreign ACAO that still
    /// needs the active send to prove an ARBITRARY origin is reflected), and for `*`
    /// with credentials, which no browser honors; `false` once a crafted attacker
    /// origin was reflected back, or for a literal `null`, which any page can send.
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

/// Issues that describe the same underlying problem share a family, so an
/// offline candidate and the active proof of the same reflection collapse to one
/// finding (the stronger of the two).
fn family(id: &str) -> &'static str {
    match id {
        "cors_reflect_credentials" | "cors_reflect_origin" => "reflect",
        "cors_null_origin" => "null",
        "cors_wildcard_credentials" => "wildcard",
        _ => "other",
    }
}

/// The scheme://host[:port] origin of a URL, lowercased host. `None` when the
/// URL has no `scheme://host`.
fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty() {
        return None;
    }
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .filter(|a| !a.is_empty())?;
    // Drop userinfo if any; keep host[:port].
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    Some(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        hostport.to_ascii_lowercase()
    ))
}

/// Case-insensitive header lookup over the captured headers map.
fn header_ci<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Whether an `Access-Control-Allow-Credentials` value grants credentials.
fn credentials_allowed(acac: Option<&str>) -> bool {
    acac.is_some_and(|value| value.trim().eq_ignore_ascii_case("true"))
}

/// Classify one `Access-Control-Allow-Origin` value into a CORS weakness, or
/// `None` when the grant is safe (absent, same-origin, or a bare `*`).
///
/// `self_origin` is the request's own origin (ACAO echoing it is same-origin and
/// fine). `proven` is `true` when `acao` is the attacker origin we just sent and
/// got reflected (a real exploit), `false` for an offline observation that still
/// needs confirming.
fn evaluate(
    acao: Option<&str>,
    acac: bool,
    self_origin: Option<&str>,
    proven: bool,
) -> Option<Issue> {
    let acao = acao?.trim();
    if acao.is_empty() {
        return None;
    }
    if acao == "*" {
        // The browser refuses to expose a `*` response to a credentialed read,
        // so this is not directly exploitable, but the combination is invalid
        // and signals a broken config worth reporting when it is actually seen.
        return acac.then(|| Issue {
            id: "cors_wildcard_credentials",
            severity: "medium",
            candidate: true,
            title: "CORS returns Access-Control-Allow-Origin * together with Allow-Credentials true".to_owned(),
            detail: "A wildcard ACAO cannot be combined with credentials: a browser blocks a credentialed cross-origin read against `*`. Seeing both headers at once means the server builds CORS by hand and is one change away from reflecting a specific origin with credentials. Set a strict origin allowlist and send credentials only to vetted origins.".to_owned(),
        });
    }
    if acao.eq_ignore_ascii_case("null") {
        // A sandbox iframe, a `data:` document or a redirect chain emits
        // `Origin: null`, so any page can take that origin. With credentials it
        // is the classic readable-authed-data case.
        let severity = if acac { "high" } else { "medium" };
        return Some(Issue {
            id: "cors_null_origin",
            severity,
            candidate: false,
            title: format!(
                "CORS trusts the null origin (Access-Control-Allow-Origin: null){}",
                if acac { " with credentials" } else { "" }
            ),
            detail: format!(
                "`Origin: null` is emitted by a sandboxed iframe, a `data:` URL or a redirect chain, so any page can present it. The server returns `ACAO: null`{}, which lets such a page read this response cross-origin. Never reflect or allowlist the null origin.",
                if acac {
                    " and `ACAC: true`, exposing the authenticated body"
                } else {
                    " (no credentials, so only unauthenticated data is exposed)"
                }
            ),
        });
    }
    // A specific origin. Echoing the request's own origin is same-origin.
    if self_origin.is_some_and(|origin| origin.eq_ignore_ascii_case(acao)) {
        return None;
    }
    // A specific non-self origin: either the server reflected the Origin it was
    // given, or it allowlists some other origin. Either way a foreign origin can
    // read this response.
    let (id, severity) = if acac {
        ("cors_reflect_credentials", "high")
    } else {
        ("cors_reflect_origin", "medium")
    };
    let proof = if proven {
        format!(
            "A crafted request with `Origin: {acao}` was reflected back in `Access-Control-Allow-Origin`"
        )
    } else {
        format!(
            "The captured response returned `Access-Control-Allow-Origin: {acao}`, a specific non-self origin"
        )
    };
    Some(Issue {
        id,
        severity,
        candidate: !proven,
        title: format!(
            "CORS allows a foreign origin to read responses: {acao}{}",
            if acac { " with credentials" } else { "" }
        ),
        detail: format!(
            "{proof}{}. {}",
            if acac {
                " together with `Access-Control-Allow-Credentials: true`"
            } else {
                ""
            },
            if acac {
                "A page on that origin can issue a credentialed cross-origin fetch and read the authenticated response body. Reflecting an arbitrary origin with credentials is the classic high-severity CORS bug. Replace reflection with a strict allowlist and send credentials only to vetted origins."
            } else {
                "A page on that origin can read this response cross-origin (no credentials, so only data served without a session is exposed). Confirm the origin is not attacker-controllable; if it is, any site can read this endpoint."
            }
        ),
    })
}

/// Keep the strongest issue per family: a validated proof beats an offline
/// candidate, then higher severity wins. Collapses the offline + active views of
/// the same reflection into one finding; `null` and `wildcard` stay independent.
fn dedup_issues(issues: Vec<Issue>) -> Vec<Issue> {
    let mut best: Vec<Issue> = Vec::new();
    for issue in issues {
        let fam = family(issue.id);
        match best.iter_mut().find(|kept| family(kept.id) == fam) {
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

/// The crafted attacker origin for the active confirm: cache-busting (a nonce),
/// so a shared cache cannot return an ACAO computed for a different origin.
fn attacker_origin() -> String {
    format!("https://evil-{}.example", random_nonce())
}

/// Set one request header, replacing any existing value case-insensitively.
fn set_header(spec: &mut RequestSpec, name: &str, value: &str) {
    spec.headers
        .retain(|key, _| !key.eq_ignore_ascii_case(name));
    spec.headers.insert(name.to_owned(), value.to_owned());
}

/// Sends `base` as a page of `origin`.
async fn ask_as(base: &RequestSpec, origin: &str) -> SendOutcome {
    let mut variant = base.clone();
    set_header(&mut variant, "Origin", origin);
    send_fenced(&variant, SEND_TIMEOUT).await
}

/// What the active send found, for the report.
struct ActiveResult {
    issue: Option<Issue>,
    /// The endpoint grants the captured call and not the crafted origin: the foreign
    /// origin of the capture is one it chose, and no candidate is left of it.
    refused: bool,
    summary: Value,
}

/// Build `{summary, findings, findingsCount, vulnerable}` from the offline
/// headers and the active result.
fn report(
    self_origin: Option<&str>,
    request_origin: Option<&str>,
    acao: Option<&str>,
    acac: bool,
    active: ActiveResult,
) -> Value {
    let offline = evaluate(acao, acac, self_origin, false);
    let mut issues = Vec::new();
    issues.extend(offline);
    issues.extend(active.issue);
    if active.refused {
        issues.retain(|issue| family(issue.id) != "reflect");
    }
    let issues = dedup_issues(issues);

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

    json!({
        // Top-level boolean so the scan's `probe_fired` records this machine
        // probe as fired when it proved something; a candidate leaves it false.
        "vulnerable": issues.iter().any(|issue| !issue.candidate),
        "endpoint": {
            "origin": self_origin,
            "requestOrigin": request_origin,
            "acao": acao,
            "acac": acac,
        },
        "active": active.summary,
        "findings": findings,
        "findingsCount": findings.len(),
        "note": if findings.is_empty() {
            "No CORS misconfiguration found. The endpoint returned no cross-origin grant to a foreign origin."
        } else {
            "A `candidate` is a grant to one foreign origin that no crafted request could check, or a `*` with credentials, which browsers refuse. A `validated` one is proven: the endpoint granted a crafted origin or trusts `null`."
        },
    })
}

pub struct CorsProbe;

impl Tool for CorsProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "cors_probe",
            "Check a captured endpoint for a CORS misconfiguration. OFFLINE it reads the captured response's Access-Control-Allow-Origin / -Allow-Credentials and the request Origin and flags: ACAO reflecting a specific non-self origin (medium, or high with credentials), ACAO null (medium, high with credentials), and ACAO * combined with Allow-Credentials true (invalid but seen, medium). It then sends one crafted request with an attacker Origin to confirm whether an arbitrary origin is reflected (a validated high when credentials are allowed), and when a read refuses it, one with each origin that looks like the own name: with letters in front of it, with another domain behind it, over http, and `null`. When that gets no grant although the capture did, the captured request goes out once more, to tell a refusal from an ended session. Each send goes through the capture-not-send fence like every active probe, so off a loopback/lab target a state-changing request is recorded, not sent. Dedupes by (endpoint, issue) and returns a top-level `vulnerable` boolean, true only for a proven grant: `*` with credentials and an unchecked foreign origin are candidates. CORS methodology adapted from Claude-BugHunter (CC-BY-4.0).",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured request whose response carried Access-Control-* headers (an XHR/fetch API endpoint)" },
                    "activeConfirm": { "type": "boolean", "description": "Send the one crafted-Origin confirm request (default true); false to analyze the captured headers only" }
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

            // One lock: read the captured response headers (offline analysis)
            // and build the base spec for the active send. Drop it before any
            // send so the store is not held across awaits.
            let (response_headers, base, rows) = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                let response_headers = store
                    .get(&request_id)
                    .and_then(|stored| stored.response_headers.clone());
                let base = if active_confirm {
                    build_request_spec(&store, Some(&request_id), None)
                } else {
                    build_spec_ignoring_body(&store, &request_id)
                };
                match base {
                    Ok(spec) => (response_headers, spec, store.live_snapshot()),
                    Err(error) => return err(error),
                }
            };

            let self_origin = origin_of(&base.url);
            let request_origin = header_ci(&base.headers, "origin").map(str::to_owned);
            let response_headers = response_headers.unwrap_or_default();
            let acao = header_ci(&response_headers, "access-control-allow-origin");
            let acac = credentials_allowed(header_ci(
                &response_headers,
                "access-control-allow-credentials",
            ));

            let active = if active_confirm {
                let grants = |out: &SendOutcome, origin: &str| {
                    let grant = out.header("access-control-allow-origin");
                    grant.is_some_and(|grant| grant.trim().eq_ignore_ascii_case(origin))
                };
                let mut origin = attacker_origin();
                let mut out = ask_as(&base, &origin).await;
                let mut silent = out.silent();
                // One that looks like the own name gets in where a wholly foreign one does not. A
                // call that writes goes out once.
                let reads = ["GET", "HEAD"].contains(&base.method.to_ascii_uppercase().as_str());
                if reads && out.answered() && !grants(&out, &origin) {
                    for other in lookalikes(&base.url, &rows) {
                        let answer = ask_as(&base, &other).await;
                        silent |= answer.silent();
                        if grants(&answer, &other) {
                            (origin, out) = (other, answer);
                            break;
                        }
                    }
                }
                let sent = out.status != 204 && out.answered();
                let got_acao = out.header("access-control-allow-origin").map(str::to_owned);
                let got_acac = credentials_allowed(out.header("access-control-allow-credentials"));
                // A fixed grant to the site's own front end is no reflection.
                let granted = grants(&out, &origin);
                // A page cannot read a redirect: it gets what the other host answers.
                let issue = if sent && out.redirect().is_none() {
                    evaluate(
                        got_acao.as_deref(),
                        got_acac,
                        self_origin.as_deref(),
                        granted,
                    )
                } else {
                    None
                };
                let foreign = evaluate(acao, acac, self_origin.as_deref(), false)
                    .is_some_and(|issue| family(issue.id) == "reflect");
                // An ended session gets no grant either, so the captured call has to.
                let refused = sent && !silent && !granted && foreign && {
                    let captured = send_fenced(&base, SEND_TIMEOUT).await;
                    captured
                        .header("access-control-allow-origin")
                        .map(str::trim)
                        == acao.map(str::trim)
                };
                ActiveResult {
                    issue,
                    refused,
                    summary: json!({
                        "attempted": true,
                        "sent": sent,
                        "attackerOrigin": origin,
                        "status": out.status,
                        "acao": got_acao,
                        "acac": got_acac,
                        "note": out.error.clone().unwrap_or_else(|| if let Some(to) = out.redirect() {
                            format!("the answer is a redirect out of the site, to {to}: not followed")
                        } else if sent {
                            "sent one crafted-Origin request".to_owned()
                        } else {
                            "request not sent (fence blocked a state-changing request, or the transport failed); offline analysis only".to_owned()
                        }),
                    }),
                }
            } else {
                ActiveResult {
                    issue: None,
                    refused: false,
                    summary: json!({ "attempted": false, "note": "active confirm disabled (activeConfirm=false)" }),
                }
            };

            ok(pretty(&report(
                self_origin.as_deref(),
                request_origin.as_deref(),
                acao,
                acac,
                active,
            )))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SELF: &str = "https://app.example";

    #[test]
    fn origin_of_extracts_scheme_host_port_and_lowercases_host() {
        assert_eq!(
            origin_of("https://API.Example.com/a/b?x=1").as_deref(),
            Some("https://api.example.com")
        );
        assert_eq!(
            origin_of("http://localhost:3000/x").as_deref(),
            Some("http://localhost:3000")
        );
        assert_eq!(
            origin_of("https://user:pw@h.test/x").as_deref(),
            Some("https://h.test")
        );
        assert_eq!(origin_of("not-a-url"), None);
    }

    #[test]
    fn credentials_allowed_only_on_true_case_insensitive() {
        assert!(credentials_allowed(Some("true")));
        assert!(credentials_allowed(Some("TRUE")));
        assert!(credentials_allowed(Some(" true ")));
        assert!(!credentials_allowed(Some("false")));
        assert!(!credentials_allowed(None));
    }

    #[test]
    fn evaluate_absent_or_same_origin_is_safe() {
        assert_eq!(evaluate(None, true, Some(SELF), false), None);
        assert_eq!(evaluate(Some(""), true, Some(SELF), false), None);
        // ACAO echoing the request's own origin is same-origin, not a finding.
        assert_eq!(evaluate(Some(SELF), true, Some(SELF), false), None);
        assert_eq!(
            evaluate(Some("HTTPS://APP.EXAMPLE"), true, Some(SELF), false),
            None
        );
    }

    #[test]
    fn evaluate_bare_wildcard_without_credentials_is_not_flagged() {
        // `*` alone is public-by-design; no credentialed read is possible.
        assert_eq!(evaluate(Some("*"), false, Some(SELF), false), None);
    }

    #[test]
    fn evaluate_wildcard_with_credentials_is_flagged_medium() {
        let issue = evaluate(Some("*"), true, Some(SELF), false).expect("wildcard+creds");
        assert_eq!(issue.id, "cors_wildcard_credentials");
        assert_eq!(issue.severity, "medium");
        // Browsers refuse the pair, so nothing can be read with it.
        assert!(issue.candidate);
    }

    #[test]
    fn evaluate_null_origin_is_medium_and_high_with_credentials() {
        let no_creds = evaluate(Some("null"), false, Some(SELF), false).expect("null");
        assert_eq!(no_creds.id, "cors_null_origin");
        assert_eq!(no_creds.severity, "medium");

        let creds = evaluate(Some("NULL"), true, Some(SELF), false).expect("null+creds");
        assert_eq!(creds.id, "cors_null_origin");
        assert_eq!(creds.severity, "high");
    }

    #[test]
    fn evaluate_specific_foreign_origin_offline_is_a_candidate() {
        // No credentials → medium, cross-origin read of unauthenticated data.
        let medium =
            evaluate(Some("https://evil.example"), false, Some(SELF), false).expect("foreign");
        assert_eq!(medium.id, "cors_reflect_origin");
        assert_eq!(medium.severity, "medium");
        assert!(
            medium.candidate,
            "offline observation is a candidate until confirmed"
        );

        // With credentials → high.
        let high =
            evaluate(Some("https://evil.example"), true, Some(SELF), false).expect("foreign+creds");
        assert_eq!(high.id, "cors_reflect_credentials");
        assert_eq!(high.severity, "high");
        assert!(high.candidate);
    }

    #[test]
    fn evaluate_reflected_attacker_origin_active_is_validated() {
        let proven =
            evaluate(Some("https://evil-x.example"), true, Some(SELF), true).expect("proven");
        assert_eq!(proven.id, "cors_reflect_credentials");
        assert_eq!(proven.severity, "high");
        assert!(
            !proven.candidate,
            "a reflected crafted origin is proven, not a candidate"
        );
    }

    #[test]
    fn dedup_keeps_validated_reflect_over_offline_candidate() {
        let offline = evaluate(Some("https://partner.example"), false, Some(SELF), false).unwrap();
        let active = evaluate(Some("https://evil-x.example"), true, Some(SELF), true).unwrap();
        let out = dedup_issues(vec![offline, active]);
        // Both are the reflect family → collapse to one, the validated high.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, "cors_reflect_credentials");
        assert!(!out[0].candidate);
    }

    #[test]
    fn dedup_keeps_null_and_reflect_as_separate_families() {
        let null = evaluate(Some("null"), true, Some(SELF), false).unwrap();
        let reflect = evaluate(Some("https://evil-x.example"), true, Some(SELF), true).unwrap();
        let out = dedup_issues(vec![null, reflect]);
        assert_eq!(out.len(), 2, "null and reflect are different problems");
    }

    #[test]
    fn report_sets_vulnerable_true_and_counts_findings() {
        let active = ActiveResult {
            issue: evaluate(Some("https://evil-x.example"), true, Some(SELF), true),
            refused: false,
            summary: json!({ "attempted": true, "sent": true }),
        };
        let out = report(
            Some(SELF),
            Some(SELF),
            Some("https://evil-x.example"),
            true,
            active,
        );
        assert_eq!(out["vulnerable"], json!(true));
        let findings = out["findings"].as_array().unwrap();
        assert_eq!(out["findingsCount"], json!(findings.len()));
        assert_eq!(findings[0]["severity"], "high");
        assert_eq!(findings[0]["status"], "validated");
    }

    #[tokio::test]
    async fn a_reflected_origin_is_found_even_when_the_body_breaks_off() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let read = socket.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..read]).into_owned();
            let origin = request
                .lines()
                .find_map(|line| line.strip_prefix("origin: "))
                .unwrap_or_default()
                .to_owned();
            // The headers come in full; the body stops short of its length.
            let reply = format!(
                "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: {origin}\r\n\
                 Access-Control-Allow-Credentials: true\r\nContent-Length: 100\r\n\r\nshort"
            );
            socket.write_all(reply.as_bytes()).unwrap();
        });
        let ctx = ToolContext::for_tests();
        let url = format!("http://127.0.0.1:{port}/api/me");
        ctx.traffic.lock().unwrap().upsert(
            rever_core::traffic::RequestPatch {
                request_id: "r1".to_owned(),
                url: Some(url),
                method: Some("GET".to_owned()),
                resource_type: Some("XHR".to_owned()),
                status: Some(200),
                ..Default::default()
            },
            0,
        );
        let result = CorsProbe.call(&ctx, json!({ "requestId": "r1" })).await;
        server.join().unwrap();
        let result = serde_json::to_value(&result).unwrap();
        let out: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap())
            .expect("the report");
        assert_eq!(out["active"]["sent"], json!(true), "{out}");
        assert_eq!(out["vulnerable"], json!(true), "{out}");
    }

    /// A grant the site chose is a candidate while nothing asked with a crafted origin,
    /// and nothing once the endpoint answered one without a grant. `*` with credentials
    /// stays a candidate: browsers refuse it.
    #[test]
    fn an_unproven_grant_is_a_candidate_and_no_hit() {
        for (acao, refused, rows) in [
            ("https://partner.example", false, 1),
            ("https://partner.example", true, 0),
            ("*", true, 1),
        ] {
            let active = ActiveResult {
                issue: None,
                refused,
                summary: json!({ "attempted": refused }),
            };
            let out = report(Some(SELF), Some(SELF), Some(acao), true, active);
            assert_eq!(out["vulnerable"], json!(false), "{acao}");
            assert_eq!(out["findingsCount"], json!(rows), "{acao} {refused}");
            if rows == 1 {
                assert_eq!(out["findings"][0]["status"], "candidate");
            }
        }
    }

    #[test]
    fn report_marks_not_vulnerable_when_grant_is_safe() {
        let active = ActiveResult {
            issue: None,
            refused: true,
            summary: json!({ "attempted": true, "sent": true }),
        };
        // ACAO echoes self origin → safe; active send reflected nothing.
        let out = report(Some(SELF), Some(SELF), Some(SELF), false, active);
        assert_eq!(out["vulnerable"], json!(false));
        assert_eq!(out["findingsCount"], json!(0));
    }
}
