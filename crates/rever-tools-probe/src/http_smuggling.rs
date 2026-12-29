//! `http_smuggling_probe` — HTTP request smuggling (CL.TE / TE.CL / TE.TE),
//! detected conservatively. Two stages:
//!
//! 1. Offline signals: read the captured response and report whether the
//!    endpoint sits behind a proxy / CDN chain (a `Via` header, an `X-Cache`
//!    header, or a fronting `Server`) over HTTP/1.1 keep-alive. These are the
//!    prerequisites for a desync and are info-level only: never a vulnerability
//!    by themselves, and the narrow attach matcher.
//! 2. Active (gated to loopback / lab hosts, exactly like `race_probe`): send a
//!    CL.TE and a TE.CL differential-timing probe (the Burp / Albinowax
//!    technique) over a raw socket. A crafted request where the front-end and
//!    back-end disagree on the body length makes the back-end wait for bytes
//!    that never arrive, so the connection hangs until the timeout. The delay is
//!    compared against a well-formed control request and must be reproduced
//!    across repeats before anything is reported. Only a reproduced timing
//!    differential is `vulnerable:true`; a single or inconsistent delay is a
//!    candidate at most. False positives are worse than misses here.
//!
//! SAFETY: a request-smuggling desync can corrupt OTHER users' requests on
//! shared or real infrastructure. The active desync test therefore fires ONLY
//! when the target is loopback or a declared lab host (the same fence gate
//! `race_probe` uses). On any other target the probe sends no desync payloads
//! and records a candidate note instead.
//!
//! Grounded in the public request-smuggling literature (PortSwigger / James
//! Kettle's timing-based CL.TE and TE.CL detection), not invented payloads.

use std::sync::PoisonError;
use std::time::{Duration, Instant};

use rever_core::traffic::Headers;
use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{
    build_spec_ignoring_body, measured, parse_raw_response, restore_marker, send_raw_until_headers,
    turned_away, wait_for_site,
};
use serde_json::{Value, json};
use url::Url;

/// How long the active socket waits. A desync makes the back-end hang until this
/// elapses; a healthy endpoint answers well inside it.
const RAW_TIMEOUT: Duration = Duration::from_secs(10);

/// The delay over the control that a request must show to count as a desync
/// signal. Set high on purpose: only a clear multi-second hang is believable,
/// and a noisy network must not read as a vulnerability.
const DESYNC_DELAY_MS: u64 = 5000;

/// Server header values that mark a reverse proxy / CDN in front of the origin —
/// where a front-end and a back-end can disagree about a request's length.
const FRONTING_SERVERS: &[&str] = &[
    "cloudflare",
    "cloudfront",
    "akamai",
    "fastly",
    "varnish",
    "squid",
    "envoy",
    "haproxy",
    "awselb",
    "gateway",
];

/// The offline prerequisites for a desync, read from the captured response.
/// Every field is info-level: a proxy chain is normal, not a bug.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxySignals {
    /// A `Via` header: an explicit proxy hop.
    pub via: bool,
    /// An `X-Cache` / `X-Cache-Hits` / `CF-Cache-Status` header: a caching layer.
    pub x_cache: bool,
    /// A `Server` header naming a known fronting proxy / CDN.
    pub server_fronting: bool,
    /// `Connection: keep-alive` (or no `Connection: close`) over HTTP/1.1: the
    /// persistent connection a desync rides on.
    pub keep_alive: bool,
}

impl ProxySignals {
    /// Whether a proxy / CDN chain fronts this endpoint: the narrow attach gate.
    /// A desync needs a front-end that is not the origin, so with no proxy signal
    /// the probe does not attach at all.
    pub fn has_proxy_chain(&self) -> bool {
        self.via || self.x_cache || self.server_fronting
    }
}

/// The value of the header named `name`, whatever its case.
fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Read the offline desync prerequisites from a captured response's headers.
pub fn detect_proxy_signals(headers: &[(String, String)]) -> ProxySignals {
    let server_fronting = header(headers, "server").is_some_and(|value| {
        let lower = value.to_ascii_lowercase();
        FRONTING_SERVERS.iter().any(|name| lower.contains(name))
    });
    // Proxy / CDN specific cache markers only. A bare `Age` is left out on
    // purpose: any cache may emit it, so it would widen the matcher past the
    // proxy-fronted endpoints this probe is meant for.
    let x_cache = ["x-cache", "x-cache-hits", "cf-cache-status", "x-served-by"]
        .iter()
        .any(|name| header(headers, name).is_some());
    // keep-alive is the default for HTTP/1.1, so it holds unless the response
    // explicitly asked to close the connection.
    let keep_alive = header(headers, "connection")
        .map(|value| !value.eq_ignore_ascii_case("close"))
        .unwrap_or(true);
    ProxySignals {
        via: header(headers, "via").is_some(),
        x_cache,
        server_fronting,
        keep_alive,
    }
}

/// Whether `http_smuggling_probe` should attach to an endpoint: a proxy / CDN
/// chain fronts it (offline signals present). Narrow by design, so the probe
/// never attaches to a plain single-origin endpoint.
pub fn is_smuggling_candidate(response_headers: &[(String, String)]) -> bool {
    detect_proxy_signals(response_headers).has_proxy_chain()
}

/// Whether the active desync send may run against `url`: only loopback or a
/// declared lab host, the same fence `race_probe` uses. The desync payload is
/// never sent anywhere else.
pub fn should_send_active(url: &str) -> bool {
    is_loopback_host(url) || is_lab_host(url)
}

/// The desync technique a request probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Technique {
    /// Front-end uses `Content-Length`, back-end uses `Transfer-Encoding`.
    ClTe,
    /// Front-end uses `Transfer-Encoding`, back-end uses `Content-Length`.
    TeCl,
}

impl Technique {
    fn label(self) -> &'static str {
        match self {
            Technique::ClTe => "CL.TE",
            Technique::TeCl => "TE.CL",
        }
    }
}

/// A well-formed baseline request to the same endpoint. Its round-trip time is
/// the control the attack requests are measured against.
pub fn build_control_request(host: &str, path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Connection: keep-alive\r\n\
         Accept: */*\r\n\
         Content-Length: 0\r\n\r\n"
    )
}

/// The CL.TE timing payload. The front-end honours `Content-Length: 4` and
/// forwards only `1\r\nA`; a back-end that honours `Transfer-Encoding: chunked`
/// reads the `1`-sized chunk, then waits for the next chunk that never comes, so
/// the connection hangs. A back-end that also uses `Content-Length` answers at
/// once — no delay, no finding.
pub fn build_clte_timing_probe(host: &str, path: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Connection: keep-alive\r\n\
         Content-Length: 4\r\n\
         Transfer-Encoding: chunked\r\n\r\n\
         1\r\nA\r\nX"
    )
}

/// The TE.CL timing payload. The front-end honours `Transfer-Encoding: chunked`
/// and forwards the terminating `0\r\n\r\n`; a back-end that honours
/// `Content-Length: 6` waits for the sixth body byte that never arrives, so the
/// connection hangs. A back-end that also uses `Transfer-Encoding` answers at
/// once — no delay, no finding.
pub fn build_tecl_timing_probe(host: &str, path: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Connection: keep-alive\r\n\
         Content-Length: 6\r\n\
         Transfer-Encoding: chunked\r\n\r\n\
         0\r\n\r\nX"
    )
}

/// Build the timing payload for a technique.
fn build_timing_probe(technique: Technique, host: &str, path: &str) -> String {
    match technique {
        Technique::ClTe => build_clte_timing_probe(host, path),
        Technique::TeCl => build_tecl_timing_probe(host, path),
    }
}

/// The verdict for one technique's timings against the control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimingVerdict {
    /// A reproduced timing differential: the attack hung on every repeat.
    pub vulnerable: bool,
    /// A delay appeared but was not reproduced on every repeat: a candidate only.
    pub candidate: bool,
    pub note: String,
}

/// Decide a technique from its control time and the repeated attack times. A
/// desync must hang on EVERY repeat (reproducible) and clear the delay
/// threshold over the control before it is reported; a single or inconsistent
/// delay is a candidate at most. This conservatism is the point: a false desync
/// claim is worse than a miss.
pub fn timing_verdict(control_ms: u64, attack_ms: &[u64]) -> TimingVerdict {
    let threshold = control_ms.saturating_add(DESYNC_DELAY_MS);
    let delayed = attack_ms.iter().filter(|&&t| t >= threshold).count();
    let reproduced = !attack_ms.is_empty() && delayed == attack_ms.len() && attack_ms.len() >= 2;
    if reproduced {
        return TimingVerdict {
            vulnerable: true,
            candidate: false,
            note: format!(
                "The crafted request delayed past {threshold}ms on all {} repeats against a control request of {control_ms}ms. That is a reproducible desync signal: the back end waits for bytes that never arrive.",
                attack_ms.len()
            ),
        };
    }
    if delayed >= 1 {
        return TimingVerdict {
            vulnerable: false,
            candidate: true,
            note: format!(
                "The delay showed in {delayed} of {} repeats so it did not reproduce. This stays a candidate instead of a confirmed desync.",
                attack_ms.len()
            ),
        };
    }
    TimingVerdict {
        vulnerable: false,
        candidate: false,
        note: format!(
            "The crafted requests did not delay meaningfully against the control ({control_ms}ms). No desync signal."
        ),
    }
}

/// A finding row for a confirmed desync, deduplicated by endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub endpoint: String,
    pub technique: &'static str,
    pub severity: &'static str,
    pub note: String,
}

/// Keep at most one finding per endpoint (dedup by endpoint), the first seen.
pub fn dedup_by_endpoint(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for finding in findings {
        if !out.iter().any(|kept| kept.endpoint == finding.endpoint) {
            out.push(finding);
        }
    }
    out
}

/// One active timing run for a technique: the control and the repeated attacks.
struct ActiveRun {
    technique: Technique,
    control_ms: u64,
    attack_ms: Vec<u64>,
    verdict: TimingVerdict,
}

/// Send `payload` over a raw socket and return how long the round trip took, in
/// milliseconds: the time until the head of the reply arrives. A hung (desync)
/// back end returns at the timeout; a healthy one well before. A back end on
/// keep-alive never closes the socket, so a wait for that close would time a
/// healthy request the same as a desynced one. `Err` for a request that did not
/// go out, or that the site had no time for: the time of a refusal says nothing about the back
/// end.
fn timed_send(host: &str, port: u16, payload: &str, tls: bool) -> Result<u64, String> {
    let bytes: Vec<u8> = payload.chars().map(|c| c as u8).collect();
    wait_for_site();
    let start = Instant::now();
    let head = send_raw_until_headers(host, port, &bytes, tls, RAW_TIMEOUT)?;
    let took = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let answer = parse_raw_response(&head);
    if turned_away(answer.status, &answer.headers) {
        return Err(format!(
            "The site had no time for a request (HTTP {}).",
            answer.status
        ));
    }
    Ok(took)
}

/// Run one technique: a control, then the discriminating request twice (a repeat
/// confirms a hang is reproducible, not a one-off network stall). `Err` says why the
/// technique was not tested.
fn run_technique(
    technique: Technique,
    host: &str,
    port: u16,
    path: &str,
    tls: bool,
) -> Result<ActiveRun, String> {
    let control_ms = timed_send(host, port, &build_control_request(host, path), tls)?;
    let payload = build_timing_probe(technique, host, path);
    let attack_ms = vec![
        timed_send(host, port, &payload, tls)?,
        timed_send(host, port, &payload, tls)?,
    ];
    let verdict = timing_verdict(control_ms, &attack_ms);
    Ok(ActiveRun {
        technique,
        control_ms,
        attack_ms,
        verdict,
    })
}

/// Response headers of the captured request as (name, value) pairs.
fn response_header_pairs(headers: Option<&Headers>) -> Vec<(String, String)> {
    headers
        .map(|headers| {
            headers
                .iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect()
        })
        .unwrap_or_default()
}

pub struct HttpSmugglingProbe;

impl Tool for HttpSmugglingProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "http_smuggling_probe",
            "Confirm HTTP request smuggling (CL.TE / TE.CL) at an HTTP/1.1 endpoint behind a proxy / CDN. Offline it only reports whether the captured response shows one in front (Via, X-Cache, a fronting Server) over keep-alive: info, never a vulnerability. Only when it does, it sends a CL.TE and a TE.CL timing probe over a raw socket. Only a delay against a well-formed control that comes back on every repeat is `vulnerable` true; a single one is a candidate. INTRUSIVE: a desync can corrupt other users' requests, so it sends ONLY to loopback / lab hosts and elsewhere records a candidate note.",
            crate::schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured request to an HTTP/1.1 endpoint fronted by a proxy / CDN" },
                    "active": { "type": "boolean", "description": "Also send the CL.TE and TE.CL timing probes over a raw socket (loopback / lab only); default true" }
                }),
                &["requestId"],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = crate::args::validate(&self.def(), &args) {
                return refusal;
            }
            let request_id = crate::args::text(&args, "requestId")
                .unwrap_or_default()
                .to_owned();
            let want_active = args.get("active").and_then(Value::as_bool).unwrap_or(true);

            let (base, signals) = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                let base = match build_spec_ignoring_body(&store, &request_id) {
                    Ok(spec) => restore_marker(spec),
                    Err(error) => return err(error),
                };
                let pairs = response_header_pairs(
                    store
                        .get(&request_id)
                        .and_then(|stored| stored.response_headers.as_ref()),
                );
                (base, detect_proxy_signals(&pairs))
            };

            let endpoint = format!("{} {}", base.method, base.url);
            let Ok(u) = Url::parse(&base.url) else {
                return err(format!("captured request has no valid URL: {}", base.url));
            };
            let host = u.host_str().unwrap_or("").to_owned();
            let port = u
                .port_or_known_default()
                .unwrap_or(if u.scheme() == "https" { 443 } else { 80 });
            let tls = u.scheme() == "https";
            let path_and_search = match u.query() {
                Some(query) => format!("{}?{query}", u.path()),
                None => u.path().to_owned(),
            };

            let mut runs: Vec<ActiveRun> = Vec::new();
            let mut active_note = String::new();
            let mut not_tested: Vec<String> = Vec::new();
            // The active desync test only runs where a proxy chain is present (the
            // narrow matcher) AND the target is one we own (the fence).
            if want_active && signals.has_proxy_chain() {
                if should_send_active(&base.url) {
                    for technique in [Technique::ClTe, Technique::TeCl] {
                        // What is compared belongs to one moment.
                        let _measured = measured().await;
                        match run_technique(technique, &host, port, &path_and_search, tls) {
                            Ok(run) => runs.push(run),
                            Err(why) => not_tested
                                .push(format!("{} was not tested. {why}", technique.label())),
                        }
                    }
                    active_note = not_tested.join(" ");
                } else {
                    active_note = "desync sends skipped: not a loopback / lab target".to_owned();
                }
            } else if want_active && !signals.has_proxy_chain() {
                active_note =
                    "No proxy / CDN signal so the desync sends were skipped: the smuggling prerequisite is missing."
                        .to_owned();
            }

            let findings = dedup_by_endpoint(
                runs.iter()
                    .filter(|run| run.verdict.vulnerable)
                    .map(|run| Finding {
                        endpoint: endpoint.clone(),
                        technique: run.technique.label(),
                        severity: "critical",
                        note: format!(
                            "{} desync confirmed: {}",
                            run.technique.label(),
                            run.verdict.note
                        ),
                    })
                    .collect(),
            );
            let vulnerable = !findings.is_empty();
            // Without a finding the answer would read as "no signal". What the technique that
            // did run saw goes along.
            if !vulnerable && !not_tested.is_empty() {
                not_tested.extend(runs.iter().map(|run| {
                    format!(
                        "{} ran with {:?} ms. {}",
                        run.technique.label(),
                        run.attack_ms,
                        run.verdict.note
                    )
                }));
                return err(not_tested.join(" "));
            }

            ok(crate::pretty(&json!({
                "vulnerable": vulnerable,
                "findingsCount": findings.len(),
                "endpoint": endpoint,
                "offline": {
                    "via": signals.via,
                    "xCache": signals.x_cache,
                    "serverFronting": signals.server_fronting,
                    "keepAlive": signals.keep_alive,
                    "hasProxyChain": signals.has_proxy_chain(),
                    "note": "A proxy / CDN chain and keep-alive are desync prerequisites and are not a vulnerability by themselves.",
                },
                "active": runs
                    .iter()
                    .map(|run| json!({
                        "technique": run.technique.label(),
                        "controlMs": run.control_ms,
                        "attackMs": run.attack_ms,
                        "vulnerable": run.verdict.vulnerable,
                        "candidate": run.verdict.candidate,
                        "note": run.verdict.note,
                    }))
                    .collect::<Vec<_>>(),
                "activeNote": active_note,
                "findings": findings
                    .iter()
                    .map(|finding| json!({
                        "endpoint": finding.endpoint,
                        "technique": finding.technique,
                        "severity": finding.severity,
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

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn detect_proxy_signals_reads_via_xcache_server_and_keepalive() {
        let signals = detect_proxy_signals(&pairs(&[
            ("Via", "1.1 varnish"),
            ("X-Cache", "HIT"),
            ("Server", "cloudflare"),
            ("Connection", "keep-alive"),
        ]));
        assert!(signals.via);
        assert!(signals.x_cache);
        assert!(signals.server_fronting);
        assert!(signals.keep_alive);
        assert!(signals.has_proxy_chain());
    }

    #[test]
    fn keep_alive_defaults_true_but_connection_close_clears_it() {
        assert!(detect_proxy_signals(&pairs(&[("Server", "nginx")])).keep_alive);
        assert!(!detect_proxy_signals(&pairs(&[("Connection", "close")])).keep_alive);
    }

    #[test]
    fn plain_origin_without_proxy_signals_is_not_a_candidate() {
        // A bare origin server (nginx, no proxy headers) is not fronted: the
        // narrow matcher must not attach.
        let signals = detect_proxy_signals(&pairs(&[
            ("Server", "nginx/1.25"),
            ("Content-Type", "text/html"),
        ]));
        assert!(!signals.has_proxy_chain());
        assert!(!is_smuggling_candidate(&pairs(&[
            ("Server", "nginx/1.25"),
            ("Content-Type", "text/html"),
        ])));
    }

    #[test]
    fn is_smuggling_candidate_true_only_behind_a_proxy_chain() {
        assert!(is_smuggling_candidate(&pairs(&[("Via", "1.1 proxy")])));
        assert!(is_smuggling_candidate(&pairs(&[(
            "CF-Cache-Status",
            "DYNAMIC"
        )])));
        assert!(is_smuggling_candidate(&pairs(&[("Server", "AkamaiGHost")])));
        assert!(!is_smuggling_candidate(&pairs(&[("Server", "gunicorn")])));
        assert!(!is_smuggling_candidate(&[]));
    }

    #[test]
    fn clte_payload_sends_both_length_headers_and_a_chunk() {
        let payload = build_clte_timing_probe("x.test", "/");
        assert!(payload.contains("Content-Length: 4\r\n"));
        assert!(payload.contains("Transfer-Encoding: chunked\r\n"));
        // The chunked body: a size-1 chunk the back-end reads before it hangs.
        assert!(payload.ends_with("\r\n\r\n1\r\nA\r\nX"));
        assert!(payload.starts_with("POST / HTTP/1.1\r\n"));
    }

    #[test]
    fn tecl_payload_sends_both_length_headers_and_a_terminating_chunk() {
        let payload = build_tecl_timing_probe("x.test", "/api");
        assert!(payload.contains("Content-Length: 6\r\n"));
        assert!(payload.contains("Transfer-Encoding: chunked\r\n"));
        // The terminating 0 chunk, then one byte the CL back-end still waits for.
        assert!(payload.ends_with("\r\n\r\n0\r\n\r\nX"));
    }

    #[test]
    fn control_request_is_well_formed_and_complete() {
        let control = build_control_request("x.test", "/path");
        assert!(control.starts_with("GET /path HTTP/1.1\r\n"));
        assert!(control.contains("Host: x.test\r\n"));
        assert!(control.contains("Content-Length: 0\r\n"));
        // A complete request ends with the blank line and no dangling body.
        assert!(control.ends_with("\r\n\r\n"));
    }

    #[test]
    fn timing_verdict_confirms_only_a_reproduced_delay() {
        // Both repeats hung well past control + threshold: reproduced desync.
        let verdict = timing_verdict(100, &[10_000, 10_050]);
        assert!(verdict.vulnerable);
        assert!(!verdict.candidate);
        assert!(verdict.note.contains("reproducible"));
    }

    #[test]
    fn timing_verdict_one_off_delay_is_a_candidate_not_a_finding() {
        // Only one of two repeats delayed: not reproducible, candidate at most.
        let verdict = timing_verdict(100, &[10_000, 120]);
        assert!(!verdict.vulnerable);
        assert!(verdict.candidate);
    }

    #[test]
    fn timing_verdict_single_sample_cannot_confirm() {
        // A lone delayed sample has no repeat to confirm it: candidate at most.
        let verdict = timing_verdict(100, &[10_000]);
        assert!(!verdict.vulnerable);
        assert!(verdict.candidate);
    }

    #[test]
    fn timing_verdict_no_delay_is_safe() {
        let verdict = timing_verdict(100, &[150, 160]);
        assert!(!verdict.vulnerable);
        assert!(!verdict.candidate);
        assert!(verdict.note.contains("No desync signal"));
    }

    #[test]
    fn dedup_by_endpoint_keeps_one_finding_per_endpoint() {
        let findings = vec![
            Finding {
                endpoint: "POST http://x/".to_owned(),
                technique: "CL.TE",
                severity: "critical",
                note: "a".to_owned(),
            },
            Finding {
                endpoint: "POST http://x/".to_owned(),
                technique: "TE.CL",
                severity: "critical",
                note: "b".to_owned(),
            },
            Finding {
                endpoint: "POST http://y/".to_owned(),
                technique: "CL.TE",
                severity: "critical",
                note: "c".to_owned(),
            },
        ];
        let deduped = dedup_by_endpoint(findings);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].technique, "CL.TE");
        assert_eq!(deduped[0].endpoint, "POST http://x/");
        assert_eq!(deduped[1].endpoint, "POST http://y/");
    }

    #[test]
    fn active_send_is_skipped_on_a_non_loopback_host() {
        // The fence: the desync payload is sent only to loopback / lab targets.
        assert!(!should_send_active("https://shop.example.com/"));
        assert!(!should_send_active("https://api.real-target.test/login"));
        // Loopback is always allowed (local benchmarks confirm the technique).
        assert!(should_send_active("http://127.0.0.1:8777/"));
        assert!(should_send_active("http://localhost:3000/api"));
    }

    #[test]
    fn a_healthy_endpoint_on_keep_alive_is_timed_to_its_reply() {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // Answers at once and then holds the socket, as a back end on keep-alive
        // does: the control request would read as a 10 second hang otherwise.
        let held = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let _ = socket.read(&mut request);
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            let _ = socket.read(&mut request);
        });
        let control_ms = timed_send(
            "127.0.0.1",
            port,
            &build_control_request("127.0.0.1", "/x"),
            false,
        )
        .unwrap();
        held.join().unwrap();
        assert!(
            control_ms < DESYNC_DELAY_MS,
            "the reply came at once but was timed at {control_ms} ms"
        );
    }

    /// Every check of a scan waits while the site wants a pause, and this one takes the time.
    #[test]
    fn a_pause_of_the_site_is_not_in_the_time_of_a_request() {
        use std::io::{Read as _, Write as _};
        use std::sync::Arc;

        use rever_scope::site_pause::{Answer, SitePause, now_ms};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let _ = socket.read(&mut [0u8; 2048]);
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        let site = format!("http://127.0.0.1:{port}/");
        let pause = Arc::new(SitePause::new(&site));
        pause.answered(Answer {
            url: &site,
            sent_ms: now_ms(),
            status: 429,
            retry_after: Some("1"),
            is_page: false,
        });
        let began = Instant::now();
        // The pause holds for as long as the thread lives.
        let timed = std::thread::spawn(move || {
            rever_tools_http::pause_on(pause);
            let request = build_control_request("127.0.0.1", "/x");
            timed_send("127.0.0.1", port, &request, false)
        });
        let ms = timed.join().unwrap().unwrap();
        assert!(began.elapsed().as_millis() >= 900, "it did not wait");
        assert!(ms < 700, "the pause is in the time: {ms} ms");
    }

    /// The answer of the probe for a captured `GET` of `url` behind a proxy.
    async fn probed(url: String) -> (bool, String) {
        let ctx = ToolContext::for_tests();
        let request = rever_core::traffic::RequestPatch {
            request_id: "r".to_owned(),
            url: Some(url),
            method: Some("GET".to_owned()),
            response_headers: Some([("Via".to_owned(), "1.1 proxy".to_owned())].into()),
            ..Default::default()
        };
        ctx.traffic.lock().unwrap().upsert(request, 1);
        let result = HttpSmugglingProbe
            .call(&ctx, json!({ "requestId": "r" }))
            .await;
        let rever_tools_api::utils::Content::Text { text } =
            result.content.into_iter().next().unwrap();
        (result.is_error, text)
    }

    #[tokio::test]
    async fn a_technique_that_ran_is_told_next_to_one_that_did_not() {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // The site is gone after the three requests of the first technique.
        std::thread::spawn(move || {
            let mut open = Some(listener);
            for left in (0..3).rev() {
                let (mut socket, _) = open.as_ref().unwrap().accept().unwrap();
                if left == 0 {
                    open = None;
                }
                let _ = socket.read(&mut [0u8; 2048]);
                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        let (is_error, text) = probed(format!("http://127.0.0.1:{port}/x")).await;
        assert!(
            is_error && text.starts_with("TE.CL was not tested. "),
            "{text}"
        );
        assert!(text.contains("CL.TE ran with ["), "{text}");
    }

    #[tokio::test]
    async fn a_refusal_of_a_busy_site_is_no_measure_of_the_time() {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                let _ = socket.read(&mut [0u8; 2048]);
                let _ = socket.write_all(b"HTTP/1.1 429 Busy\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let (is_error, text) = probed(format!("http://127.0.0.1:{port}/x")).await;
        assert!(is_error, "{text}");
        for technique in ["CL.TE", "TE.CL"] {
            let said = "was not tested. The site had no time for a request (HTTP 429).";
            assert!(text.contains(&format!("{technique} {said}")), "{text}");
        }
    }

    #[tokio::test]
    async fn a_probe_whose_requests_were_held_is_not_tested_and_not_clean() {
        use std::io::{Read as _, Write as _};
        use std::sync::{Arc, Mutex};

        use rever_scope::fence::{
            OwnSiteScan, clear_owned_hosts, judge_tools, set_own_site_scan, set_owned_hosts,
        };
        use rever_scope::own_send::NOT_SENT;

        // A name of this computer that no rule takes for one: `localhost`, written out to
        // the root. The probe connects to the first address of a name, as `bind` does.
        let listener = std::net::TcpListener::bind("localhost.:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let methods: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = methods.clone();
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { return };
                let mut request = [0u8; 2048];
                let read = socket.read(&mut request).unwrap_or(0);
                let method = request[..read].split(|byte| *byte == b' ').next();
                let method = String::from_utf8_lossy(method.unwrap_or_default());
                seen.lock().unwrap().push(method.into_owned());
                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        let probe = async || {
            let (is_error, text) = probed(format!("http://localhost.:{port}/x")).await;
            let methods = std::mem::take(&mut *methods.lock().unwrap());
            (is_error, text, methods)
        };

        set_owned_hosts(&["localhost"]);
        set_own_site_scan(Some(OwnSiteScan::Held));
        judge_tools();
        let held = probe().await;
        set_own_site_scan(None);
        let sent = probe().await;
        clear_owned_hosts();

        let (is_error, text, methods) = held;
        assert!(is_error && !text.contains("No desync signal"), "{text}");
        for technique in ["CL.TE", "TE.CL"] {
            assert!(
                text.contains(&format!("{technique} was not tested. {NOT_SENT}")),
                "{text}"
            );
        }
        assert_eq!(methods, ["GET", "GET"]);
        let (is_error, text, methods) = sent;
        assert!(!is_error && text.contains("No desync signal"), "{text}");
        assert_eq!(methods, ["GET", "POST", "POST", "GET", "POST", "POST"]);
    }
}
