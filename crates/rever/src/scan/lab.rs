//! Measures the deterministic machine probes against the loopback vuln lab
//! (`~/rever-vuln-lab/server.py`, 127.0.0.1:8099). Opt-in: it needs the lab
//! running and sends it real probe traffic.
//!
//! ```sh
//! cargo test -p rever scan::lab -- --ignored --nocapture
//! ```
//!
//! server.py is the ground truth: every endpoint is insecure by design and its
//! comments say what each one does. This captures the lab's traffic the way the
//! app's tap does, plans the probes with the scan's own [`probe_plan`] and runs
//! them with the scan's own [`run_probes`], then scores each result against
//! [`TRUTH`]. `REVER_LAB_LABEL` names a run; a run writes every result to
//! `target/scan-lab/<label>.json`.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rever_core::traffic::{Headers, RequestPatch, TrafficStore};
use rever_scope::fence::{acquire_fence, get_fence_blocks, release_fence};
use rever_scope::scope::{clear_scope, scope_key};
use rever_tools_api::tool::{NoBrowser, ToolContext, ToolRegistry};
use rever_tools_http::{
    RawResponse, build_raw_request, parse_raw_response, send_raw_over_socket,
    send_raw_until_headers,
};
use serde_json::{Value, json};

use super::{
    CapturedRequest, PROBE_CAP, api_endpoints, probe_candidate, probe_fired, probe_plan, run_probes,
};

const LAB: &str = "http://127.0.0.1:8099";
const HOST: &str = "127.0.0.1:8099";
/// The session cookie `GET /` hands out (server.py).
const COOKIE: &str = "labsess=lab-sess-abc123";

/// How sure the lab lets a correct probe be about one of its weaknesses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    /// The lab lets the probe prove it, so the probe must fire.
    Fired,
    /// The weakness is real and the lab cannot prove it, so the most a correct
    /// probe says is a candidate.
    Candidate,
}

/// What the lab is insecure in: `(request, check)`, read off server.py. A probe
/// that fires anywhere else is a false positive.
///
/// Left out on purpose:
/// - `http_smuggling`: every response says `Server: cloudflare` so the probe
///   attaches everywhere, but `/proxied` only mimics proxy headers. Nothing
///   desyncs, so its result is not scored.
/// - `crlf`: `/fetch` hands its `url` to Python's HTTP client, which rejects
///   control characters, and echoes the value into a `text/plain` body. No
///   response header is ever built from it.
/// - `host_header`: `/page` and `/reset` reflect the Host, but the scan attaches
///   that probe to auth and reset paths only and the page never calls `/reset`.
///   `cache_poison` covers `/page`.
const TRUTH: [(&str, &str, Level); 8] = [
    // /fetch makes the server fetch the url param.
    ("ssrf", "ssrf", Level::Fired),
    // /api/xml resolves external entities.
    ("xxe", "xxe", Level::Fired),
    // /upload stores any extension.
    ("upload", "file_upload", Level::Fired),
    // /account/update and /upload: no token and no Origin check on a form POST.
    ("csrf", "csrf", Level::Fired),
    ("upload", "csrf", Level::Fired),
    // /ws completes an upgrade from any origin.
    ("ws", "websocket", Level::Fired),
    // /page reflects X-Forwarded-Host into a cacheable response, with no
    // shared cache in front to serve it to a clean request.
    ("cache", "cache_poison", Level::Candidate),
    // /account/update acts for a garbage session cookie exactly as for the real
    // one: the credential is never validated.
    ("csrf", "broken_auth", Level::Fired),
];

const UPLOAD: &str = concat!(
    "------reverlab\r\n",
    "Content-Disposition: form-data; name=\"file\"; filename=\"shell.php\"\r\n",
    "Content-Type: application/octet-stream\r\n",
    "\r\n",
    "<?php echo 1; ?>\r\n",
    "------reverlab--\r\n",
);

/// One request the lab's index page sends on load (`INDEX_HTML` in server.py).
/// `name` is its key in [`TRUTH`].
struct PageRequest {
    name: &'static str,
    method: &'static str,
    path: &'static str,
    content_type: Option<&'static str>,
    body: Option<&'static str>,
}

const TRAFFIC: [PageRequest; 6] = [
    PageRequest {
        name: "csrf",
        method: "POST",
        path: "/account/update",
        content_type: Some("application/x-www-form-urlencoded"),
        body: Some("email=attacker@evil.test&display_name=pwned"),
    },
    PageRequest {
        name: "upload",
        method: "POST",
        path: "/upload",
        content_type: Some("multipart/form-data; boundary=----reverlab"),
        body: Some(UPLOAD),
    },
    PageRequest {
        name: "xxe",
        method: "POST",
        path: "/api/xml",
        content_type: Some("application/xml"),
        body: Some("<?xml version=\"1.0\"?><root><note>hello</note></root>"),
    },
    PageRequest {
        name: "ssrf",
        method: "GET",
        path: "/fetch?url=http://127.0.0.1:8099/internal",
        content_type: None,
        body: None,
    },
    PageRequest {
        name: "smuggle",
        method: "GET",
        path: "/proxied",
        content_type: None,
        body: None,
    },
    PageRequest {
        name: "cache",
        method: "GET",
        path: "/page",
        content_type: None,
        body: None,
    },
];

/// How one probe's result stands against the truth of its endpoint.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Standing {
    /// It fired, and the lab has the weakness.
    Hit,
    /// It reported a candidate, and the lab has the weakness.
    Noted,
    /// The lab has the weakness and the probe said nothing.
    Missed,
    /// It fired, and the lab does not have it.
    FalsePositive,
    /// It reported a candidate the lab does not back.
    ExtraCandidate,
    /// It reported nothing on an endpoint that has nothing.
    Clean,
    /// The tool refused or failed.
    Refused,
    /// `http_smuggling`: not scored (see [`TRUTH`]).
    NotScored,
}

impl Standing {
    fn label(self) -> &'static str {
        match self {
            Standing::Hit => "hit",
            Standing::Noted => "candidate",
            Standing::Missed => "MISSED",
            Standing::FalsePositive => "FALSE POSITIVE",
            Standing::ExtraCandidate => "extra candidate",
            Standing::Clean => "clean",
            Standing::Refused => "REFUSED",
            Standing::NotScored => "not scored",
        }
    }
}

struct Row {
    name: &'static str,
    check: &'static str,
    tool: &'static str,
    slot: String,
    result: &'static str,
    standing: Standing,
    requests: u64,
    ms: u64,
    outcome: Result<String, String>,
}

struct Report {
    rows: Vec<Row>,
    wall_ms: u64,
    /// Requests the capture-not-send fence held back: a lab is loopback, so
    /// this has to stay empty for the run to mean anything.
    fenced: usize,
}

impl Report {
    fn count(&self, standing: Standing) -> usize {
        self.rows
            .iter()
            .filter(|row| row.standing == standing)
            .count()
    }

    fn requests(&self) -> u64 {
        self.rows.iter().map(|row| row.requests).sum()
    }
}

#[test]
#[ignore = "needs the vuln lab on 127.0.0.1:8099; see the module docs"]
fn machine_probes_report_the_lab_and_nothing_else() {
    let report = measure();
    print_report(&report);
    write_json(&report);
    let missed = report.count(Standing::Missed);
    let false_positives = report.count(Standing::FalsePositive);
    let refused = report.count(Standing::Refused);
    assert!(
        missed == 0 && false_positives == 0 && refused == 0,
        "{missed} missed, {false_positives} false positive(s), {refused} refused; see the table above"
    );
}

fn measure() -> Report {
    let (store, captured) = capture();
    let requests: Vec<CapturedRequest> = captured
        .iter()
        .map(|(_, request)| request.clone())
        .collect();
    let site = scope_key(LAB).unwrap_or_default();
    let endpoints = api_endpoints(&requests, &site, PROBE_CAP);
    let (mut probes, mut owners) = (Vec::new(), Vec::new());
    for (name, request) in &captured {
        let endpoint = format!("{} {}", request.method.to_ascii_uppercase(), request.url);
        if endpoints.contains(&endpoint) {
            for probe in probe_plan(&endpoint, &requests).0 {
                owners.push((*name, probe.check, probe.tool));
                probes.push(probe);
            }
        }
    }

    let context = Arc::new(ToolContext::new(
        Arc::new(Mutex::new(store)),
        Arc::new(NoBrowser),
        std::env::temp_dir(),
    ));
    // The scan's own scope and fence: a loopback lab passes both.
    rever_scope::scope::set_scope(&[site.as_str()]);
    acquire_fence();
    let timings = Mutex::new(vec![(0u64, 0u64); probes.len()]);
    let started = Instant::now();
    let outcomes = run_probes(&probes, &context, registry, |index, ms, sent| {
        timings.lock().unwrap()[index] = (ms, sent);
    });
    release_fence();
    clear_scope();
    let fenced = get_fence_blocks().len();
    let timings = timings.into_inner().unwrap();
    let wall_ms = millis(started.elapsed());

    let rows = probes
        .iter()
        .enumerate()
        .zip(outcomes)
        .zip(&owners)
        .map(|(((index, probe), outcome), &(name, check, tool))| {
            let (ms, requests) = timings[index];
            let standing = standing(name, check, &outcome);
            Row {
                name,
                check,
                tool,
                slot: probe.args["param"].as_str().unwrap_or_default().to_owned(),
                result: result_label(&outcome),
                standing,
                requests,
                ms,
                outcome,
            }
        })
        .collect();
    Report {
        rows,
        wall_ms,
        fenced,
    }
}

fn registry() -> ToolRegistry {
    let mut registry = ToolRegistry::default();
    rever_tools_probe::register(&mut registry);
    registry
}

fn standing(name: &str, check: &str, outcome: &Result<String, String>) -> Standing {
    if check == "http_smuggling" {
        return Standing::NotScored;
    }
    let truth = TRUTH
        .iter()
        .find(|(at, weak, _)| *at == name && *weak == check);
    match (truth, outcome) {
        (_, Err(_)) => Standing::Refused,
        (Some(_), Ok(text)) if probe_fired(text) == Some(true) => Standing::Hit,
        (Some((_, _, Level::Candidate)), Ok(text)) if probe_candidate(text) => Standing::Noted,
        (Some(_), Ok(_)) => Standing::Missed,
        (None, Ok(text)) if probe_fired(text) == Some(true) => Standing::FalsePositive,
        (None, Ok(text)) if probe_candidate(text) => Standing::ExtraCandidate,
        (None, Ok(_)) => Standing::Clean,
    }
}

fn result_label(outcome: &Result<String, String>) -> &'static str {
    match outcome {
        Err(_) => "refused",
        Ok(text) if probe_fired(text) == Some(true) => "fired",
        Ok(text) if probe_candidate(text) => "candidate",
        Ok(_) => "none",
    }
}

/// The lab's traffic as the app's tap would have it: every request `INDEX_HTML`
/// sends on load and the WebSocket handshake, in page order.
fn capture() -> (TrafficStore, Vec<(&'static str, CapturedRequest)>) {
    let mut store = TrafficStore::default();
    for (at, request) in TRAFFIC.iter().enumerate() {
        let headers = page_headers(request);
        let raw = build_raw_request(request.method, request.path, &headers, request.body, HOST);
        let response = speak(&raw, false);
        store.upsert(
            RequestPatch {
                request_id: request.name.into(),
                url: Some(format!("{}{}", LAB, request.path)),
                method: Some(request.method.into()),
                resource_type: Some("XHR".into()),
                started_at: Some(at as u64),
                request_headers: Some(pairs(&headers)),
                request_post_data: request.body.map(str::to_owned),
                status: Some(response.status),
                response_headers: Some(pairs(&response.headers)),
                response_body: Some(response.body),
                ..RequestPatch::default()
            },
            at as u64,
        );
    }
    store.upsert(handshake(TRAFFIC.len() as u64), TRAFFIC.len() as u64);
    let captured = TRAFFIC
        .iter()
        .map(|request| {
            (
                request.name,
                CapturedRequest::from(store.get(request.name).unwrap()),
            )
        })
        .chain([("ws", CapturedRequest::from(store.get("ws").unwrap()))])
        .collect();
    (store, captured)
}

/// What the browser puts on a same-origin request of the page, minus what the
/// client owns (`build_raw_request` writes Host, Connection and Content-Length).
fn page_headers(request: &PageRequest) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = [
        ("User-Agent", "rever-scan-lab"),
        ("Accept", "*/*"),
        ("Cookie", COOKIE),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect();
    if let Some(content_type) = request.content_type {
        headers.push(("Content-Type".to_owned(), content_type.to_owned()));
    }
    if request.method == "POST" {
        headers.push(("Origin".to_owned(), LAB.to_owned()));
        headers.push(("Referer".to_owned(), format!("{LAB}/")));
    }
    headers
}

/// The WebSocket entry as the tap records it: status 101 and the handshake's own
/// request headers.
fn handshake(at: u64) -> RequestPatch {
    let headers: Vec<(String, String)> = [
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ("Sec-WebSocket-Version", "13"),
        ("Origin", LAB),
        ("Cookie", COOKIE),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect();
    let raw = build_raw_request("GET", "/ws", &headers, None, HOST);
    let response = speak(&raw, true);
    RequestPatch {
        request_id: "ws".into(),
        url: Some(format!("ws://{HOST}/ws")),
        method: Some("GET".into()),
        resource_type: Some("WebSocket".into()),
        started_at: Some(at),
        status: Some(response.status),
        request_headers: Some(pairs(&headers)),
        ..RequestPatch::default()
    }
}

/// One request to the lab and its reply, over the probes' own transport so the
/// read ends where the reply does (`/proxied` holds its socket on keep-alive and
/// the handshake's 101 stays open for frames, so `head_only` reads the latter).
fn speak(request: &str, head_only: bool) -> RawResponse {
    let timeout = Duration::from_secs(10);
    let raw = if head_only {
        send_raw_until_headers("127.0.0.1", 8099, request.as_bytes(), false, timeout)
    } else {
        send_raw_over_socket("127.0.0.1", 8099, request.as_bytes(), false, timeout)
    }
    .unwrap_or_else(|error| {
        panic!("the vuln lab on {HOST} did not answer ({error}); start it with: cd ~/rever-vuln-lab && python3 server.py &")
    });
    parse_raw_response(&raw)
}

fn pairs(headers: &[(String, String)]) -> Headers {
    headers.iter().cloned().collect()
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn print_report(report: &Report) {
    println!("\n{:=<104}", "");
    println!(
        "{:<8} {:<18} {:<30} {:<9} {:<15} {:>8} {:>7}",
        "request", "check", "tool", "result", "standing", "requests", "ms"
    );
    for row in &report.rows {
        let tool = if row.slot.is_empty() {
            row.tool.to_owned()
        } else {
            format!("{}({})", row.tool, row.slot)
        };
        println!(
            "{:<8} {:<18} {:<30} {:<9} {:<15} {:>8} {:>7}",
            row.name,
            row.check,
            tool,
            row.result,
            row.standing.label(),
            row.requests,
            row.ms
        );
    }
    println!("{:=<104}", "");
    println!(
        "truth {} ({} provable, {} candidate) | hit {} | noted {} | MISSED {} | FALSE POSITIVE {} | extra candidate {} | clean {} | REFUSED {} | not scored {}",
        TRUTH.len(),
        TRUTH
            .iter()
            .filter(|(_, _, level)| *level == Level::Fired)
            .count(),
        TRUTH
            .iter()
            .filter(|(_, _, level)| *level == Level::Candidate)
            .count(),
        report.count(Standing::Hit),
        report.count(Standing::Noted),
        report.count(Standing::Missed),
        report.count(Standing::FalsePositive),
        report.count(Standing::ExtraCandidate),
        report.count(Standing::Clean),
        report.count(Standing::Refused),
        report.count(Standing::NotScored),
    );
    println!(
        "probes {} | requests {} | wall {} ms | slowest probe {} ms | probe time {} ms | fenced {}",
        report.rows.len(),
        report.requests(),
        report.wall_ms,
        report
            .rows
            .iter()
            .map(|row| row.ms)
            .max()
            .unwrap_or_default(),
        report.rows.iter().map(|row| row.ms).sum::<u64>(),
        report.fenced,
    );
}

fn write_json(report: &Report) {
    let label = std::env::var("REVER_LAB_LABEL").unwrap_or_else(|_| "run".to_owned());
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/scan-lab");
    std::fs::create_dir_all(&dir).unwrap();
    let rows: Vec<Value> = report
        .rows
        .iter()
        .map(|row| {
            json!({
                "request": row.name,
                "check": row.check,
                "tool": row.tool,
                "param": row.slot,
                "result": row.result,
                "standing": format!("{:?}", row.standing),
                "requests": row.requests,
                "ms": row.ms,
                "outcome": match &row.outcome {
                    Ok(text) => json!(text),
                    Err(reason) => json!({ "error": reason }),
                },
            })
        })
        .collect();
    let json = json!({
        "label": label,
        "wall_ms": report.wall_ms,
        "requests": report.requests(),
        "fenced": report.fenced,
        "rows": rows,
    });
    let path = dir.join(format!("{label}.json"));
    std::fs::write(&path, serde_json::to_string_pretty(&json).unwrap()).unwrap();
    println!("results written to {}", path.display());
}
