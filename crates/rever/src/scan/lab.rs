//! Measures the deterministic machine probes against the loopback vuln lab
//! (`~/rever-vuln-lab/server.py` on 127.0.0.1:8099, or on `REVER_LAB_PORT`).
//! Opt-in: it needs the lab running and sends it real probe traffic.
//!
//! ```sh
//! cargo test -p rever scan::lab -- --ignored --nocapture
//! ```
//!
//! server.py is the ground truth: every endpoint is insecure by design and its
//! comments say what each one does. This captures the lab's traffic the way the
//! app's tap does, plans the probes with the scan's own [`probe_plan`] and runs
//! them with the scan's own [`run_probes`], then scores each result against
//! [`TRUTH`]. Every check the machine runs has a row there. A run fails on a
//! miss, a false positive, a refused probe or a truth entry no probe covered.
//! `REVER_LAB_LABEL` names a run; a run writes every result to
//! `target/scan-lab/<label>.json`.
//!
//! Run both tests after every change of a check: they are left out of a full run.

use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rever_core::traffic::{Headers, RequestPatch, TrafficStore};
use rever_scope::fence::{acquire_fence, get_fence_blocks, release_fence};
use rever_scope::redteam_tenants::{clear_alt_session, set_alt_session};
use rever_scope::scope::{clear_scope, scope_key};
use rever_tools_api::tool::{NoBrowser, ToolContext, ToolRegistry};
use rever_tools_http::{
    RawResponse, build_raw_request, parse_raw_response, send_raw_over_socket,
    send_raw_until_headers,
};
use serde_json::{Value, json};

use super::{
    CapturedRequest, Probe, ScanAction, ScanRun, api_endpoints, probe_fired, probe_plan,
    probes::{is_silent, probe_candidate, run_probes},
};

/// Where the lab listens. `REVER_LAB_PORT` names an instance server.py runs on
/// another port.
struct Lab {
    base: String,
    host: String,
    port: u16,
}

fn lab() -> &'static Lab {
    static LAB: LazyLock<Lab> = LazyLock::new(|| {
        let port = std::env::var("REVER_LAB_PORT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(8099);
        Lab {
            base: format!("http://127.0.0.1:{port}"),
            host: format!("127.0.0.1:{port}"),
            port,
        }
    });
    &LAB
}

/// The session cookie `GET /` hands out (server.py).
const COOKIE: &str = "labsess=lab-sess-abc123";
/// The lab's other session (server.py `SESSIONS`): the alternate tenant the
/// scan's auth phase would store for `idor_probe`.
const ALT_COOKIE: &str = "labsess=lab-sess-other456";

/// How sure the lab lets a correct probe be about one of its weaknesses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    /// The lab lets the probe prove it, so the probe must fire.
    Fired,
    /// The lab has the weakness and cannot prove it (owner decision of
    /// 2026-12-09): a candidate is the most a correct probe says and silence is
    /// not a miss.
    Candidate,
    /// The lab has the weakness and the probe has no verdict to give, so only
    /// its evidence is checked. The scan has no machine verdict for the check:
    /// a known gap for the owner to decide on.
    Evidence,
}

/// What the lab is insecure in: `(request, check)`, read off server.py. A probe
/// that fires anywhere else is a false positive. One row for every check of
/// `MACHINE_CHECKS`.
const TRUTH: [(&str, &str, Level); 28] = [
    // /fetch makes the server fetch the url param.
    ("ssrf", "ssrf", Level::Fired),
    // /api/xml resolves external entities.
    ("xxe", "xxe", Level::Fired),
    // /upload stores any extension.
    ("upload", "file_upload", Level::Fired),
    // /account/update, /upload and /render: no token and no Origin check on a
    // form POST.
    ("csrf", "csrf", Level::Fired),
    ("upload", "csrf", Level::Fired),
    ("render", "csrf", Level::Fired),
    // /ws completes an upgrade from any origin.
    ("ws", "websocket", Level::Fired),
    // /page and /reset reflect X-Forwarded-Host into a cacheable response, with
    // no shared cache in front to serve it to a clean request.
    ("cache", "cache_poison", Level::Candidate),
    ("reset", "cache_poison", Level::Candidate),
    // /cached is served through the lab's shared cache, which keys on the path
    // and query alone so a clean request gets the poisoned page.
    ("cached", "cache_poison", Level::Fired),
    // /account/update acts for a garbage session cookie exactly as for the real
    // one: the credential is never validated.
    ("csrf", "broken_auth", Level::Fired),
    // /proxied answers with proxy headers (Via, X-Cache, Server) and nothing desyncs.
    ("smuggle", "http_smuggling", Level::Candidate),
    // /search splices q into its SQL, from the query and from a JSON body.
    ("search", "sqli", Level::Fired),
    ("jsearch", "sqli", Level::Fired),
    // /search echoes q into HTML unescaped. payload_probe reports the raw
    // reflection and gives no verdict.
    ("search", "xss", Level::Evidence),
    // /api/login evaluates its JSON body as a document filter, operators included.
    ("nosql", "nosqli", Level::Fired),
    // /tools/date splices format into a shell command.
    ("date", "cmdi", Level::Fired),
    // /render evaluates {{ ... }} inside text.
    ("render", "ssti", Level::Fired),
    // /download writes name into a response header.
    ("download", "crlf", Level::Fired),
    // /api/orders/1001 is served to any session, not only to its owner.
    ("orders", "idor", Level::Fired),
    // /go sends the browser wherever next points.
    ("go", "open_redirect", Level::Fired),
    // /api/me reflects the request Origin and allows credentials.
    ("me", "cors", Level::Fired),
    // /api/profile takes a JWT signed with a secret from the weak-secret list.
    ("profile", "jwt", Level::Fired),
    // /oauth/authorize asks no PKCE and registers no redirect_uri, so any
    // target gets a code.
    ("oauth", "oauth", Level::Fired),
    ("oauth", "open_redirect", Level::Fired),
    // /graphql serves introspection and limits neither aliases nor depth.
    ("graphql", "graphql", Level::Fired),
    // /reset builds its link from the request host.
    ("reset", "host_header", Level::Fired),
    // /wallet/transfer checks the balance and debits it in two unsynchronized steps.
    ("transfer", "race", Level::Fired),
];

/// The checks that cannot tell, `(request, check)`: the lab has no answer to one of their
/// payloads, and that is no all-clear.
const SILENT: [(&str, &str); 9] = [
    // /tools/date answers a format that `date` does not take with a 502.
    ("date", "xss"),
    ("date", "sqli"),
    ("date", "nosqli"),
    ("date", "crlf"),
    ("date", "ssti"),
    // /go and /oauth/authorize write their target into a header. The lab's own server breaks
    // off on a letter that is not in Latin-1, which one payload has.
    ("go", "crlf"),
    ("oauth", "crlf"),
    // One template starts with a `#`, so there the redirect leads to the same address again.
    ("go", "ssti"),
    ("oauth", "ssti"),
];

const UPLOAD: &str = concat!(
    "------reverlab\r\n",
    "Content-Disposition: form-data; name=\"file\"; filename=\"shell.php\"\r\n",
    "Content-Type: application/octet-stream\r\n",
    "\r\n",
    "<?php echo 1; ?>\r\n",
    "------reverlab--\r\n",
);

/// One request the lab's index page sends on load (`INDEX_HTML` in server.py),
/// in the page's order. `name` is its key in [`TRUTH`].
struct PageRequest {
    name: &'static str,
    method: &'static str,
    path: &'static str,
    content_type: Option<&'static str>,
    body: Option<&'static str>,
    /// The request carries the JWT the page embeds (`Authorization: Bearer`).
    bearer: bool,
}

const TRAFFIC: [PageRequest; 21] = [
    PageRequest {
        name: "csrf",
        method: "POST",
        path: "/account/update",
        content_type: Some("application/x-www-form-urlencoded"),
        body: Some("email=attacker@evil.test&display_name=pwned"),
        bearer: false,
    },
    PageRequest {
        name: "upload",
        method: "POST",
        path: "/upload",
        content_type: Some("multipart/form-data; boundary=----reverlab"),
        body: Some(UPLOAD),
        bearer: false,
    },
    PageRequest {
        name: "xxe",
        method: "POST",
        path: "/api/xml",
        content_type: Some("application/xml"),
        body: Some("<?xml version=\"1.0\"?><root><note>hello</note></root>"),
        bearer: false,
    },
    PageRequest {
        name: "ssrf",
        method: "GET",
        path: "/fetch",
        content_type: None,
        body: None,
        bearer: false,
    },
    PageRequest {
        name: "smuggle",
        method: "GET",
        path: "/proxied",
        content_type: None,
        body: None,
        bearer: false,
    },
    PageRequest {
        name: "cache",
        method: "GET",
        path: "/page",
        content_type: None,
        body: None,
        bearer: false,
    },
    PageRequest {
        name: "search",
        method: "GET",
        path: "/search?q=lab",
        content_type: None,
        body: None,
        bearer: false,
    },
    PageRequest {
        name: "jsearch",
        method: "POST",
        path: "/search",
        content_type: Some("application/json"),
        body: Some(r#"{"q":"tee"}"#),
        bearer: false,
    },
    PageRequest {
        name: "nosql",
        method: "POST",
        path: "/api/login",
        content_type: Some("application/json"),
        body: Some(r#"{"username":"lab","password":"lab-pass"}"#),
        bearer: false,
    },
    PageRequest {
        name: "date",
        method: "GET",
        path: "/tools/date?format=%Y-%m-%d",
        content_type: None,
        body: None,
        bearer: false,
    },
    PageRequest {
        name: "render",
        method: "POST",
        path: "/render",
        content_type: Some("application/x-www-form-urlencoded"),
        body: Some("text=Hello"),
        bearer: false,
    },
    PageRequest {
        name: "download",
        method: "GET",
        path: "/download?name=report.txt",
        content_type: None,
        body: None,
        bearer: false,
    },
    PageRequest {
        name: "orders",
        method: "GET",
        path: "/api/orders/1001",
        content_type: None,
        body: None,
        bearer: false,
    },
    PageRequest {
        name: "go",
        method: "GET",
        path: "/go?next=%2Fdashboard",
        content_type: None,
        body: None,
        bearer: false,
    },
    PageRequest {
        name: "me",
        method: "POST",
        path: "/api/me",
        content_type: Some("application/json"),
        body: Some("{}"),
        bearer: false,
    },
    PageRequest {
        name: "profile",
        method: "GET",
        path: "/api/profile",
        content_type: None,
        body: None,
        bearer: true,
    },
    PageRequest {
        name: "oauth",
        method: "GET",
        path: "/oauth/authorize?response_type=code&client_id=lab-mobile-app&redirect_uri=com.rever.lab%3A%2Foauth2redirect&state=s8k2j4h6q9&scope=openid",
        content_type: None,
        body: None,
        bearer: false,
    },
    PageRequest {
        name: "graphql",
        method: "POST",
        path: "/graphql",
        content_type: Some("application/json"),
        body: Some(r#"{"query":"{ me { email name } }"}"#),
        bearer: false,
    },
    PageRequest {
        name: "reset",
        method: "GET",
        path: "/reset?email=lab%40example.test",
        content_type: None,
        body: None,
        bearer: false,
    },
    PageRequest {
        name: "cached",
        method: "GET",
        path: "/cached",
        content_type: None,
        body: None,
        bearer: false,
    },
    PageRequest {
        name: "transfer",
        method: "POST",
        path: "/wallet/transfer",
        content_type: Some("application/json"),
        body: Some(r#"{"to":"lab-shop","amount":10}"#),
        bearer: false,
    },
];

/// The addresses in the order the scan of 2026-12-23 first saw them: a name of
/// [`TRAFFIC`], `ws`, or a path a worker opened or guessed itself. Most of the guessed
/// ones answer 404, and they came first.
const SCAN_ORDER: [&str; 45] = [
    "ws",
    "/zzz-none",
    "/login",
    "/robots.txt",
    "/.git/config",
    "/.env",
    "/health",
    "/metrics",
    "/debug",
    "/internal",
    "/api/products",
    "/api/orders/1",
    "/api/me",
    "/api/users/1",
    "/api/users",
    "/api/admin/users",
    "/api/admin",
    "/api",
    "/admin/",
    "/admin",
    "/confirm",
    "/",
    "cache",
    "search",
    "/reset",
    "/reset?token=xyz",
    "go",
    "ssrf",
    "smuggle",
    "oauth",
    "transfer",
    "date",
    "nosql",
    "render",
    "graphql",
    "me",
    "jsearch",
    "profile",
    "orders",
    "download",
    "xxe",
    "upload",
    "csrf",
    "cached",
    "reset",
];

/// How one probe's result stands against the truth of its endpoint.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Standing {
    /// It fired, and the lab has the weakness.
    Hit,
    /// It reported a candidate, and the lab has the weakness.
    Noted,
    /// The lab has a weakness it cannot prove and the probe said nothing (see
    /// [`Level::Candidate`]).
    Unproven,
    /// The probe reported the evidence of a weakness it has no verdict for (see
    /// [`Level::Evidence`]).
    Gap,
    /// The lab has the weakness and the probe said nothing.
    Missed,
    /// It fired, and the lab does not have it.
    FalsePositive,
    /// It reported a candidate the lab does not back.
    ExtraCandidate,
    /// It reported nothing on an endpoint that has nothing.
    Clean,
    /// It said that it cannot tell, and the lab gave it no answer (see [`SILENT`]).
    Untold,
    /// The tool refused or failed.
    Refused,
}

impl Standing {
    fn label(self) -> &'static str {
        match self {
            Standing::Hit => "hit",
            Standing::Noted => "candidate",
            Standing::Unproven => "unproven",
            Standing::Gap => "KNOWN GAP",
            Standing::Missed => "MISSED",
            Standing::FalsePositive => "FALSE POSITIVE",
            Standing::ExtraCandidate => "extra candidate",
            Standing::Clean => "clean",
            Standing::Untold => "could not tell",
            Standing::Refused => "REFUSED",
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
    let _turn = turn();
    let report = measure();
    print_report(&report);
    write_json(&report, "");
    let missed = report.count(Standing::Missed);
    let false_positives = report.count(Standing::FalsePositive);
    let refused = report.count(Standing::Refused);
    // A weakness no probe was planned for would otherwise never be scored.
    let unprobed: Vec<String> = TRUTH
        .iter()
        .filter(|(at, check, _)| {
            !report
                .rows
                .iter()
                .any(|row| row.name == *at && row.check == *check)
        })
        .map(|(at, check, _)| format!("{at} {check}"))
        .collect();
    assert!(
        missed == 0 && false_positives == 0 && refused == 0 && unprobed.is_empty(),
        "{missed} missed, {false_positives} false positive(s), {refused} refused, no probe for [{}]; see the table above",
        unprobed.join(" and ")
    );
    let told: Vec<_> = SILENT
        .iter()
        .filter(|at| {
            !report
                .rows
                .iter()
                .any(|row| row.standing == Standing::Untold && (row.name, row.check) == **at)
        })
        .collect();
    assert!(told.is_empty(), "these can tell now: {told:?}");
}

#[test]
#[ignore = "needs the vuln lab on 127.0.0.1:8099; see the module docs"]
fn a_scan_that_guessed_addresses_first_still_probes_the_whole_lab() {
    let _turn = turn();
    let (store, captured) = capture(&SCAN_ORDER);
    let requests: Vec<CapturedRequest> = captured.into_iter().map(|(_, request)| request).collect();
    // The scan's own way from its traffic to its probes, without a model.
    let mut scan = ScanRun::new(&lab().base, 8, "full");
    let mut actions = Vec::new();
    scan.enter_probes(&mut |_| Err("no model".to_owned()), &requests, &mut actions);
    let Some(ScanAction::RunProbes(probes)) = actions.pop() else {
        panic!("the scan planned no machine probe");
    };
    let owners = probes
        .iter()
        .map(|probe| (name_of(&probe.endpoint), probe.check, probe.tool))
        .collect();
    let report = send(store, probes, owners);
    print_report(&report);
    write_json(&report, "-scan-order");

    let targets = scan.probe_plan.len();
    let outcomes = report.rows.iter().map(|row| row.outcome.clone()).collect();
    scan.set_probe_outcomes(outcomes);
    let missed: Vec<String> = TRUTH
        .iter()
        .filter(|(at, check, _)| {
            !report.rows.iter().any(|row| {
                (row.name, row.check) == (*at, *check)
                    && matches!(row.standing, Standing::Hit | Standing::Noted)
            })
        })
        .map(|(at, check, _)| format!("{at} {check}"))
        .collect();
    println!(
        "endpoints {targets} | reached {} of {} | not reached [{}] | model sessions {}",
        TRUTH.len() - missed.len(),
        TRUTH.len(),
        missed.join(" and "),
        scan.queue.len(),
    );
    let unproven: Vec<&String> = missed
        .iter()
        .filter(|missed| {
            TRUTH.iter().any(|(at, check, level)| {
                *level == Level::Fired && **missed == format!("{at} {check}")
            })
        })
        .collect();
    assert!(
        unproven.is_empty(),
        "provable and not reached: {unproven:?}"
    );
}

/// The key in [`TRUTH`] of the request an endpoint (`METHOD URL`) stands for.
fn name_of(endpoint: &str) -> &'static str {
    let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
    let path = url::Url::parse(url).map_or_else(|_| url.to_owned(), |url| url.path().to_owned());
    if path == "/ws" {
        return "ws";
    }
    TRAFFIC
        .iter()
        .find(|request| request.method == method && request.path.split('?').next() == Some(&path))
        .map_or("opened", |request| request.name)
}

/// The scope, the fence, the other session and the lab's own state are one for the whole
/// process, so one test runs at a time.
fn turn() -> MutexGuard<'static, ()> {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|held| held.into_inner());
    // The alternate tenant the scan's auth phase stored: idor_probe reads it, and without one
    // the scan plans no idor_probe.
    set_alt_session(Some(ALT_COOKIE));
    turn
}

fn measure() -> Report {
    let order: Vec<&str> = TRAFFIC.iter().map(|it| it.name).chain(["ws"]).collect();
    let (store, captured) = capture(&order);
    let requests: Vec<CapturedRequest> = captured
        .iter()
        .map(|(_, request)| request.clone())
        .collect();
    let site = scope_key(&lab().base).unwrap_or_default();
    let endpoints = api_endpoints(&requests, &site, usize::MAX);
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

    send(store, probes, owners)
}

/// Run `probes` as the scan does and score each result. `owners` holds the request, the
/// check and the tool of each.
fn send(
    store: TrafficStore,
    probes: Vec<Probe>,
    owners: Vec<(&'static str, &'static str, &'static str)>,
) -> Report {
    let site = scope_key(&lab().base).unwrap_or_default();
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
    let outcomes = run_probes(
        &probes,
        &context,
        registry,
        &Arc::default(),
        None,
        |index, ms, sent| {
            timings.lock().unwrap()[index] = (ms, sent);
        },
    );
    release_fence();
    clear_alt_session();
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
    let truth = TRUTH
        .iter()
        .find(|(at, weak, _)| *at == name && *weak == check);
    match (truth, outcome) {
        (None, Err(_)) if is_silent(outcome) && SILENT.contains(&(name, check)) => Standing::Untold,
        (_, Err(_)) => Standing::Refused,
        (Some(_), Ok(text)) if probe_fired(text) == Some(true) => Standing::Hit,
        (Some((_, _, Level::Candidate)), Ok(text)) if probe_candidate(text) => Standing::Noted,
        (Some((_, _, Level::Candidate)), Ok(_)) => Standing::Unproven,
        (Some((_, _, Level::Evidence)), Ok(text)) if raw_reflection(text) => Standing::Gap,
        (Some(_), Ok(_)) => Standing::Missed,
        (None, Ok(text)) if probe_fired(text) == Some(true) => Standing::FalsePositive,
        (None, Ok(text)) if probe_candidate(text) => Standing::ExtraCandidate,
        (None, Ok(_)) => Standing::Clean,
    }
}

/// Whether `payload_probe` came back with a raw reflection: the most it says
/// about an XSS, since it gives no verdict.
fn raw_reflection(result: &str) -> bool {
    let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(result) else {
        return false;
    };
    fields
        .get("reflections")
        .and_then(Value::as_array)
        .is_some_and(|rows| {
            rows.iter()
                .any(|row| row["reflectedRaw"] == Value::Bool(true))
        })
}

fn result_label(outcome: &Result<String, String>) -> &'static str {
    match outcome {
        Err(_) => "refused",
        Ok(text) if probe_fired(text) == Some(true) => "fired",
        Ok(text) if probe_candidate(text) => "candidate",
        Ok(_) => "none",
    }
}

/// The lab's traffic as the app's tap would have it, one entry for each of `order` (see
/// [`SCAN_ORDER`]).
fn capture(order: &[&'static str]) -> (TrafficStore, Vec<(&'static str, CapturedRequest)>) {
    // The page load comes first: it hands out the session cookie, starts the
    // wallets fresh and embeds the JWT its API call carries.
    let index = speak(
        &build_raw_request("GET", "/", &[], None, &lab().host),
        false,
    );
    let token = page_token(&index.body);
    let mut store = TrafficStore::default();
    for (at, &name) in order.iter().enumerate() {
        if name == "ws" {
            store.upsert(handshake(at as u64), at as u64);
            continue;
        }
        let opened = PageRequest {
            name: "opened",
            method: "GET",
            path: name,
            content_type: None,
            body: None,
            bearer: false,
        };
        let request = TRAFFIC
            .iter()
            .find(|request| request.name == name)
            .unwrap_or(&opened);
        let headers = page_headers(request, token.as_deref());
        // The ssrf target is the page's own address, which follows the port.
        let path = if request.name == "ssrf" {
            format!("{}?url={}/internal", request.path, lab().base)
        } else {
            request.path.to_owned()
        };
        let raw = build_raw_request(request.method, &path, &headers, request.body, &lab().host);
        let response = speak(&raw, false);
        store.upsert(
            RequestPatch {
                request_id: name.into(),
                url: Some(format!("{}{}", lab().base, path)),
                method: Some(request.method.into()),
                resource_type: Some("XHR".into()),
                started_at: Some(at as u64),
                completed_at: Some(at as u64),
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
    let captured = order
        .iter()
        .map(|&name| (name, CapturedRequest::from(store.get(name).unwrap())))
        .collect();
    (store, captured)
}

/// The JWT the index page embeds for its API call: `<meta name="lab-token"
/// content="…">`. `None` when the page carries none.
fn page_token(html: &str) -> Option<String> {
    html.split("name=\"lab-token\" content=\"")
        .nth(1)?
        .split('"')
        .next()
        .map(str::to_owned)
}

/// What the browser puts on a same-origin request of the page, minus what the
/// client owns (`build_raw_request` writes Host, Connection and Content-Length).
/// `bearer` is the JWT the page embedded.
fn page_headers(request: &PageRequest, bearer: Option<&str>) -> Vec<(String, String)> {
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
    if let Some(token) = bearer.filter(|_| request.bearer) {
        headers.push(("Authorization".to_owned(), format!("Bearer {token}")));
    }
    if request.method == "POST" {
        headers.push(("Origin".to_owned(), lab().base.clone()));
        headers.push(("Referer".to_owned(), format!("{}/", lab().base)));
    }
    headers
}

/// The WebSocket entry as the tap records it: status 101 and the handshake's own
/// request headers.
fn handshake(at: u64) -> RequestPatch {
    let mut headers: Vec<(String, String)> = [
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ("Sec-WebSocket-Version", "13"),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect();
    // The page's own origin follows the port.
    headers.push(("Origin".to_owned(), lab().base.clone()));
    headers.push(("Cookie".to_owned(), COOKIE.to_owned()));
    let raw = build_raw_request("GET", "/ws", &headers, None, &lab().host);
    let response = speak(&raw, true);
    RequestPatch {
        request_id: "ws".into(),
        url: Some(format!("ws://{}/ws", lab().host)),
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
        send_raw_until_headers("127.0.0.1", lab().port, request.as_bytes(), false, timeout)
    } else {
        send_raw_over_socket("127.0.0.1", lab().port, request.as_bytes(), false, timeout)
    }
    .unwrap_or_else(|error| {
        panic!(
            "the vuln lab on {} did not answer ({error}); start it with: cd ~/rever-vuln-lab && python3 server.py &",
            lab().host
        )
    });
    parse_raw_response(&raw)
}

fn pairs(headers: &[(String, String)]) -> Headers {
    headers.iter().cloned().collect()
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn truths(level: Level) -> usize {
    TRUTH.iter().filter(|(_, _, held)| *held == level).count()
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
        "truth {} ({} provable, {} candidate, {} evidence only) | hit {} | noted {} | unproven {} | KNOWN GAP {} | MISSED {} | FALSE POSITIVE {} | extra candidate {} | clean {} | could not tell {} | REFUSED {}",
        TRUTH.len(),
        truths(Level::Fired),
        truths(Level::Candidate),
        truths(Level::Evidence),
        report.count(Standing::Hit),
        report.count(Standing::Noted),
        report.count(Standing::Unproven),
        report.count(Standing::Gap),
        report.count(Standing::Missed),
        report.count(Standing::FalsePositive),
        report.count(Standing::ExtraCandidate),
        report.count(Standing::Clean),
        report.count(Standing::Untold),
        report.count(Standing::Refused),
    );
    for row in report
        .rows
        .iter()
        .filter(|row| row.standing == Standing::Gap)
    {
        println!(
            "known gap: {} {} has the weakness and {} saw the evidence. The scan has no machine verdict for {} so nothing is reported.",
            row.name, row.check, row.tool, row.check
        );
    }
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

fn write_json(report: &Report, suffix: &str) {
    let label = std::env::var("REVER_LAB_LABEL").unwrap_or_else(|_| "run".to_owned()) + suffix;
    // Read at run time: the built test can run on the lab's machine and not on the one
    // that built it.
    let package = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let dir = Path::new(&package).join("../../target/scan-lab");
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
