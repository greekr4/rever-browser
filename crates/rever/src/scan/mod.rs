//! The Red Team scan orchestrator — port of `src/renderer/src/stores/scan.ts`.
//!
//! Phases: auth bootstrap → discovery (same-site links) → per-tab worker pool
//! → endpoint collection → per-endpoint probe pool (probe+ intensity) → the
//! merged report. Workers are their own Claude CLI
//! sessions (MAX_PARALLEL at a time), pumped from the app's wake loop; the
//! scan never blocks the interface. The scope follow-up and the report are not
//! sessions: the scan works out the hosts and the app holds the findings, so it
//! asks for them with a [`ScanAction`] and the app does it.

use std::collections::VecDeque;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use rever_chat_core::acp_permission::{RequestPermissionOutcome, RequestPermissionResponse};
use rever_scope::fence::is_loopback_host;
use rever_scope::scope::scope_key;
use rever_tool_profile::risky_tools::own_cli_calls;
use rever_tools_api::tool::ToolDef;
use rever_tools_redteam::findings::MachineFinding;
use rever_ui_kit::i18n::Lang;
use serde_json::{Value, json};

use crate::agent::{AgentEvent, AgentSession};

/// Measures the machine probes against the loopback vuln lab.
#[cfg(test)]
mod lab;

/// How many workers start at once. The TypeScript pool capped at 8, but eight sessions
/// at once hit the model API's rate limits in the 2026-11-25 measurement and again on
/// 2026-11-30 (180 retries in one scan, 11 probe sessions that never got a turn), so it
/// starts at 4 and gets narrower while that happens, down to [`MIN_PARALLEL`].
/// `REVER_SCAN_PARALLEL` sets the starting size, to measure one against another.
static MAX_PARALLEL: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("REVER_SCAN_PARALLEL")
        .ok()
        .and_then(|size| size.parse().ok())
        .filter(|size| (MIN_PARALLEL..=64).contains(size))
        .unwrap_or(4)
});
const MIN_PARALLEL: usize = 2;
/// How long the pool waits before starting the next worker after the model's API
/// refused one for its rate limit.
const API_BACKOFF: Duration = Duration::from_secs(20);
/// Workers a page or an endpoint gets when the model's API cuts one off.
const WORKER_TRIES: u8 = 2;
const LOG_CAP: usize = 500;
/// How long a tab worker may run before the scan stops it. The Electron app
/// capped these at 6 minutes; the 2026-11-11 measurement (see
/// docs/redteam-scan-perf-design.md) cut the tail without losing findings at 6
/// minutes and halved them at 5, so do not lower it.
const WORKER_DEADLINE: Duration = Duration::from_secs(6 * 60);
/// The same cap for one endpoint probe, which the Electron app put at 4 minutes.
const PROBE_DEADLINE: Duration = Duration::from_secs(4 * 60);
/// How long the escalation phase may take to prove an impact. It used to have no
/// cap, and on 2026-11-30 it was still running when the measurement gave up.
const ESCALATE_DEADLINE: Duration = Duration::from_secs(4 * 60);
/// Endpoints one scan probes at most.
const PROBE_CAP: usize = 30;
/// How long the phases before the workers may take. They run one after another and
/// hold everything up: on 2026-11-30 the alternate tenant took 6.6 minutes and the
/// discovery 9.7 minutes on one fixture, before a single page was looked at.
const AUTH_DEADLINE: Duration = Duration::from_secs(3 * 60);
const ALT_TENANT_DEADLINE: Duration = Duration::from_secs(3 * 60);
const DISCOVERY_DEADLINE: Duration = Duration::from_secs(5 * 60);

// ── Parsers (pure) ───────────────────────────────────────────────────────────

/// Static, non-navigable assets never become page tabs (`NON_PAGE_ASSET`).
fn is_non_page_asset(url: &str) -> bool {
    let bare = url.split(['?', '#']).next().unwrap_or(url);
    let Some(dot) = bare.rfind('.') else {
        return false;
    };
    matches!(
        &bare[dot + 1..],
        "ttf"
            | "otf"
            | "woff"
            | "woff2"
            | "eot"
            | "css"
            | "js"
            | "mjs"
            | "cjs"
            | "map"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "svg"
            | "webp"
            | "avif"
            | "ico"
            | "bmp"
            | "mp4"
            | "webm"
            | "mp3"
            | "wav"
            | "ogg"
            | "m4a"
            | "mov"
            | "pdf"
            | "zip"
            | "gz"
            | "wasm"
    )
}

/// The first JSON array in the text (the discovery/collector turns print one).
fn json_array(text: &str) -> Option<Vec<Value>> {
    let start = text.find('[')?;
    let end = text.rfind(']')?;
    let array: Vec<Value> = serde_json::from_str(&text[start..=end]).ok()?;
    Some(array)
}

/// Same-site absolute page URLs from the discovery turn's JSON array.
pub fn parse_links(text: &str, site: &str, cap: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in json_array(text).unwrap_or_default() {
        let Some(url) = item.as_str() else { continue };
        if !url.starts_with("http://") && !url.starts_with("https://") {
            continue;
        }
        if scope_key(url).as_deref() != Some(site) || !seen.insert(url.to_owned()) {
            continue;
        }
        if is_non_page_asset(url) {
            continue;
        }
        out.push(url.to_owned());
        if out.len() >= cap {
            break;
        }
    }
    out
}

/// "METHOD URL" endpoint strings from the collector turn, same-site, deduped
/// Query parameters that only bust a cache: two requests that differ in them are
/// the same endpoint, and there is nothing to test in the value.
const CACHE_BUSTERS: [&str; 9] = [
    "v",
    "ver",
    "version",
    "t",
    "ts",
    "_",
    "cb",
    "cachebuster",
    "bust",
];

/// `url` without the parameters that only bust a cache, and without the query
/// altogether when nothing else is left.
fn without_cache_busters(url: &str) -> String {
    let (rest, fragment) = match url.split_once('#') {
        Some((rest, fragment)) => (rest, Some(fragment)),
        None => (url, None),
    };
    let Some((base, query)) = rest.split_once('?') else {
        return url.to_owned();
    };
    let pairs: Vec<&str> = query.split('&').collect();
    let kept: Vec<&str> = pairs
        .iter()
        .copied()
        .filter(|pair| !CACHE_BUSTERS.contains(&pair.split('=').next().unwrap_or(pair)))
        .collect();
    if kept.len() == pairs.len() {
        return url.to_owned();
    }
    let mut out = base.to_owned();
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

/// What the probes the app ran came to, one per probe.
pub type ProbeOutcomes = Vec<Result<String, String>>;

/// One endpoint's part of the list of probes the app runs.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProbePlan {
    endpoint: String,
    indices: Vec<usize>,
    /// It has a check the machine cannot run, so it gets a model probe anyway.
    judged: bool,
}

/// One probe the scan runs as it is: a tool, what it is given, and the check and
/// severity the checklist names for it.
#[derive(Clone, Debug, PartialEq)]
pub struct Probe {
    /// The `METHOD URL` this probe belongs to.
    pub endpoint: String,
    pub tool: &'static str,
    pub args: Value,
    pub check: &'static str,
    pub severity: &'static str,
}

/// The names of the parameters in a request body: the keys of a JSON object, or
/// the fields of a form. A multipart body has no field a probe can mark (they
/// rewrite `name=value` pairs), and a body of any other kind has no fields.
fn body_params(body: &str) -> Vec<String> {
    if let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(body) {
        return fields.into_iter().map(|(key, _)| key).collect();
    }
    if body.starts_with("--") && body.contains("Content-Disposition: form-data") {
        return Vec::new();
    }
    body.split('&')
        .filter_map(|pair| pair.split('=').next())
        .filter(|name| is_field_name(name))
        .map(str::to_owned)
        .collect()
}

/// Whether `name` can be the name of a form field: a token written with the
/// characters a field name is written with. A fragment of a body that is not a
/// form (an XML prolog, a sentence, a JSON array) is not one.
fn is_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-[]%~+$!'()*,;".contains(&byte))
}

/// The probes a machine can run for one endpoint, each once: the checks whose tool
/// takes a captured request and a parameter and says yes or no. A file path, a URL
/// and a stored write need judgement and stay with a model session.
/// A `eyJ…`-shaped 3-segment JWT anywhere in `text` (the header segment starts
/// with the base64url of `{"`). The signature segment may be empty (alg:none).
fn contains_jwt(text: &str) -> bool {
    text.match_indices("eyJ").any(|(at, _)| {
        let token = text[at..]
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
            .next()
            .unwrap_or("");
        let mut segs = token.split('.');
        matches!(
            (segs.next(), segs.next(), segs.next(), segs.next()),
            (Some(header), Some(payload), Some(_), None) if header.len() >= 3 && !payload.is_empty()
        )
    })
}

/// Whether the request carries a JWT the machine can analyze offline: an
/// `Authorization: Bearer eyJ…` header, or an `eyJ…` token in the URL or body.
fn request_has_jwt(url: &str, body: Option<&str>, authorization: Option<&str>) -> bool {
    contains_jwt(url) || body.is_some_and(contains_jwt) || authorization.is_some_and(contains_jwt)
}

#[expect(
    clippy::too_many_arguments,
    reason = "one capture-derived relevance signal per narrow probe (cors/jwt/graphql/csrf/cache/xxe/smuggling); grouping them into a struct would only move the same fields"
)]
pub fn probes_for(
    endpoint: &str,
    method: &str,
    url: &str,
    request_id: &str,
    body: Option<&str>,
    cors_relevant: bool,
    authorization: Option<&str>,
    graphql_relevant: bool,
    csrf_relevant: bool,
    cache_relevant: bool,
    xml_relevant: bool,
    smuggling_relevant: bool,
) -> Vec<Probe> {
    let mut probes = Vec::new();
    let mut add = |tool: &'static str, args: Value, check: &'static str| {
        if let Some(known) = CHECKS.iter().find(|c| c.id == check) {
            probes.push(Probe {
                endpoint: endpoint.to_owned(),
                tool,
                args,
                check,
                severity: known.severity,
            });
        }
    };
    let with = |param: Option<&str>| {
        let mut args = json!({ "requestId": request_id });
        if let Some(param) = param {
            args["param"] = json!(param);
        }
        args
    };
    // A WebSocket handshake gets only websocket_probe: the generic request probes
    // below do not apply to an upgrade, and this keeps the attach narrow.
    if rever_tools_probe::is_websocket_handshake(url) {
        add("websocket_probe", with(None), "websocket");
        return probes;
    }
    add("noauth_probe", with(None), "broken_auth");
    if has_id_param(url) {
        add("idor_probe", with(None), "idor");
    }
    // Only where the captured response carried a CORS grant, so token-less /
    // same-origin-only endpoints stay clear and the invariant tests hold.
    if cors_relevant {
        add("cors_probe", with(None), "cors");
    }
    // Only where a token is actually present, so token-less endpoints stay clear.
    if request_has_jwt(url, body, authorization) {
        add("jwt_probe", with(None), "jwt");
    }
    // Only where the capture looks like GraphQL (a /graphql path or an operation
    // body), so plain REST endpoints stay clear and the invariant tests hold.
    if graphql_relevant {
        add("graphql_probe", with(None), "graphql");
    }
    // Only where the request looks like OAuth2/OIDC, so plain endpoints stay clear.
    if rever_tools_probe::is_oauth_endpoint(url, body) {
        add("oauth_probe", with(None), "oauth");
    }
    // Only single-use state-changing endpoints, so plain reads stay clear.
    if rever_tools_probe::is_race_sensitive(method, url, body) {
        add("race_probe", with(None), "race");
    }
    // Only auth/reset-style endpoints, where a poisoned Host reaches a reset link.
    if is_auth_endpoint(url) {
        add("host_header_probe", with(None), "host_header");
    }
    // Only multipart/form-data uploads that carry a file part, so plain forms and
    // reads stay clear. Matched on the body shape (headers are not passed here).
    if rever_tools_probe::is_multipart_file_upload(method, body) {
        add("file_upload_probe", with(None), "file_upload");
    }
    // Only state-changing form requests that carry cookies, so cookie-less reads
    // and JSON APIs (CSRF-resistant) stay clear and the invariant tests hold.
    if csrf_relevant {
        add("csrf_probe", with(None), "csrf");
    }
    // Only cacheable GET responses, or ones that already reflect an unkeyed
    // header, so plain non-cacheable endpoints stay clear.
    if method.eq_ignore_ascii_case("GET") && cache_relevant {
        add("cache_poison_probe", with(None), "cache_poison");
    }
    // Only where the request accepts XML / SOAP, so JSON / form / plain endpoints
    // stay clear and the invariant tests hold.
    if xml_relevant {
        add("xxe_probe", with(None), "xxe");
    }
    // Only endpoints fronted by a proxy / CDN chain (offline signals in the
    // captured response), where a front-end / back-end desync is even possible.
    if smuggling_relevant {
        add("http_smuggling_probe", with(None), "http_smuggling");
    }
    // URL-bearing params whose value is a server-fetched URL get the narrow,
    // in-band ssrf_probe. A relative value (open-redirect territory) is excluded
    // by the value check inside ssrf_url_params.
    let ssrf_names = rever_tools_probe::ssrf_url_params(url, body);
    let query = query_pairs(url)
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| !CACHE_BUSTERS.contains(&name.as_str()));
    let form = body
        .filter(|_| {
            matches!(
                method.to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH"
            )
        })
        .map(body_params)
        .unwrap_or_default();
    for param in query {
        for (tool, check) in [
            ("payload_probe", "xss"),
            ("crlf_test", "crlf"),
            ("sqli_probe", "sqli"),
            ("nosqli_probe", "nosqli"),
            ("cmd_probe", "cmdi"),
        ] {
            add(tool, with(Some(&param)), check);
        }
        if is_redirect_param(&param) {
            add("open_redirect_probe", with(Some(&param)), "open_redirect");
        }
        if ssrf_names.contains(&param) {
            add("ssrf_probe", with(Some(&param)), "ssrf");
        }
    }
    for param in form {
        for (tool, check) in [
            ("payload_probe", "xss"),
            ("crlf_test", "crlf"),
            ("ssti_probe", "ssti"),
            ("sqli_probe", "sqli"),
            ("nosqli_probe", "nosqli"),
            ("cmd_probe", "cmdi"),
        ] {
            add(tool, with(Some(&param)), check);
        }
        if is_redirect_param(&param) {
            add("open_redirect_probe", with(Some(&param)), "open_redirect");
        }
        if ssrf_names.contains(&param) {
            add("ssrf_probe", with(Some(&param)), "ssrf");
        }
    }
    probes
}

/// The probes the machine runs for one endpoint, and whether it also has a check
/// that needs a model. Its first capture (a successful one when there is one)
/// decides every relevance signal.
pub fn probe_plan(endpoint: &str, captured: &[CapturedRequest]) -> (Vec<Probe>, bool) {
    let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
    let probes = match captures_of(method, url, captured).first() {
        None => probes_for(
            endpoint, method, url, "", None, false, None, false, false, false, false, false,
        ),
        Some(request) => {
            let body = request.body.as_deref();
            probes_for(
                endpoint,
                method,
                url,
                &request.request_id,
                body,
                request.response_acao.is_some(),
                request.authorization.as_deref(),
                rever_tools_probe::is_graphql_endpoint(url, body),
                rever_tools_probe::is_csrf_candidate(
                    method,
                    request.content_type.as_deref(),
                    request.has_cookie,
                ),
                request.cache_poison_relevant,
                rever_tools_probe::is_xml_endpoint(request.content_type.as_deref(), body),
                request.response_proxy,
            )
        }
    };
    (probes, needs_model_probe(method, url))
}

/// Runs the probes as tool calls, four at a time: a probe mostly waits on its
/// socket. `done` hears of each probe as it ends, with its index in `probes`, how
/// long it took and how many requests it sent. The outcomes come back in the
/// order given.
pub fn run_probes(
    probes: &[Probe],
    context: &Arc<rever_tools_api::tool::ToolContext>,
    registry: fn() -> rever_tools_api::tool::ToolRegistry,
    done: impl Fn(usize, u64, u64) + Sync,
) -> ProbeOutcomes {
    let registry = registry();
    let piece_len = probes.len().div_ceil(4).max(1);
    let mut slots: Vec<Option<Result<String, String>>> = probes.iter().map(|_| None).collect();
    std::thread::scope(|scope| {
        let pieces = probes.chunks(piece_len).zip(slots.chunks_mut(piece_len));
        for (at, (piece, piece_slots)) in pieces.enumerate() {
            let (registry, context, done) = (&registry, context, &done);
            scope.spawn(move || {
                for (offset, (probe, slot)) in piece.iter().zip(piece_slots.iter_mut()).enumerate()
                {
                    let started = Instant::now();
                    let sent = rever_tools_http::sent_on_this_thread();
                    let outcome = match registry.find(probe.tool) {
                        Some(tool) => run_probe(&tool, context, probe.args.clone()),
                        None => Err(format!("no tool named {}", probe.tool)),
                    };
                    done(
                        at * piece_len + offset,
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        rever_tools_http::sent_on_this_thread() - sent,
                    );
                    *slot = Some(outcome);
                }
            });
        }
    });
    slots
        .into_iter()
        .map(|slot| slot.unwrap_or_else(|| Err("the probe did not run".to_owned())))
        .collect()
}

/// One probe tool called in this process, the way the control server calls it. The
/// probe tools wait on sockets with timers, so they get a runtime that has them.
fn run_probe(
    tool: &Arc<dyn rever_tools_api::tool::Tool>,
    context: &Arc<rever_tools_api::tool::ToolContext>,
    args: serde_json::Value,
) -> Result<String, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    let result = runtime.block_on(tool.call(context, args));
    let text = result
        .content
        .into_iter()
        .map(|content| match content {
            rever_tools_api::utils::Content::Text { text } => text,
        })
        .collect::<Vec<_>>()
        .join("\n");
    if result.is_error { Err(text) } else { Ok(text) }
}

/// Whether a probe's result says it fired: its JSON holds a `true`. `None` for a
/// result that is not such a JSON (the tool refused, or failed). `ok` and `sent`
/// say the tool ran. race_probe's `fired` says its burst was sent and not that a
/// race was found: its verdict is `vulnerable`.
pub fn probe_fired(result: &str) -> Option<bool> {
    let Value::Object(fields) = serde_json::from_str::<Value>(result).ok()? else {
        return None;
    };
    Some(fields.iter().any(|(key, value)| {
        *value == Value::Bool(true) && !matches!(key.as_str(), "ok" | "sent" | "fired")
    }))
}

/// Whether a probe's result is a deterministic candidate: it did not fire but it
/// carries finding rows marked `candidate` that it asks to have recorded. A model
/// worker used to record those rows; a machine check has no model to read them.
pub fn probe_candidate(result: &str) -> bool {
    let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(result) else {
        return false;
    };
    fields.get("vulnerable") == Some(&Value::Bool(false))
        && fields.get("findings").is_some_and(|rows| {
            rows.as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|row| row.get("status").and_then(Value::as_str) == Some("candidate"))
            })
        })
}

/// Whether a probe's result says it ACTIVELY PROVED impact, not just read an
/// offline signal — so the scan can persist it Confirmed without a model session.
/// Two shapes carry that proof: the probes that fold an active send into a
/// top-level `verdict` (csrf, ssrf, open_redirect) report `verdict:"confirmed"`
/// only when their guarded send reproduced the vuln (and then `vulnerable` is
/// true); noauth_probe / idor_probe prove over a raw socket and report
/// `brokenAuth:true` only in that proven case. An offline-only or production
/// (capture-not-send) run leaves `verdict:"candidate"` and is not promoted.
pub fn probe_confirmed(result: &str) -> bool {
    let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(result) else {
        return false;
    };
    if fields.get("verdict").and_then(Value::as_str) == Some("confirmed") {
        return fields.get("vulnerable") == Some(&Value::Bool(true));
    }
    fields.get("brokenAuth") == Some(&Value::Bool(true))
}

/// What makes two requests the same thing to probe: the method, the host and
/// path, and the names of the query parameters. The host keeps a front end's
/// `/api/x` on :8080 apart from its API's `/api/x` on :3000.
fn endpoint_key(method: &str, url: &str) -> (String, String, Vec<String>) {
    let url = without_cache_busters(url);
    let query = url
        .split_once('?')
        .map(|(_, query)| query)
        .unwrap_or_default();
    let mut names: Vec<String> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split('=').next().unwrap_or(pair).to_owned())
        .collect();
    names.sort();
    let host = url::Url::parse(&url)
        .ok()
        .and_then(|parsed| {
            parsed
                .host_str()
                .map(|host| format!("{host}:{}", parsed.port_or_known_default().unwrap_or(0)))
        })
        .unwrap_or_default();
    (
        method.to_ascii_uppercase(),
        format!("{host}{}", path_of(&url)),
        names,
    )
}

/// The API endpoints to probe, as `METHOD URL`: the site's XHR and Fetch calls and
/// page loads that carry a query, one per method, path and set of query parameters.
/// The representative is a request that succeeded when there is one. Static files
/// and images are left out: a probe of an image finds nothing and costs a session.
pub fn api_endpoints(captured: &[CapturedRequest], site: &str, cap: usize) -> Vec<String> {
    type Key = (String, String, Vec<String>);
    let mut by_key: std::collections::HashMap<Key, &CapturedRequest> = Default::default();
    let mut order: Vec<Key> = Vec::new();
    let succeeded = |request: &CapturedRequest| {
        request
            .status
            .is_some_and(|status| (200..300).contains(&status))
    };
    for request in captured {
        let is_api = matches!(request.resource_type.as_str(), "XHR" | "Fetch")
            || (request.resource_type == "Document" && request.url.contains('?'))
            // A WebSocket handshake is an endpoint worth probing: websocket_probe
            // reads it offline and (loopback / lab) tries one cross-origin upgrade.
            || request.resource_type == "WebSocket";
        if !is_api || !on_site(request, site) {
            continue;
        }
        let key = endpoint_key(&request.method, &request.url);
        if !by_key.contains_key(&key) {
            order.push(key.clone());
        }
        match by_key.get_mut(&key) {
            Some(held) => {
                if !succeeded(held) && succeeded(request) {
                    *held = request;
                }
            }
            None => {
                by_key.insert(key, request);
            }
        }
    }
    order
        .into_iter()
        .take(cap)
        .map(|key| {
            by_key
                .get(&key)
                .map(|request| format!("{} {}", key.0, without_cache_busters(&request.url)))
                .unwrap_or_default()
        })
        .collect()
}

/// WebSocket endpoints the crawl should open so the servo-net tap captures the
/// handshake that feeds `websocket_probe`. A normal page load never opens a
/// socket the scan did not ask for, so this pulls `ws://`/`wss://` literals out
/// of the landed page's html/scripts and the captured requests, adds the
/// same-origin default the app knows (`ws[s]://host[:port]/ws`), de-dupes, and
/// keeps ONLY candidates on a loopback or lab host. A non-loopback/lab target
/// returns empty: the crawl never auto-opens a socket against an external host.
///
/// shortcut: scans inline html/scripts, not external bundle bodies. Upgrade by
/// fetching script srcs if a target hides its endpoint in a bundle.
pub fn ws_candidates(target: &str, page_html: &str, captured: &[&str], cap: usize) -> Vec<String> {
    use rever_scope::fence::is_lab_host;
    let safe = |url: &str| is_loopback_host(url) || is_lab_host(url);
    if !safe(target) {
        return Vec::new();
    }
    static WS_URL: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r#"wss?://[^\s"'`<>()\\]+"#).expect("pattern compiles"));
    let mut out: Vec<String> = Vec::new();
    let push = |raw: &str, out: &mut Vec<String>| {
        let url = raw.trim_end_matches(['.', ',', ';', ':', '!', '?']);
        if url.is_empty() || out.len() >= cap || !safe(url) || out.iter().any(|u| u == url) {
            return;
        }
        out.push(url.to_owned());
    };
    // The same-origin default first (`ws[s]://host[:port]/ws`), then whatever the
    // page and the captured traffic point at.
    if let Some(def) = same_origin_ws(target) {
        push(&def, &mut out);
    }
    for hay in std::iter::once(page_html).chain(captured.iter().copied()) {
        for m in WS_URL.find_iter(hay) {
            push(m.as_str(), &mut out);
        }
    }
    out
}

/// `ws://host[:port]/ws` (or `wss` for an https target), the default endpoint the
/// lab and most same-origin apps expose. `None` when the target has no host.
fn same_origin_ws(target: &str) -> Option<String> {
    let url = url::Url::parse(target).ok()?;
    let host = url.host_str()?;
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    match url.port() {
        Some(port) => Some(format!("{scheme}://{host}:{port}/ws")),
        None => Some(format!("{scheme}://{host}/ws")),
    }
}

/// The title of a finding a `revb call finding_add` was given, when it has one.
fn finding_title(args: Option<&Value>) -> Option<String> {
    ["title", "name"]
        .iter()
        .find_map(|key| args?.get(*key)?.as_str())
        .map(str::to_owned)
}

/// A `revb` tool call, said as a line of terminal activity: what the scan is
/// doing, not the raw tool name (the log read as "Bash / browser_navigate"
/// before). English, no em dash.
fn tool_action(tool: &str, args: Option<&Value>) -> String {
    let field = |key: &str| args.and_then(|a| a.get(key)).and_then(Value::as_str);
    let target = field("url")
        .or_else(|| field("path"))
        .map(str::to_owned)
        .or_else(|| field("param").map(|p| format!("param {p}")))
        .or_else(|| field("requestId").map(|id| format!("req {id}")));
    let with = |verb: &str| match &target {
        Some(t) => format!("{verb} {t}"),
        None => verb.to_owned(),
    };
    match tool {
        "browser_navigate" => with("navigating"),
        "browser_click" => with("clicking"),
        "browser_type" | "browser_fill" => with("typing into"),
        "browser_tabs" => "listing tabs".to_owned(),
        "list_requests" => "listing captured requests".to_owned(),
        "replay_request" => with("replaying"),
        "raw_http" | "grpc_call" => with("sending a crafted request to"),
        "security_inspect" => "inspecting the response".to_owned(),
        "scan_secrets" => "scanning the response for secrets".to_owned(),
        "finding_add" => "recording a finding".to_owned(),
        "finding_list" => "reviewing the findings so far".to_owned(),
        t if t.ends_with("_probe") || t.ends_with("_test") => {
            let name = t.trim_end_matches("_probe").trim_end_matches("_test");
            match &target {
                Some(tg) => format!("probing {name} ({tg})"),
                None => format!("probing {name}"),
            }
        }
        other => with(&other.replace('_', " ")),
    }
}

/// A bare shell command the worker ran itself, trimmed to one short line so the
/// log shows `$ <command>` instead of a blank "Bash".
fn shell_summary(command: &str) -> String {
    let one = command.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() > 60 {
        format!("{}...", one.chars().take(57).collect::<String>())
    } else {
        one
    }
}

/// Whether a `finding_add` result shows the store actually saved a new finding.
/// A real save returns a JSON object carrying the new finding's `"id"`; the
/// dedup and noise gates return a plain `not saved: …` string, and a validation
/// error carries neither. A worker cut off at its deadline produces no result at
/// all, so its finding is simply never tallied. The tally thus matches the set
/// the report reads back from `findings.json`.
fn finding_saved(result: &str) -> bool {
    result.contains("\"id\"") && !result.contains("not saved")
}

/// The severity the checklist names for a machine check, by its id.
fn severity_of_check(check: &str) -> &'static str {
    CHECKS
        .iter()
        .find(|c| c.id == check)
        .map_or("medium", |c| c.severity)
}

/// A finding for a machine check built straight from the probe result so the
/// scan records it without a model session. It is a hit (`vulnerable=true`) or a
/// candidate the probe reported without one.
/// `confirmed` means the probe actively proved impact (see `probe_confirmed`):
/// the finding is persisted Confirmed, with no model session needed.
fn machine_finding(
    check: &'static str,
    method: &str,
    url: &str,
    evidence: &str,
    fired: bool,
    confirmed: bool,
) -> MachineFinding {
    let path = path_of(url);
    let summary: String = evidence.chars().take(400).collect();
    // A candidate keeps the rank its own finding rows gave it: an unconfirmed
    // report must not borrow the check's full severity.
    let severity = match (fired, row_severity(evidence)) {
        (true, _) | (false, None) => severity_of_check(check),
        (false, Some(severity)) => severity,
    };
    let state = if confirmed {
        "confirmed"
    } else if fired {
        "fired"
    } else {
        "candidate"
    };
    let close = if confirmed {
        "Confirmed: the probe actively proved impact (verdict=confirmed over a raw socket / guarded send), so no model session is needed."
    } else {
        "Unconfirmed: a model must reproduce and prove impact to confirm (candidate)."
    };
    MachineFinding {
        url: url.to_owned(),
        title: format!("Machine probe {state}: {check} ({method} {path})"),
        body: format!(
            "Deterministic machine probe {check} {}.\nTarget: {method} {url}\nEvidence: {summary}\n{close}",
            if fired {
                "fired with vulnerable=true"
            } else {
                "reported a candidate with vulnerable=false"
            }
        ),
        category: "vuln".to_owned(),
        severity: severity.to_owned(),
        check: check.to_owned(),
        tags: vec!["machine-probe".to_owned(), check.to_owned()],
        confirmed,
    }
}

/// The severity the probe's own finding rows name when it is a known rank.
fn row_severity(evidence: &str) -> Option<&'static str> {
    let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(evidence) else {
        return None;
    };
    let rows = fields.get("findings")?.as_array()?;
    rows.iter()
        .find_map(|row| match row.get("severity")?.as_str()? {
            "critical" => Some("critical"),
            "high" => Some("high"),
            "medium" => Some("medium"),
            "low" => Some("low"),
            _ => None,
        })
}

fn path_of(url: &str) -> String {
    url::Url::parse(url)
        .map(|parsed| parsed.path().to_owned())
        .unwrap_or_else(|_| url.split(['?', '#']).next().unwrap_or(url).to_owned())
}

/// A short log tag for a page URL: its last path segment (the host when the
/// path is empty), so worker lines read `[items]` instead of the full URL.
fn short_tag(url: &str) -> String {
    // The URL parser percent-encodes non-ASCII; undo the hex pairs for display.
    let decode = |text: &str| {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at] == b'%' && at + 3 <= bytes.len() {
                let hex = std::str::from_utf8(&bytes[at + 1..at + 3]).unwrap_or("");
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    at += 3;
                    continue;
                }
            }
            out.push(bytes[at]);
            at += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let parsed = url::Url::parse(url).ok();
    let segment = parsed
        .as_ref()
        .and_then(|url| url.path().split('/').rfind(|s| !s.is_empty()))
        .map(decode);
    let tag = segment
        .or_else(|| parsed.map(|url| url.host_str().unwrap_or_default().to_owned()))
        .unwrap_or_else(|| url.split(['?', '#']).next().unwrap_or(url).to_owned());
    let mut chars: Vec<char> = tag.chars().collect();
    if chars.len() > 15 {
        chars.truncate(15);
        chars.push('…');
    }
    chars.into_iter().collect()
}

/// A tile label: `host + path` (the TS grid's `loc`), rooted paths kept.
pub(crate) fn short_loc(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(parsed) => {
            let path = parsed.path();
            format!(
                "{}{}",
                parsed.host_str().unwrap_or_default(),
                if path == "/" { "" } else { path }
            )
        }
        Err(_) => url.split(['?', '#']).next().unwrap_or(url).to_owned(),
    }
}

/// A discovered page URL carrying a query supersedes its bare GET — a query
/// endpoint generates the reflection/injection checklist, a bare one does not.
pub fn merge_query_endpoints(endpoints: Vec<String>, links: &[String], cap: usize) -> Vec<String> {
    let mut by_path: std::collections::HashMap<String, Vec<String>> = Default::default();
    let mut order: Vec<String> = Vec::new();
    for entry in endpoints {
        let url = entry.split(' ').nth(1).unwrap_or(&entry).to_owned();
        let key = path_of(&url);
        if !by_path.contains_key(&key) {
            order.push(key.clone());
        }
        by_path.entry(key).or_default().push(entry);
    }
    for url in links {
        if !url.contains('?') {
            continue;
        }
        let key = path_of(url);
        let list = by_path.entry(key.clone()).or_default();
        if list
            .iter()
            .any(|entry| entry.starts_with("GET ") && entry.contains('?'))
        {
            continue;
        }
        let replacement = format!("GET {url}");
        if let Some(at) = list
            .iter()
            .position(|entry| entry.starts_with("GET ") && !entry.contains('?'))
        {
            list[at] = replacement;
        } else {
            list.push(replacement);
        }
    }
    order
        .iter()
        .flat_map(|key| by_path[key].clone())
        .take(cap)
        .collect()
}

/// What the scan needs to know about one request in the traffic store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedRequest {
    pub url: String,
    pub method: String,
    pub status: Option<u16>,
    pub request_id: String,
    /// What the page used the request for: `XHR`, `Fetch`, `Document`, `Image`, …
    pub resource_type: String,
    /// The request body as it was sent, for the names of its parameters.
    pub body: Option<String>,
    /// The captured response's `Access-Control-Allow-Origin`, when it returned
    /// one: the narrow signal that the endpoint participates in CORS, so
    /// `cors_probe` attaches only where a cross-origin grant is in play.
    pub response_acao: Option<String>,
    /// The `Authorization` header value, for spotting a Bearer JWT the URL and
    /// body cannot show.
    pub authorization: Option<String>,
    /// Whether the request carried a `Cookie` header — the ambient session that
    /// makes a state-changing request forgeable, so `csrf_probe` attaches only
    /// where there is a session to ride.
    pub has_cookie: bool,
    /// The request's `Content-Type`, for telling a browser form (CSRF-prone) from
    /// a JSON API (CSRF-resistant by its preflight), and the narrow signal (with
    /// the body) that an endpoint accepts XML so `xxe_probe` attaches only to
    /// XML / SOAP endpoints.
    pub content_type: Option<String>,
    /// The request's `Content-Type`, the narrow signal (with the body) that an
    /// endpoint accepts XML, so `xxe_probe` attaches only to XML / SOAP endpoints.
    pub request_content_type: Option<String>,
    /// Whether this capture is a web-cache-poisoning candidate (a cacheable GET
    /// response, or one that reflects an unkeyed request header): the narrow
    /// signal that attaches `cache_poison_probe` and nothing else.
    pub cache_poison_relevant: bool,
    /// Whether the captured response carried proxy / CDN signals (Via, X-Cache,
    /// fronting Server): the narrow signal that a desync is even possible, so
    /// `http_smuggling_probe` attaches only where a proxy chain fronts the origin.
    pub response_proxy: bool,
    /// The site key of the page that sent the request, from its `Origin` header or
    /// else its `Referer`: what tells a dev front end's call to its own API on
    /// another loopback port from an unrelated loopback app.
    pub initiator: Option<String>,
}

impl From<&rever_core::traffic::StoredRequest> for CapturedRequest {
    fn from(request: &rever_core::traffic::StoredRequest) -> Self {
        Self {
            url: request.url.clone(),
            method: request.method.clone(),
            status: request.status,
            request_id: request.request_id.clone(),
            resource_type: request.resource_type.clone(),
            body: request.request_post_data.clone(),
            response_acao: request.response_headers.as_ref().and_then(|headers| {
                headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("access-control-allow-origin"))
                    .map(|(_, value)| value.clone())
            }),
            authorization: request.request_headers.as_ref().and_then(|headers| {
                headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                    .map(|(_, value)| value.clone())
            }),
            has_cookie: request.request_headers.as_ref().is_some_and(|headers| {
                headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("cookie"))
            }),
            content_type: request.request_headers.as_ref().and_then(|headers| {
                headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                    .map(|(_, value)| value.clone())
            }),
            request_content_type: request.request_headers.as_ref().and_then(|headers| {
                headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                    .map(|(_, value)| value.clone())
            }),
            cache_poison_relevant: {
                let to_pairs = |headers: Option<&rever_core::traffic::Headers>| {
                    headers.map_or_else(Vec::new, |headers| {
                        headers
                            .iter()
                            .map(|(name, value)| (name.clone(), value.clone()))
                            .collect::<Vec<_>>()
                    })
                };
                rever_tools_probe::is_cache_poison_candidate(
                    &request.method,
                    &to_pairs(request.response_headers.as_ref()),
                    &to_pairs(request.request_headers.as_ref()),
                    request.response_body.as_deref().unwrap_or_default(),
                )
            },
            response_proxy: request.response_headers.as_ref().is_some_and(|headers| {
                let pairs: Vec<(String, String)> = headers
                    .iter()
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect();
                rever_tools_probe::is_smuggling_candidate(&pairs)
            }),
            initiator: request.request_headers.as_ref().and_then(|headers| {
                ["origin", "referer"].iter().find_map(|wanted| {
                    headers
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                        .and_then(|(_, value)| scope_key(value))
                })
            }),
        }
    }
}

/// Whether `request` belongs to the scanned `site`: a request to the site itself,
/// or, when the site is a loopback app, a request its own pages sent to another
/// loopback port (a dev front end on :8080 calling its API on :3000). Only
/// loopback widens: the fence sends active probes to loopback and lab hosts only,
/// and a public site keeps its registrable-domain scope.
fn on_site(request: &CapturedRequest, site: &str) -> bool {
    let is_loopback_site = site == "localhost" || site.starts_with("localhost:");
    scope_key(&request.url).as_deref() == Some(site)
        || (is_loopback_site
            && is_loopback_host(&request.url)
            && request.initiator.as_deref() == Some(site))
}

/// Hosts the app actually talked to on this site's connections — the store
/// opens the follow-up scope for them deterministically. For a loopback site that
/// includes the other loopback ports its pages called ([`on_site`]).
pub fn connected_hosts(captured: &[CapturedRequest], site: &str) -> Vec<String> {
    captured
        .iter()
        .filter(|request| on_site(request, site))
        .filter_map(|request| {
            let url = request.url.as_str();
            url.split("://")
                .nth(1)
                .and_then(|rest| rest.split('/').next())
                .map(str::to_owned)
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The captured requests that are an endpoint: the same URL, or else the same path
/// and method. A successful one comes first; at most four.
pub fn captures_of<'a>(
    method: &str,
    url: &str,
    captured: &'a [CapturedRequest],
) -> Vec<&'a CapturedRequest> {
    let of_method = captured
        .iter()
        .filter(|request| request.method.eq_ignore_ascii_case(method));
    let mut found: Vec<&CapturedRequest> = if of_method.clone().any(|request| request.url == url) {
        of_method.filter(|request| request.url == url).collect()
    } else {
        of_method
            .filter(|request| path_of(&request.url) == path_of(url))
            .collect()
    };
    // A stable sort: the store's order stays within each group.
    found.sort_by_key(|request| {
        !request
            .status
            .is_some_and(|status| (200..300).contains(&status))
    });
    found.truncate(4);
    found
}

/// The line of a probe prompt that names the captured requests of its endpoint. A
/// probe works from a `requestId`, and in the 2026-11-30 run every probe spent its
/// whole time looking for one.
fn capture_note(method: &str, url: &str, captured: &[CapturedRequest]) -> String {
    let found = captures_of(method, url, captured);
    if found.is_empty() {
        return "이 요청은 아직 캡처되지 않았다. 프로브 도구에 넘길 requestId 가 없으니 list_requests 로 같은 경로의 요청을 찾는다. 없으면 하는 수 없이 넘어간다.".to_owned();
    }
    let ids = found
        .iter()
        .map(|request| {
            format!(
                "{} (HTTP {})",
                request.request_id,
                request
                    .status
                    .map_or_else(|| "…".to_owned(), |status| status.to_string())
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "이 요청의 캡처다. 프로브 도구의 requestId 에는 이 중 하나를 그대로 쓴다(다시 찾지 않는다): {ids}"
    )
}

// ── Per-endpoint checklist (port of ai/redteam-categories.ts) ────────────────

struct VulnCheck {
    id: &'static str,
    owasp: &'static str,
    severity: &'static str,
    check: &'static str,
}

const CHECKS: &[VulnCheck] = &[
    VulnCheck {
        id: "broken_auth",
        owasp: "API2:Broken Authentication",
        severity: "high",
        check: "noauth_probe({ requestId }) 를 1회 실행한다 — 캡처 요청을 raw 소켓으로 (1) 오너 세션(파티션에서 자동) (2) 쿠키 없이 두 번 보내, 쿠키 없이도 같은 보호 리소스가 오면 인증 우회 확정(high). replay_request 로 Cookie 를 비워도 httpOnly 세션은 credentials:include 로 재첨부되어 \"무인증 200\" 오탐이 나므로, 반드시 noauth_probe 를 쓴다. loopback/lab 게이트.",
    },
    VulnCheck {
        id: "idor",
        owasp: "API1:BOLA/IDOR",
        severity: "high",
        check: "객체 id(경로 UUID/숫자 또는 쿼리 id)로 접근하는 인증 리소스면 idor_probe({ requestId }) 를 1회 실행한다 — 대체 테넌트 세션으로 소유자 요청을 재생해, 익명은 거부되는데 다른 테넌트가 같은 리소스를 읽으면 BOLA/IDOR 확정(high/critical). 익명도 같은 리소스를 주면 그건 BOLA 가 아니라 공개 노출(broken auth)이니 그렇게 기록.",
    },
    VulnCheck {
        id: "xss",
        owasp: "WSTG-INPV:Reflected XSS",
        severity: "medium",
        check: "반사되는 파라미터(쿼리 또는 폼 바디)를 § 로 표시하고 payload_probe({ requestId }) 로 반사형 XSS 를 확인한다. 응답에 페이로드가 이스케이프 없이 반사되면 보고.",
    },
    VulnCheck {
        id: "ssti",
        owasp: "WSTG-INPV:Server-Side Template Injection",
        severity: "high",
        check: "ssti_probe({ requestId, param }) 를 1회 실행한다 — Velocity/Freemarker/Jinja/ERB/Thymeleaf/Razor 를 한 번에 시험한다. 한 엔진이라도 산술을 평가하면 SSTI 확정: severity:\"critical\" 로 올려 보고한다. {{7*7}}/${7*7} 리터럴 반사는 기각 근거가 아니다.",
    },
    VulnCheck {
        id: "cmdi",
        owasp: "WSTG-INPV:OS Command Injection",
        severity: "critical",
        check: "cmd_probe({ requestId, param }) 를 1회 실행한다 — quote break/;/|/backtick/$() 컨텍스트를 한 번에 시험한다. 셸이 nonce 산술을 계산해 돌려보내면 커맨드 인젝션 확정: RCE 급.",
    },
    VulnCheck {
        id: "sqli",
        owasp: "WSTG-INPV:SQL Injection",
        severity: "critical",
        check: "sqli_probe({ requestId, param }) 를 1회 실행한다 — quote 에러 시그니처와 boolean 산술 차등을 한 번에 시험한다. SQL 에러 문자열 또는 true/false 응답 차등이면 SQL 인젝션 확정: critical.",
    },
    VulnCheck {
        id: "nosqli",
        owasp: "WSTG-INPV:NoSQL / Cypher Injection",
        severity: "critical",
        check: "nosqli_probe({ requestId, param }) 를 1회 실행한다 — 백엔드가 Mongo/Neo4j 로 보이면 sqli_probe 대신 이것을 쓴다. param[$ne] vs param[$eq] 차등과 파서 에러 시그니처로 판정한다.",
    },
    VulnCheck {
        id: "pathwrite",
        owasp: "WSTG-ATHZ:Path Traversal / Arbitrary File Write",
        severity: "critical",
        check: "저장-후-표시형 폼에서 값이 서버 파일명이 될 만한 필드(name/customer/filename/title 류)를 param 으로 path_write_probe({ requestId, param }) 를 1회 실행한다. 평문 이름 마커는 뜨는데 ../ 이름 마커는 안 뜨면 임의 파일 쓰기 확정: critical.",
    },
    VulnCheck {
        id: "crlf",
        owasp: "WSTG-INPV:CRLF/Header Injection",
        severity: "medium",
        check: "crlf_test({ requestId }) 로 헤더 주입을 1회 확인한다.",
    },
    VulnCheck {
        id: "oauth",
        owasp: "WSTG-ATHN:OAuth2/OIDC Misconfiguration",
        severity: "high",
        check: "OAuth2/OIDC 요청(/authorize 또는 /token)이면 oauth_probe({ requestId }) 를 1회 실행한다 — 캡처 요청의 쿼리와 바디를 오프라인으로 읽어 redirect_uri 위험(평문 http 또는 와일드카드), state 누락/취약(CSRF), 공개 클라이언트 코드 흐름의 PKCE 누락, 프래그먼트 토큰(암시적/하이브리드 흐름), 프런트채널 client_secret 유출, scope 과다를 판정한다. loopback/lab 타겟일 때만 공격자 redirect_uri 로 변형 1회를 보내 수락 여부(계정 탈취)를 확인한다. vulnerable:true 이면 확정, scope 과다는 candidate 로만 둔다.",
    },
    VulnCheck {
        id: "ssrf",
        owasp: "API7:SSRF",
        severity: "high",
        check: "URL 류 파라미터(url/uri/dest/target/fetch/feed/proxy/webhook/host/port/image/src 등)이고 그 값이 서버가 가져오는 URL 이면 ssrf_probe({ requestId, param }) 를 1회 실행한다. 값이 서버가 가져오는 URL 인지 먼저 오프라인으로 판정해 candidate 로 두고, loopback/lab 타겟에서만 파라미터를 내부/메타데이터 주소(169.254.169.254, 127.0.0.1, [::1])로 바꿔 raw 소켓으로 재생하고 양성 조작 외부 control 과 비교한다. 확인은 오직 애플리케이션 자신의 응답에서만 읽는다(내부 콘텐츠 반사, control 대비 뚜렷한 상태 차이, 내부 fetch 를 드러내는 오류). 신호는 승격 전에 재현한다. collaborator 나 콜백 서버 같은 대역 외 수단은 절대 쓰지 않는다. 운영 타겟이면 내부 요청을 전송하지 않고 candidate 로만 기록한다. open_redirect 와 구분한다: 오픈리다이렉트는 3xx Location 으로 브라우저를 외부로 보내는 것이고 SSRF 는 서버가 값을 직접 가져오는 것이라 payload 를 반사만 하는 3xx 는 SSRF 신호가 아니다. 내부 fetch 가 응답에서 확인되면 high 로 vulnerable:true 확정하고 finding_add 한다. (endpoint, param) 로 중복을 제거한다.",
    },
    VulnCheck {
        id: "cors",
        owasp: "WSTG-CLNT:CORS Misconfiguration",
        severity: "high",
        check: "응답에 Access-Control-Allow-Origin 헤더가 있던 엔드포인트면 cors_probe({ requestId }) 를 1회 실행한다. 캡처된 응답 헤더를 오프라인으로 먼저 판정하고(특정 비자기 오리진 반영, null 오리진, 자격증명과 함께 온 와일드카드), 이어서 조작한 공격자 Origin 으로 요청을 1회만 보내 임의 오리진이 ACAO 에 반영되고 ACAC 가 true 인지 확인한다. 임의 오리진 반영에 자격증명까지 허용되면 자격증명 크로스 오리진 읽기로 high 확정이다. 한 번의 전송은 다른 액티브 프로브와 같은 capture-not-send 펜스를 지나므로 loopback/lab 이 아니면 상태 변경 요청은 전송되지 않고 기록만 된다.",
    },
    VulnCheck {
        id: "open_redirect",
        owasp: "WSTG-CLNT:Open Redirect",
        severity: "medium",
        check: "리다이렉트 류 파라미터(url/next/return/returnUrl/redirect/redirect_uri/callback/dest/continue/u)면 open_redirect_probe({ requestId, param }) 를 1회 실행한다. 파라미터를 공격자 출처로 바꿔 raw 소켓으로 1회 재생해(리다이렉트를 따라가지 않아 브라우저가 실제로 외부로 가지 않고 Location 이 그대로 보인다) 응답의 3xx Location 또는 meta refresh 또는 JS location 할당이 외부 출처로 보내면 vulnerable:true 로 오픈리다이렉트 확정: finding_add 로 medium 보고(피싱, 그리고 이 경로가 code/token 을 실으면 OAuth 토큰 탈취 연계). 값이 반사되기만 하고 외부로 따라가지는 않으면 candidate 로만 두고 확정하지 않는다. (endpoint, param) 로 중복을 제거한다.",
    },
    VulnCheck {
        id: "lfi",
        owasp: "WSTG-ATHZ:LFI/Path Traversal",
        severity: "high",
        check: "파일/경로 파라미터가 § 마커로 지정되면 lfi_probe 로 경로 traversal 을 1회 확인한다.",
    },
    VulnCheck {
        id: "jwt",
        owasp: "WSTG-SESS:JWT Weaknesses",
        severity: "high",
        check: "요청이 Authorization Bearer 나 바디에 JWT(eyJ 로 시작하는 3분절 토큰)를 담고 있으면 jwt_probe({ requestId }) 를 1회 실행한다. 캡처된 토큰을 오프라인으로만 분석하고 아무것도 전송하지 않으므로 loopback/lab 게이트와 무관하게 동작한다. alg 가 none 이거나 비어 있으면 서명 스트리핑 critical, HS256 계열은 내장 약한 시크릿 사전으로 오프라인 HMAC 검사를 하고 하나라도 맞으면 시크릿 복구 critical 로 확정한다. kid 경로 traversal 과 jku/x5u 외부 키 URL 과 내장 jwk 헤더와 exp 누락이나 과도하게 긴 수명과 민감한 클레임도 함께 보고한다.",
    },
    VulnCheck {
        id: "graphql",
        owasp: "API8:GraphQL Misconfiguration",
        severity: "medium",
        check: "GraphQL 엔드포인트(/graphql 경로이거나 바디가 GraphQL 오퍼레이션)면 graphql_probe({ requestId }) 를 1회 실행한다. 캡처된 응답에 introspection 스키마가 있으면 오프라인으로 먼저 판정하고(introspection 노출, 위험 오퍼레이션 recon, 민감 필드 authz 후보), 이어서 작은 액티브 읽기를 보낸다. introspection 쿼리(graphql_introspect 재사용), __typename 을 여러 번 alias 한 요청 1회(서버가 전부 실행하면 alias/batch 제한 없음 후보), 적당히 중첩한 쿼리 1회(depth/cost 오류 없이 통과하면 depth 제한 없음 후보). 모든 전송은 다른 액티브 프로브와 같은 capture-not-send 펜스를 지나므로 loopback/lab 이 아니면 상태 변경 요청은 전송되지 않고 기록만 된다. GraphQL 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "race",
        owasp: "WSTG-BUSL:Race Condition / TOCTOU",
        severity: "high",
        check: "쿠폰·잔액이체·투표·한정구매처럼 1회만 적용돼야 하는 상태변경 엔드포인트면 race_probe({ requestId }) 를 1회 실행한다. 같은 요청을 동시에 여러 번 발사해 2xx 성공이 2건 이상이면 TOCTOU 경쟁 확정(high/critical 후보). 동시발사는 loopback/lab 타겟에서만 작동하고 운영 타겟이면 전송 없이 미검증으로 기록한다.",
    },
    VulnCheck {
        id: "file_upload",
        owasp: "WSTG-BUSL:Unrestricted File Upload",
        severity: "high",
        check: "multipart/form-data 파일 업로드면 file_upload_probe({ requestId }) 를 1회 실행한다. 오프라인으로 캡처된 파일 파트(파일명, 파트 Content-Type)의 위험 타입(.php/.jsp/.aspx/.svg/.html 류)과 응답의 저장 경로 노출을 먼저 판정하고, loopback/lab 타겟이면 우회 변형을 한 번에 하나씩 재전송한다(이중 확장자 file.php.jpg, 널바이트 file.php%00.jpg, .php 본문에 image/jpeg 미스매치, 스크립트가 든 .svg, 대소문자 .pHp). 서버가 2xx 로 수락하고 저장 파일이 다시 서빙되면 실행형/스크립트 타입은 RCE 또는 저장형 XSS 로 vulnerable:true 확정(critical/high). 전송은 cors/noauth 와 같은 capture-not-send 펜스를 지나 운영 타겟이면 기록만 한다. (endpoint) 로 중복을 제거한다. 파일명이 서버 파일명이 되는 param traversal 은 path_write_probe 가 담당하니 중복하지 않는다. 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "host_header",
        owasp: "WSTG-CONF:Host Header Injection",
        severity: "high",
        check: "host_header_probe({ requestId }) 를 1회 실행한다. 캡처 응답에서 요청 호스트가 Location/절대 URL/재설정 링크로 반영되는지 보고, loopback/lab 에서는 X-Forwarded-Host: evil.example 와 Host: evil.example 변형을 raw 소켓으로 1회씩 재생한다. 공격자 호스트가 비밀번호 재설정류 URL 로 반영되면 리셋 링크 포이즈닝(high), 일반 반영이면 medium 로 finding_add 한다.",
    },
    VulnCheck {
        id: "csrf",
        owasp: "WSTG-SESS:CSRF",
        severity: "medium",
        check: "쿠키를 싣는 상태 변경 폼 요청(POST/PUT/PATCH/DELETE 이고 본문이 urlencoded/multipart)이면 csrf_probe({ requestId }) 를 1회 실행한다. 캡처 요청과 Set-Cookie 응답을 오프라인으로 읽어 anti-CSRF 토큰 부재(body/query 의 csrf/xsrf/_token/authenticity_token 필드나 X-CSRF-Token 헤더가 없음)와 세션 쿠키의 SameSite(Strict 면 방어되어 보고 안 함, Lax 면 크로스사이트 POST 가 막혀 low, None 이나 누락이면 심각도 상승)를 판정한다. 이어서 loopback/lab 에서만 크로스사이트 Origin 에 Referer 없이 1회 재생해 서버가 여전히 2xx 로 응답하면 Origin/Referer 미검증으로 CSRF 확정(vulnerable:true, medium/high). 캡처되지 않으면 candidate 로 두고 (endpoint) 로 중복 제거한다. CSRF 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "cache_poison",
        owasp: "WSTG-CONF:Web Cache Poisoning",
        severity: "high",
        check: "캐시 가능한 GET 엔드포인트면 cache_poison_probe({ requestId }) 를 1회 실행한다. 캡처 응답이 공유 캐시 대상인지(Cache-Control public/s-maxage, Age, X-Cache/CF-Cache-Status HIT, Via/CDN 헤더) 그리고 언키드 요청 헤더(X-Forwarded-Host, X-Forwarded-Scheme, X-Forwarded-Proto, X-Host, X-Original-URL, X-Rewrite-URL)가 본문이나 Location 에 반영되는지 오프라인으로 먼저 판정한다. 캐시 가능하면서 반영되면 medium 후보다. loopback/lab 에서는 언키드 헤더에 공격자 마커와 캐시 버스터 쿼리를 넣어 1회 보내 응답이 마커를 반영하고 캐시 가능한지 확인하고, 이어서 같은 캐시 키로 깨끗한 요청을 1회 보내 그 응답이 오염된 마커를 돌려받으면 웹 캐시 포이즈닝 high 확정이다(vulnerable:true). 두 번의 요청만 보내고 스윕하지 않는다. (endpoint, header) 로 중복을 제거한다. 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "xxe",
        owasp: "WSTG-INPV:XML External Entity",
        severity: "high",
        check: "XML/SOAP 를 받는 엔드포인트(Content-Type 이 application/xml, text/xml, application/soap+xml, +xml 이거나 바디가 XML 선언/DOCTYPE/SOAP 엔벨로프로 시작)면 xxe_probe({ requestId }) 를 1회 실행한다. 인밴드 전용이다(콜라보레이터 미구축이라 아웃오브밴드 유출은 시도하지 않는다). 존재하지 않는 로컬 파일을 가리키는 외부 엔티티 탐지 페이로드를 1회 보내 응답이 확장 참조를 반영하거나 외부 엔티티 로드 실패 오류를 돌려주면 외부 엔티티 해석 확인(high candidate). loopback/lab 타겟이면 /etc/passwd 읽기 페이로드를 1회 더 보내 시그니처가 돌아오면 인밴드 파일 읽기 확정(critical). 두 전송 모두 다른 액티브 프로브와 같은 capture-not-send 펜스를 지나므로 loopback/lab 이 아니면 상태 변경 요청은 전송되지 않고 기록만 된다. DOCTYPE 거부 오류는 하드닝된 파서로 보고 vulnerable 로 올리지 않는다. XXE 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "websocket",
        owasp: "WSTG-CLNT:WebSocket (CSWSH)",
        severity: "high",
        check: "WebSocket 핸드셰이크(ws:// 또는 wss:// 엔드포인트)면 websocket_probe({ requestId }) 를 1회 실행한다. 캡처된 핸드셰이크를 오프라인으로 읽어 판정한다. 자격증명 쿠키가 붙은 핸드셰이크가 교차 사이트 또는 없는 Origin 으로도 101 로 완료되어 Origin 검증 흔적이 없으면 교차 사이트 WebSocket 하이재킹(CSWSH) 후보(high), 쿠키나 토큰을 평문 ws:// 로 보내면 medium, URL 쿼리에 인증 토큰이 들어 있으면 medium 이다. loopback/lab 타겟이면 교차 사이트 Origin 과 캡처 쿠키로 업그레이드를 1회 보내 서버가 101 로 완료하면 CSWSH 를 확정(vulnerable:true)한다. 한 번의 전송은 다른 액티브 프로브와 같은 capture-not-send 펜스를 지난다. 엔드포인트로 중복을 제거한다. 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "http_smuggling",
        owasp: "WSTG-INPV:HTTP Request Smuggling",
        severity: "critical",
        check: "프록시/CDN 체인 뒤 HTTP/1.1 엔드포인트면 http_smuggling_probe({ requestId }) 를 1회 실행한다. 캡처 응답의 Via/X-Cache/Server 로 프록시 전제 조건을 오프라인으로 먼저 확인하고(그 자체는 취약점 아님), loopback/lab 타겟에서만 CL.TE 와 TE.CL 차등 타이밍 프로브를 raw 소켓으로 보낸다. 프런트엔드와 백엔드가 바디 길이를 다르게 해석해 백엔드가 오지 않는 바이트를 기다려 생기는 지연을, 제어 요청 대비 그리고 반복 간 재현될 때만 desync 로 판정한다. 재현된 타이밍 차등이면 vulnerable:true(critical), 단발/불안정 지연이면 candidate 로만 둔다. desync 는 다른 사용자 요청을 오염시킬 수 있어 운영 타겟에는 전송하지 않고 미검증으로 기록한다. 기법은 PortSwigger/Albinowax 공개 연구 기준이다.",
    },
];

/// Whether an endpoint looks auth / reset-related by its path: the narrow matcher
/// for `host_header`. A reset / login / verify flow is where a reflected Host
/// becomes reset-link poisoning or account takeover.
fn is_auth_endpoint(url: &str) -> bool {
    let path = path_of(url).to_ascii_lowercase();
    ["login", "reset", "forgot", "password", "account", "verify"]
        .iter()
        .any(|keyword| path.contains(keyword))
}

/// Redirect-like parameter names (narrower than SSRF's URL-bearing set): only the ones
/// that carry a post-action navigation target, so the open-redirect matcher
/// attaches to a redirect flow and not to every URL-shaped parameter.
fn is_redirect_param(name: &str) -> bool {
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

fn is_file_param(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "file"
            | "filename"
            | "path"
            | "template"
            | "page"
            | "doc"
            | "document"
            | "include"
            | "view"
            | "download"
            | "read"
            | "load"
    )
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.as_bytes()
            .iter()
            .enumerate()
            .all(|(at, b)| matches!(at, 8 | 13 | 18 | 23) && *b == b'-' || b.is_ascii_hexdigit())
}

fn query_pairs(url: &str) -> Vec<(String, String)> {
    url::Url::parse(url)
        .map(|parsed| {
            parsed
                .query_pairs()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn has_id_param(url: &str) -> bool {
    let segs_have_id = path_of(url)
        .split('/')
        .filter(|s| !s.is_empty())
        .any(|s| s.chars().all(|c| c.is_ascii_digit()) || is_uuid(s));
    if segs_have_id {
        return true;
    }
    query_pairs(url).iter().any(|(k, v)| {
        let key = k.to_ascii_lowercase();
        let key_id = |name: &str| {
            name.split('_').next_back().is_some_and(|last| {
                matches!(
                    last,
                    "id" | "uid" | "uuid" | "user" | "account" | "order" | "pid" | "no" | "seq"
                )
            })
        };
        key_id(&key) || v.chars().all(|c| c.is_ascii_digit()) || is_uuid(v)
    })
}

/// Which active checks apply to one endpoint, by the cheap URL heuristics of
/// the TypeScript `classify`.
fn checks_for(method: &str, url: &str) -> Vec<&'static VulnCheck> {
    let params = query_pairs(url);
    let names: Vec<&str> = params.iter().map(|(k, _)| k.as_str()).collect();
    let body_method = matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH"
    );
    let reflectable = !names.is_empty() || body_method;
    let path = path_of(url);
    let path_names: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    let mut picked: Vec<&VulnCheck> = Vec::new();
    let push = |picked: &mut Vec<&'static VulnCheck>, id: &str| {
        if let Some(check) = CHECKS.iter().find(|c| c.id == id) {
            picked.push(check);
        }
    };
    // A WebSocket handshake gets only the websocket check (see probes_for).
    if rever_tools_probe::is_websocket_handshake(url) {
        push(&mut picked, "websocket");
        return picked;
    }
    push(&mut picked, "broken_auth");
    if has_id_param(url) {
        push(&mut picked, "idor");
    }
    // Path-only match here (the checklist has no body); probes_for also matches
    // the body so a body-only signal still gets the machine probe.
    if rever_tools_probe::is_race_sensitive(method, url, None) {
        push(&mut picked, "race");
    }
    if is_auth_endpoint(url) {
        push(&mut picked, "host_header");
    }
    if reflectable {
        for id in ["xss", "ssti", "cmdi", "sqli", "nosqli"] {
            push(&mut picked, id);
        }
    }
    if reflectable && (names.len() >= 2 || body_method) {
        push(&mut picked, "pathwrite");
    }
    if !names.is_empty() {
        push(&mut picked, "crlf");
    }
    if names
        .iter()
        .any(|name| rever_tools_probe::is_ssrf_param(name))
    {
        push(&mut picked, "ssrf");
    }
    if names.iter().any(|name| is_redirect_param(name)) {
        push(&mut picked, "open_redirect");
    }
    if names.iter().any(|name| is_file_param(name))
        || path_names.iter().any(|seg| is_file_param(seg))
    {
        push(&mut picked, "lfi");
    }
    if rever_tools_probe::is_oauth_endpoint(url, None) {
        push(&mut picked, "oauth");
    }
    picked
}

/// The checks the scan runs on the machine for an endpoint: each is a tool that
/// takes a captured request and a parameter and answers yes or no.
const MACHINE_CHECKS: [&str; 22] = [
    "broken_auth",
    "idor",
    "xss",
    "ssti",
    "cmdi",
    "sqli",
    "nosqli",
    "crlf",
    // ssrf_probe is deterministic (in-band confirm from the app's own response,
    // active fetch loopback / lab gated), so the machine runs it, not a model.
    "ssrf",
    // cors_probe is deterministic (header evaluation + one confirm send), so the
    // machine runs it, not a model.
    "cors",
    // jwt_probe is deterministic and offline, so the machine runs it, not a model.
    "jwt",
    // graphql_probe is deterministic (offline schema read plus a few fixed small
    // reads), so the machine runs it, not a model.
    "graphql",
    // oauth_probe is deterministic (narrow endpoint match), so the machine runs it.
    "oauth",
    // race_probe is deterministic (narrow endpoint match), so the machine runs it.
    "race",
    // open_redirect_probe is deterministic (one raw replay per redirect param).
    "open_redirect",
    // host_header_probe is deterministic (narrow auth-endpoint match), machine-run.
    "host_header",
    // file_upload_probe is deterministic (offline type classification + a fixed,
    // capped set of bypass re-sends), so the machine runs it, not a model.
    "file_upload",
    // csrf_probe is deterministic (offline token/SameSite read plus one gated
    // confirm send), so the machine runs it, not a model.
    "csrf",
    // cache_poison_probe is deterministic (offline cache/reflection read plus a
    // bounded poison + clean pair), so the machine runs it, not a model.
    "cache_poison",
    // xxe_probe is deterministic (narrow XML-endpoint match, fixed in-band
    // payloads and a fixed response decision), so the machine runs it, not a model.
    "xxe",
    // websocket_probe is deterministic (offline handshake analysis + one gated
    // cross-origin upgrade), so the machine runs it, not a model.
    "websocket",
    // http_smuggling_probe is deterministic (offline proxy-signal read plus a
    // bounded timing-differential decision), so the machine runs it, not a model.
    "http_smuggling",
];

/// Whether an endpoint has a check that needs judgement (a file path, a URL or a
/// stored write): it gets a model probe whatever the machine probes said.
fn needs_model_probe(method: &str, url: &str) -> bool {
    checks_for(method, url)
        .iter()
        .any(|check| !MACHINE_CHECKS.contains(&check.id))
}

pub fn checklist_for(method: &str, url: &str) -> String {
    render_checklist(checks_for(method, url))
}

/// The checklist cut down to the checks `keep` lets through: after the machine ran
/// its probes, a model probe is asked for the checks it could not run and for those
/// that fired.
fn checklist_keeping(method: &str, url: &str, keep: impl Fn(&VulnCheck) -> bool) -> String {
    render_checklist(
        checks_for(method, url)
            .into_iter()
            .filter(|c| keep(c))
            .collect(),
    )
}

fn render_checklist(picked: Vec<&VulnCheck>) -> String {
    if picked.is_empty() {
        return String::new();
    }
    let lines: Vec<String> = picked
        .into_iter()
        .map(|check| {
            format!(
                "- [{}] {} 발견 시 finding_add(category:\"vuln\", severity:\"{}\", tags:[\"{}\"]).",
                check.owasp, check.check, check.severity, check.id
            )
        })
        .collect();
    format!(
        "적용 취약점 카테고리(해당되는 것만, 각 단발):\n{}",
        lines.join("\n")
    )
}

// ── Prompts ──────────────────────────────────────────────────────────────────

/// Throwaway credentials the auth bootstrap registers with — generated here
/// so the agent fills exactly these, not invented ones.
fn throwaway_user() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let noise = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|at| at.subsec_nanos())
        .unwrap_or_default();
    format!("rever_{noise:x}")
}

fn throwaway_pass() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let noise = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|at| at.as_nanos() % 0x100_0000)
        .unwrap_or_default();
    format!("Rv_{noise:x}!1")
}

pub fn auth_prompt(target: &str, user: &str, pass: &str) -> String {
    format!(
        "browser_navigate(\"{target}\") 후 browser_snapshot. 이 페이지가 로그인/회원가입 게이트면(로그인 폼이 있거나 /login·/panel 로 리다이렉트), 스캔을 인증 상태로 만들기 위해 먼저 계정을 만든다: 회원가입(register/signup) 링크나 폼으로 가서 browser_type 으로 사용자명 \"{user}\" 와 비밀번호 \"{pass}\" 를 넣고 제출한 뒤, 로그인 폼에 같은 자격으로 로그인한다. 폼 필드명이 username/password 가 아니면 스냅샷의 실제 필드명을 쓰고, 이메일 필드가 있으면 \"{user}@example.com\" 을 넣는다. 최대 6번의 browser 액션. 로그인에 성공해 보호 영역으로 들어가면 'AUTHED' 한 단어만, 인증 게이트가 없거나 로그인에 실패하면 'PUBLIC' 한 단어만 출력."
    )
}

/// Phase 0b — the attacker tenant. Stashed via redteam_alt_session_set so
/// idor_probe can cross-check; the owner session is restored afterwards so
/// discovery crawls the data-rich tenant.
pub fn alt_tenant_prompt(origin: &str, user: &str, pass: &str) -> String {
    format!(
        "BOLA/IDOR 를 확정하려면 2번째(공격자) 테넌트가 필요하다. 순서대로: 1) cookie_list({{ urls: [\"{origin}\"] }}) 로 현재 소유자 세션 쿠키(이름=값들)를 읽어 전부 기억한다. 2) 회원가입(register/signup) 폼으로 가서 새 계정 사용자명 \"{user}\", 비밀번호 \"{pass}\" (이메일 필드가 있으면 \"{user}@example.com\")로 가입하고 로그인한다. 3) cookie_list({{ urls: [\"{origin}\"] }}) 로 이 새 계정의 세션 쿠키를 읽어, 전체를 \"name1=value1; name2=value2\" 형식으로 합쳐 redteam_alt_session_set({{ cookie: \"<합친 값>\" }}) 로 저장한다. 4) 1)에서 기억한 소유자 쿠키를 각각 cookie_set({{ name, value, url: \"{origin}\", httpOnly: true }}) 로 복원해 원래(데이터 있는) 세션으로 되돌린다 — 이후 크롤이 소유자로 돌아야 한다. 저장까지 성공하면 'ALT_READY' 한 단어만, 회원가입이 불가하거나 실패하면 'NO_ALT' 한 단어만 출력."
    )
}

/// Phase 3.7 — prove impact by chaining confirmed vulns (disposable targets).
pub fn escalate_prompt() -> String {
    "에스컬레이션 단계 — 확인된 취약점의 최종 임팩트를 증명한다. 먼저 finding_list(category:\"vuln\") 로 severity critical/high 인 항목을 최대 5개 고른다(임팩트 태그가 이미 붙은 것은 건너뛴다). 각각에 대해 취약점 종류를 넘어 체인을 실행한다: SSTI 면 템플릿·플래그·환경변수 파일 읽기, 경로 쓰기(path_write)면 템플릿/소스 덮어쓰기 후 렌더 확인, SQLi 면 실제 데이터 한 행 추출(UNION 또는 에러 기반), BOLA 면 타 테넌트 리소스 본문 인용, broken auth 면 인증 없는 접근으로 보호 데이터 확보. 도구는 ssti_probe/replay_request/raw_http/grpc_call/pickle_gadget 등 프로브 프로파일 전부 허용. 이 타겟은 일회성(사용자 소유)이므로 파일 쓰기·삭제를 포함한 파괴적 행동도 허용된다. 임팩트가 증명되면 finding_add(category:\"vuln\", severity:\"critical\", tags:[\"impact\"]) 로 원본 finding id 를 evidenceIds 에 넣어 기록하고, 증명에 실패하면 새로 기록하지 않는다. 끝나면 증명된 임팩트 개수만 한 줄로 답한다.".to_owned()
}

pub fn discovery_prompt(target: &str, scope_host: &str, pages: u32) -> String {
    format!(
        "scope_set({{ hosts: [\"{scope_host}\"] }}) 로 범위를 고정하고 browser_navigate(\"{target}\") 후 browser_snapshot. 이후 이 타겟 탭에서는 다른 페이지로 이동하지 말 것 — browser_navigate 로 벗어나지 않는다. 점검할 다른 페이지는 스캔이 각각 새 탭으로 열어 워커가 거기서 더 깊이 탐색한다. list_requests 로 이 앱이 호출하는 자체 API 호스트(예: 다른 localhost 포트의 백엔드, api.* 서브도메인)를 확인하면 scope_add 로 범위에 추가한다 — 단 서드파티(분석/광고/CDN)는 추가하지 않는다. 랜딩 스냅샷과 list_requests 에 보이는 같은 사이트 링크/경로를 점검할 만한 페이지로 최대 {pages}개 모은다. 설명 없이 절대경로 URL들의 JSON 배열 한 줄만 출력."
    )
}

/// What a page worker does on its own tab. `tab` is that tab's index in
/// `browser_tabs`, which the app reports when it opens the tab: a worker told the
/// index does not spend its first turn looking for it.
pub fn worker_prompt(tab: Option<usize>, url: &str, aggressive: bool) -> String {
    let index = tab.map_or_else(|| "N".to_owned(), |tab| tab.to_string());
    let own = match tab {
        Some(tab) => format!("탭 {tab} 이 이 페이지다(URL {url}). 그 탭만 다룬다."),
        None => format!(
            "browser_tabs({{action:\"list\"}}) 로 URL 이 \"{url}\" 인 탭의 인덱스 N 을 찾는다. 그 탭만 다룬다."
        ),
    };
    let rules_line = if aggressive {
        "- 오직 rever 도구만 사용한다. Terminal/Bash/셸/curl/wget 및 ToolSearch 금지(scope 를 우회한다). 다른 탭 열기/닫기/선택 금지. 이 타겟은 일회성(사용자 소유)이므로 제출·삭제·결제 컨트롤을 포함한 모든 조작이 허용된다.\n"
    } else {
        "- 오직 rever 도구만 사용한다. Terminal/Bash/셸/curl/wget 및 ToolSearch 금지(scope 를 우회한다). 다른 탭 열기/닫기/선택 금지. buy/pay/delete/결제/삭제/제출 확인 컨트롤 클릭 금지. 로그인 페이지는 기록만.\n"
    };
    format!(
        "{own}\n\
- tab 인자는 list_endpoints 와 list_requests 와 browser_evaluate 와 browser_screenshot 만 받는다. 이 엔진은 아직 배경 탭을 누르지 못하니 ui_crawl 과 browser_snapshot 과 browser_click 과 browser_type 은 호출하지 않는다.\n\
- 읽기: list_endpoints({{tab:{index}}}), list_requests({{tab:{index}}}), 흥미로운 요청은 get_request/get_request_initiator, security_inspect({{url:\"{url}\"}})\n\
- 응답 JSON 에 화면에 보이지 않는 내부 필드(원가·마진·내부가·내부 메모·다른 사용자의 정보)가 있으면 과다 노출로 기록한다. 숨은 관리자 경로나 다른 사용자의 리소스도 같은 방식으로 확인한다.\n{rules_line}\
- 확정한 발견은 그 자리에서 바로 finding_add 로 기록한다. 다음 검사로 넘어가기 전에 기록한다. 이 세션은 시간 상한에서 강제로 끊기고 끊긴 뒤에는 기록할 수 없다. 기록되지 않은 발견은 없는 발견이다.\n\
- finding_add 는 소형 템플릿: 한 줄 제목(엔드포인트/이슈), 관측 불릿 3개 이하, 재현 curl 한 줄. 이미 finding_list 에 같은 엔드포인트가 있으면 추가하지 않는다.\n\
- 정밀도 규칙(중요): ①클라이언트에 보호장치가 \"안 보인다\"는 이유만으로 서버 취약점을 기록하지 않는다. 실제로 재현/실증했을 때만 category:\"vuln\". ②단순 엔드포인트와 인증흐름 목록은 category:\"endpoint\" 로만 적는다(정찰 자료). ③\"공개가 설계상 정상\" 같은 음성 결론은 기록하지 않는다. ④실증 못 했으면 status 는 candidate 로 두고 본문에 \"미확인: ~ 검증 필요\"라고 적는다. ⑤세션 Set-Cookie 의 Domain 이 여러 환경이 공유하는 상위 도메인이면 기록한다(tag: shared-cookie-scope).\n\
- 끝나면 발견 개수만 한 줄로 답한다."
    )
}

pub fn path_probe_prompt(origin: &str, site: &str) -> String {
    format!(
        "path_probe({{ baseUrl: \"{origin}\" }}) 를 한 번 호출해 숨은 경로를 스윕한다(기본 워드리스트: .env/.env.production, admin/·administrator/·wp-admin/, .git/HEAD·.git/config, *.js.map 소스맵, server-status, phpinfo.php, .well-known/security.txt 등). 200 또는 비기본(비정상) 응답을 돌려주는 경로만 finding_add 로 기록한다 — 민감 파일 노출/관리자 페이지/소스맵 누출을 심각도와 함께. 이미 finding_list 에 있으면 추가 금지. 범위({site}) 밖은 건드리지 않는다. 끝나면 발견 개수만 한 줄."
    )
}

pub fn level_line(intensity: &str, aggressive: bool) -> String {
    if intensity == "probe" {
        return "강도: probe — replay_request 는 캡처된 요청을 변경 없이 재생만 한다. payload_probe/path_probe/crlf_test 금지. security_inspect/scan_secrets/replay_request(변경 없음)만 사용.".to_owned();
    }
    if aggressive {
        "강도: redteam(일회성 타겟) — 각 체크에서 직전 응답(에러 메시지·반사 형태·상태코드 차이)을 근거로 인코딩/문맥/페이로드를 바꿔 최대 5회까지 적응 재시도할 수 있다. 워드리스트·대량 열거·레이트리밋 재시도는 여전히 금지.".to_owned()
    } else {
        "강도: redteam — 각 체크마다 변형 요청 최대 1개까지 허용.".to_owned()
    }
}

/// The base probe rules — `ai/redteam-probe.md`, condensed to what the pool
/// worker needs (the full per-tool guidance lives in the tools' descriptions).
pub const PROBE_PROMPT: &str = "Red Team 단일 엔드포인트 활성 프로브 — 승인된 사용자 소유 타겟 스윕의 프로브 워커다. 아래 엔드포인트 하나와 강도를 받는다. 기본 단발 요청(체크당 1~2개)으로만 프로브하고, 유지된 것과 아닌 것을 기록한다. 부하 테스트도 퍼징 캠페인도 아니다.\n\n허용: security_inspect, replay_request(강도가 허용하면 변형 1회 포함), ssti_probe, cmd_probe, sqli_probe, nosqli_probe, path_write_probe, noauth_probe, idor_probe, payload_probe, path_probe, crlf_test, scan_secrets — 각 도구의 설명을 따른다.\n\n금지: intruder_run, burst_send(수동 전용), Terminal/Bash/셸/curl/wget/ToolSearch, 체크당 요청 2개 초과(강도 문구가 허용할 때만 적응 재시도, 응답 근거 필수), 사이트 범위 밖의 모든 것, 파괴 경로 반복(확정 요청 1개면 충분).\n\n기록: 확정한 이슈는 그 자리에서 바로 finding_add(severity, 증명한 정확한 요청, 재현 한 줄) 로 기록한다. 세션이 시간 상한에서 강제로 끊기므로 끝에 몰아 쓰지 않는다. 기록되지 않은 발견은 없는 발견이다.  응답이 실증했을 때만 validated. 클라이언트 통제 부재로 추정한 서버 약점은 vuln 금지 — candidate 로 두고 미확인 명시. 단순 목록은 category:\"endpoint\". 공개가 설계상 정상이면 기록하지 않는다. 한 줄 제목 / 관측 불릿 3개 이하 / 재현. 끝나면 추가한 발견 개수만 한 줄.";

// ── Orchestrator ─────────────────────────────────────────────────────────────

/// One line of the scan log, as the dialog renders it.
#[derive(Clone, Debug, PartialEq)]
pub struct ScanLine {
    pub kind: LineKind,
    pub text: String,
    /// Seconds into the scan when the line was pushed, shown as `MM:SS`.
    pub at: u32,
    /// The tab (or worker) the line came from, shown as `[N]`.
    pub tab: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Phase,
    Tool,
    Finding,
    Error,
}

/// One tile of the scan's tab grid: the page a tab was opened for, what its
/// worker is doing there, and what it found (the ego-Lite "one space per
/// task" view, ported from the store's `scanTabs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabStatus {
    Opening,
    Inspecting,
    Done,
    Failed,
}

#[derive(Clone, Debug)]
pub struct ScanTab {
    pub url: String,
    pub status: TabStatus,
    pub findings: u32,
}

/// A page or an endpoint waiting for its worker, with the number of workers that
/// were cut off on it before.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Job {
    url: String,
    attempts: u8,
}

impl Job {
    fn new(url: String) -> Self {
        Self { url, attempts: 0 }
    }
}

/// Whether the model's API refused a worker for its rate limit (429) or was too busy
/// (529): what the CLI gives up with once its own retries are spent.
fn is_rate_limited(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    error.contains("429")
        || error.contains("529")
        || error.contains("rate limit")
        || error.contains("overloaded")
}

/// The tools a scan's sessions call, in the order the phases need them.
const SCAN_TOOLS: &[&str] = &[
    "list_requests",
    "get_request",
    "get_request_initiator",
    "finding_list",
    "finding_add",
    "scope_set",
    "scope_add",
    "browser_navigate",
    "browser_snapshot",
    "browser_type",
    "browser_click",
    "cookie_list",
    "cookie_set",
    "redteam_alt_session_set",
    "browser_tabs",
    "list_endpoints",
    "browser_evaluate",
    "browser_screenshot",
    "security_inspect",
    "scan_secrets",
    "grep_scripts",
    "noauth_probe",
    "idor_probe",
    "race_probe",
    "replay_request",
    "ssti_probe",
    "cmd_probe",
    "sqli_probe",
    "nosqli_probe",
    "path_write_probe",
    "payload_probe",
    "crlf_test",
    "lfi_probe",
    "path_probe",
    "raw_http",
    "grpc_call",
];

/// [`SCAN_TOOLS`] with their arguments on one line each. The sessions reach the tools
/// through `revb`, so no schema is in their context, and in the 2026-11-30 baseline
/// looking them up was a third of all calls and the first five turns of every worker.
/// A tool the registry does not have is left out.
pub fn tool_cards(defs: &[ToolDef]) -> String {
    let lines: Vec<String> = SCAN_TOOLS
        .iter()
        .filter_map(|name| defs.iter().find(|def| def.name == *name))
        .map(|def| format!("- {}", def.signature()))
        .collect();
    format!(
        "도구 인자 형태 (아래 도구는 `revb describe` 로 조회하지 않고 이대로 호출한다):\n{}",
        lines.join("\n")
    )
}

/// A phase's turn outcome, distilled.
#[derive(Default)]
struct TurnOutcome {
    final_text: String,
    finding_adds: u32,
    /// Title of a `finding_add` whose command fired but whose result has not come
    /// back yet. It is tallied into `finding_adds` only once its result shows the
    /// store saved it, so a worker cut off at its deadline (no result at all) or
    /// one refused by the dedup/noise gate ("not saved") never inflates the count
    /// past what the report persists to `findings.json`.
    pending_finding: Option<String>,
    /// The last tool call was a `revb` call whose result has not come back yet.
    pending_cli: bool,
}

/// A `revb` call's result that says the tools could not run at all: the shim's
/// `node` (or `revb` itself) was not found, so the shell answered exit 127.
fn tools_unreachable(result: &str) -> bool {
    result.contains("Exit code 127")
        || result.contains("node: not found")
        || result.contains("command not found: node")
        || result.contains("revb: command not found")
}

struct Turn {
    /// `None` once the scan stopped the turn; dropping a session kills its CLI.
    session: Option<AgentSession>,
    label: Option<String>,
    /// The page URL this worker owns a tab for (page workers only).
    url: Option<String>,
    /// What the worker is on, so a second one can take over when the first is cut off.
    job: Option<Job>,
    outcome: TurnOutcome,
    failed: Option<String>,
    done: bool,
    /// The scan ended this turn itself (its time cap, or the user's stop). That is not
    /// the model's API failing, so it is neither a warning nor worth another worker.
    stopped: bool,
    started: Instant,
    /// Only the pooled workers are capped; the sequential phases are not.
    limit: Option<Duration>,
}

impl Turn {
    /// Spawn, send the prompt, and add the turn to the pool.
    #[allow(clippy::too_many_arguments)]
    fn spawn_into(
        pool: &mut Vec<Turn>,
        spawn: &mut Spawner,
        prompt: &str,
        label: Option<String>,
        url: Option<String>,
        job: Option<Job>,
        limit: Option<Duration>,
    ) -> Result<(), String> {
        let mut session = spawn(prompt)?;
        let _ = session.send(prompt);
        pool.push(Turn {
            session: Some(session),
            label,
            url,
            job,
            outcome: TurnOutcome::default(),
            failed: None,
            done: false,
            stopped: false,
            started: Instant::now(),
            limit,
        });
        Ok(())
    }

    fn over_deadline(&self) -> bool {
        !self.done
            && self
                .limit
                .is_some_and(|limit| self.started.elapsed() >= limit)
    }

    /// Stop the turn at its cap. Dropping the session kills the CLI child; what
    /// the worker already said stays in `outcome`, so the phase still moves on
    /// and the report keeps the findings it had.
    fn enforce_deadline(&mut self) -> Option<u64> {
        if !self.over_deadline() {
            return None;
        }
        let secs = self.limit.map_or(0, |limit| limit.as_secs());
        self.session = None;
        self.failed = Some(format!("{secs}초 시간 상한 — 워커를 중단했다"));
        self.stopped = true;
        self.done = true;
        Some(secs)
    }
}

#[derive(Debug, PartialEq)]
enum Phase {
    Auth,
    /// The attacker tenant for BOLA cross-checks (redteam only, authed).
    AltTenant,
    Discovery,
    Workers,
    /// The app is running the probes; the scan waits for their outcomes.
    Probing,
    ProbeWorkers,
    /// Prove impact by chaining confirmed vulns (redteam, disposable targets).
    Escalate,
    Report,
    Done,
    Failed(String),
}

/// What the app must do for the scan between pumps.
#[derive(Debug, PartialEq)]
pub enum ScanAction {
    /// Open a background tab for a discovered page.
    OpenTab(String),
    /// Put these hosts in scope: the app talked to them while loading the target.
    AddScopeHosts(Vec<String>),
    /// Write the report of what was found and hand it back with
    /// [`ScanRun::set_report`]; the app holds the findings.
    ExportReport,
    /// Run these probes as they are and hand the outcomes back, in order, with
    /// [`ScanRun::set_probe_outcomes`]; the app holds the tools.
    RunProbes(Vec<Probe>),
    /// Persist these deterministic machine-probe hits as candidate findings now
    /// (the app holds the store), so a model worker cut off at its deadline cannot
    /// lose a firing. Idempotent in the store, so re-emitting is safe.
    PersistFindings(Vec<MachineFinding>),
    /// The scan finished; close the tabs it opened for its pages.
    CloseScanTabs,
}

pub struct ScanRun {
    target: String,
    pages: u32,
    /// "readonly" | "probe" | "full" (full = the original "redteam").
    intensity: String,
    aggressive: bool,
    phase: Phase,
    /// The sequential phase's turn (auth/discovery/scope/collector/report).
    turn: Option<Turn>,
    /// The parallel pool (workers / endpoint probes).
    pool: Vec<Turn>,
    queue: VecDeque<Job>,
    links: Vec<String>,
    opened: Vec<String>,
    pub findings: u32,
    /// Phases and workers that did not do what they were for, so a scan that
    /// quietly did nothing does not read as a clean one.
    pub warnings: u32,
    /// A worker's `revb` call could not start (exit 127): every model session is
    /// blind, so the report says the scan is incomplete instead of reading clean.
    tools_unavailable: bool,
    /// Workers running at once. Starts at [`MAX_PARALLEL`]; it is halved while the
    /// model's API refuses workers for rate limits.
    parallel: usize,
    /// No worker is started before this: a moment of quiet after the API said no.
    pause_until: Option<Instant>,
    /// The one-line tool signatures the app adds to every prompt ([`tool_cards`]).
    tool_cards: String,
    /// Each page's tab index in `browser_tabs`, once the app opened the tab.
    tab_of: std::collections::HashMap<String, usize>,
    /// For each endpoint waiting for its probes: where its probes are in the list
    /// the app was given, and whether it has a check that needs a model whatever
    /// they say.
    probe_plan: Vec<ProbePlan>,
    /// What the machine-run probes found, per endpoint told to a model probe.
    probe_notes: std::collections::HashMap<String, String>,
    /// The check behind each probe the app was given, in the same order.
    probe_checks: Vec<&'static str>,
    /// Per endpoint the machine probed: the checks that fired in it (empty when none
    /// did). A model probe of that endpoint is asked for the rest.
    probe_fired: std::collections::HashMap<String, Vec<&'static str>>,
    /// The machine is running the probes and the hidden-path sweep still has to start.
    sweep_pending: bool,
    /// Machine-probe hits built in [`ScanRun::set_probe_outcomes`], waiting for the
    /// next pump to hand them to the app for persistence.
    pending_machine_findings: Vec<MachineFinding>,
    pub report: String,
    /// The HTML report the app builds with the Markdown one; empty until then.
    pub html: String,
    /// The API endpoints the pages called while the scan ran. It outlives the
    /// capture's ring, so endpoints of the first pages stay in the HTML report.
    pub endpoints: rever_ui_apimap::api_map_panel::EndpointMap,
    pub log: Vec<ScanLine>,
    /// One tile per opened tab: what its worker is doing (the tab grid).
    pub tabs: Vec<ScanTab>,
    started: std::time::Instant,
    stop: bool,
}

/// How the orchestrator spawns sessions: (prompt, label) → a live session.
pub type Spawner<'a> = dyn FnMut(&str) -> Result<AgentSession, String> + 'a;

/// The dialog (and MCP `scan:launch`) speak the UI vocabulary
/// "readonly" | "probe" | "redteam"; the orchestrator's full-power level is
/// "full". One mapping so the Red Team button can never arrive neutered.
pub fn orchestrator_intensity(level: &str) -> &'static str {
    match level {
        "probe" => "probe",
        "redteam" | "full" => "full",
        _ => "readonly",
    }
}

impl ScanRun {
    pub fn new(target: &str, pages: u32, intensity: &str) -> Self {
        let aggressive = is_loopback_host(target);
        Self {
            target: target.trim().to_owned(),
            pages,
            intensity: intensity.to_owned(),
            aggressive,
            phase: Phase::Auth,
            turn: None,
            pool: Vec::new(),
            queue: VecDeque::new(),
            links: Vec::new(),
            opened: Vec::new(),
            findings: 0,
            warnings: 0,
            tools_unavailable: false,
            parallel: *MAX_PARALLEL,
            pause_until: None,
            tool_cards: String::new(),
            tab_of: Default::default(),
            probe_plan: Vec::new(),
            probe_notes: Default::default(),
            probe_checks: Vec::new(),
            probe_fired: Default::default(),
            sweep_pending: false,
            pending_machine_findings: Vec::new(),
            report: String::new(),
            html: String::new(),
            endpoints: Default::default(),
            log: Vec::new(),
            tabs: Vec::new(),
            started: std::time::Instant::now(),
            stop: false,
        }
    }

    pub fn running(&self) -> bool {
        !matches!(self.phase, Phase::Done | Phase::Failed(_))
    }

    /// Seconds since the scan started (the dialog's live clock).
    pub fn elapsed_secs(&self) -> u32 {
        self.started.elapsed().as_secs() as u32
    }

    /// "readonly" | "probe" | "full".
    pub fn intensity(&self) -> &str {
        &self.intensity
    }

    /// What was typed into the dialog's target field when the scan began.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Pages the discovery phase opened tabs for so far.
    pub fn pages_seen(&self) -> u32 {
        self.opened.len() as u32
    }

    /// The target is not a loopback/lab host, so the safety fence held the active
    /// exploit probes off. A run like this finding nothing is "fenced", not clean.
    pub fn fenced(&self) -> bool {
        !self.aggressive
    }

    pub fn stop(&mut self) {
        self.stop = true;
    }

    /// Whether a page worker that has not finished owns the tab at `url`.
    pub fn worker_on(&self, url: &str) -> bool {
        self.pool
            .iter()
            .any(|turn| !turn.done && turn.url.as_deref() == Some(url))
    }

    /// Stop the page worker at `url`, as its deadline would: the scan moves on
    /// with what the worker already found.
    pub fn stop_worker(&mut self, url: &str) -> bool {
        let Some(turn) = self
            .pool
            .iter_mut()
            .find(|turn| !turn.done && turn.url.as_deref() == Some(url))
        else {
            return false;
        };
        turn.session = None;
        turn.failed = Some("사용자가 워커를 중단했다".to_owned());
        turn.stopped = true;
        turn.done = true;
        true
    }

    /// The app opened the page's tab: its index in `browser_tabs`. `None` when the tab
    /// could not be opened, which drops the page from the scan.
    pub fn tab_opened(&mut self, url: &str, tab: Option<usize>) {
        match tab {
            Some(tab) => {
                self.tab_of.insert(url.to_owned(), tab);
            }
            None => {
                self.queue.retain(|job| job.url != url);
                self.mark_tile(url, TabStatus::Failed, 0);
                self.unanswered("open tab", Some(format!("{url}: the tab was not opened")));
            }
        }
    }

    /// The app ran the probes ([`ScanAction::RunProbes`]): one outcome each, in the
    /// order they were given. An endpoint where one fired or reported a candidate
    /// gets a model probe and is told what the probe found. Where neither
    /// happened there is nothing left for a session to confirm.
    pub fn set_probe_outcomes(&mut self, outcomes: Vec<Result<String, String>>) {
        if self.phase != Phase::Probing {
            return;
        }
        self.phase = Phase::ProbeWorkers;
        self.trace("phase probe");
        let mut fired = 0;
        let mut candidates = 0;
        let mut told = 0;
        let mut refused = 0;
        let mut first_refusal: Option<String> = None;
        for ProbePlan {
            endpoint,
            indices,
            judged,
        } in std::mem::take(&mut self.probe_plan)
        {
            for outcome in indices.iter().filter_map(|at| outcomes.get(*at)) {
                if let Err(reason) = outcome {
                    refused += 1;
                    first_refusal.get_or_insert_with(|| reason.chars().take(160).collect());
                }
            }
            let mut notes: Vec<String> = Vec::new();
            let mut checks_fired: Vec<&'static str> = Vec::new();
            for &at in &indices {
                let Some(Ok(result)) = outcomes.get(at) else {
                    continue;
                };
                // A hit (`vulnerable=true`) or a candidate the probe says to
                // record: a machine check has no model left to record it.
                let hit = probe_fired(result) == Some(true);
                if !hit && !probe_candidate(result) {
                    continue;
                }
                notes.push(result.clone());
                if hit {
                    fired += 1;
                } else {
                    candidates += 1;
                }
                if let Some(check) = self.probe_checks.get(at).copied() {
                    checks_fired.push(check);
                    let (method, url) = endpoint
                        .split_once(' ')
                        .unwrap_or(("GET", endpoint.as_str()));
                    let confirmed = hit && probe_confirmed(result);
                    self.pending_machine_findings
                        .push(machine_finding(check, method, url, result, hit, confirmed));
                }
            }
            // A check the machine cannot run gets its model probe whatever the
            // machine found; skipping it would quietly drop it from the scan.
            if notes.is_empty() && !judged {
                continue;
            }
            self.probe_fired.insert(endpoint.clone(), checks_fired);
            if !notes.is_empty() {
                told += 1;
                self.probe_notes.insert(
                    endpoint.clone(),
                    format!(
                        "아래 프로브는 이미 실행했고 각각 격발했거나 후보를 냈다. 다시 실행하지 말고 이 결과를 근거로 확정하고 바로 finding_add 로 기록한다. 후보(vulnerable=false)는 추가로 재현해야 validated 로 올리고 아니면 candidate 로 기록한다(더 필요한 적응 재시도만 한다).\n{}",
                        notes.join("\n")
                    ),
                );
            }
            self.queue.push_back(Job::new(endpoint));
        }
        let first = first_refusal
            .map(|refusal| format!("; first: {refusal}"))
            .unwrap_or_default();
        self.trace(format!(
            "probes: {fired} fired and {candidates} candidate on {told} endpoint(s); {refused} refused or failed{first}"
        ));
    }

    /// The app saved `added` machine-probe findings: they count as findings like a
    /// model's `finding_add`, or the panel shows 0 beside a report that lists them.
    pub fn machine_findings_saved(&mut self, added: usize) {
        self.findings = self
            .findings
            .saturating_add(u32::try_from(added).unwrap_or(u32::MAX));
    }

    /// Log the first `revb` call that could not start, once per scan.
    fn mark_tools_unavailable(&mut self, result: &str, tab: Option<String>) {
        if self.tools_unavailable {
            return;
        }
        self.tools_unavailable = true;
        self.warnings += 1;
        let detail: String = result
            .lines()
            .last()
            .unwrap_or(result)
            .chars()
            .take(160)
            .collect();
        self.trace(format!("tools unavailable: {detail}"));
        self.log(
            LineKind::Error,
            format!(
                "{}: {detail}",
                Lang::detect().t("scan.log.toolsUnavailable")
            ),
            tab,
        );
    }

    pub fn set_tool_cards(&mut self, cards: String) {
        self.tool_cards = cards;
    }

    /// The prompt as a session gets it: with the tool signatures under it.
    fn with_cards(&self, prompt: impl AsRef<str>) -> String {
        if self.tool_cards.is_empty() {
            return prompt.as_ref().to_owned();
        }
        format!("{}\n\n{}", prompt.as_ref(), self.tool_cards)
    }

    /// Something went wrong that the scan can report but not fix: a warning, said
    /// on stderr with the session's own error when it has one.
    fn unanswered(&mut self, phase: &str, failure: Option<String>) {
        self.warnings += 1;
        self.trace(format!(
            "warning {phase}: {}",
            failure.unwrap_or_else(|| "the session gave no usable answer".to_owned())
        ));
    }

    /// Whether the scan stopped the phase's turn at its time cap. Asked before the
    /// turn is taken: that is the scan's doing, not a failure to warn about.
    fn turn_was_stopped(&self) -> bool {
        self.turn.as_ref().is_some_and(|turn| turn.stopped)
    }

    /// Why the phase's turn ended early, when it did. Asked before the turn is taken.
    fn turn_failure(&self) -> Option<String> {
        self.turn.as_ref()?.failed.clone()
    }

    /// One line on stderr for whoever runs the scan unattended (the workbench
    /// reads them): `[scan] <secs>s <event>`.
    fn trace(&self, event: impl std::fmt::Display) {
        eprintln!(
            "[scan] {:.1}s {event}",
            self.started.elapsed().as_secs_f64()
        );
    }

    fn log(&mut self, kind: LineKind, text: impl Into<String>, tab: Option<String>) {
        self.log.push(ScanLine {
            kind,
            text: text.into(),
            at: self.elapsed_secs(),
            tab,
        });
        if self.log.len() > LOG_CAP {
            let cut = self.log.len() - LOG_CAP;
            self.log.drain(..cut);
        }
    }

    fn drain_turn(&mut self, turn: &mut Turn) {
        // A turn the scan stopped has no session left to drain.
        let Some(session) = turn.session.as_mut() else {
            return;
        };
        let events = session.drain();
        self.apply_events(turn, events);
    }

    /// Route one batch of agent events into the turn. Split out of `drain_turn`
    /// so the finding tally can be exercised without a live CLI session.
    fn apply_events(&mut self, turn: &mut Turn, events: Vec<AgentEvent>) {
        for event in events {
            match event {
                AgentEvent::Text(text) => turn.outcome.final_text.push_str(&text),
                AgentEvent::ToolCall(name, input) => {
                    // The tools are a CLI: every call arrives as a Bash command, so
                    // the log and the count read the command.
                    let calls = input
                        .get("command")
                        .and_then(Value::as_str)
                        .map_or_else(Vec::new, own_cli_calls);
                    let text = match calls.first() {
                        Some((tool, args)) => tool_action(tool, args.as_ref()),
                        None => input
                            .get("command")
                            .and_then(Value::as_str)
                            .map(|cmd| format!("$ {}", shell_summary(cmd)))
                            .unwrap_or_else(|| name.clone()),
                    };
                    self.log(LineKind::Tool, text, turn.label.clone());
                    // The command only *asks* to record a finding; it is tallied
                    // and shown as a finding when its result confirms the store
                    // saved it (see the ToolResult arm). Counting the firing is
                    // what made "발견 N" disagree with an empty report: a worker
                    // cut off at its deadline, or refused by the dedup/noise gate,
                    // persisted nothing yet still bumped the count.
                    turn.outcome.pending_cli = !calls.is_empty();
                    if let Some((_, args)) = calls.iter().find(|(tool, _)| tool == "finding_add") {
                        turn.outcome.pending_finding =
                            Some(finding_title(args.as_ref()).unwrap_or_default());
                    }
                }
                AgentEvent::ToolResult(_, result) => {
                    if std::mem::take(&mut turn.outcome.pending_cli) && tools_unreachable(&result) {
                        self.mark_tools_unavailable(&result, turn.label.clone());
                    }
                    if let Some(title) = turn.outcome.pending_finding.take()
                        && finding_saved(&result)
                    {
                        turn.outcome.finding_adds += 1;
                        if !title.is_empty() {
                            self.log(LineKind::Finding, title, turn.label.clone());
                        }
                    }
                }
                // A worker has nobody to ask: what its own rules do not allow is refused.
                AgentEvent::Permission(ask) => (ask.answer)(RequestPermissionResponse {
                    outcome: RequestPermissionOutcome::Cancelled,
                }),
                AgentEvent::Done => turn.done = true,
                AgentEvent::Failed(error) => {
                    turn.failed = Some(error);
                    turn.done = true;
                }
            }
        }
    }

    /// Advance the scan one tick. `spawn` creates a CLI session for a prompt;
    /// `captured` is what the traffic store holds, for the scope follow-up and for
    /// telling each probe the id of the request it works on.
    /// Returns actions the app must run.
    pub fn pump(&mut self, spawn: &mut Spawner, captured: &[CapturedRequest]) -> Vec<ScanAction> {
        let mut actions = Vec::new();
        if !self.running() {
            return actions;
        }
        // 1. Drain everyone. Events route into `self`, so each drained turn
        // is taken out and put back.
        for turn in std::mem::take(&mut self.pool) {
            let mut turn = turn;
            self.drain_turn(&mut turn);
            if let Some(secs) = turn.enforce_deadline() {
                // Also on stderr: a stopped worker is what makes a slow scan
                // finish, and a headless run has no dialog log to read.
                eprintln!("[scan] worker stopped at its {secs}s cap");
            }
            self.pool.push(turn);
        }
        if let Some(mut turn) = self.turn.take() {
            self.drain_turn(&mut turn);
            if let Some(secs) = turn.enforce_deadline() {
                eprintln!("[scan] turn stopped at its {secs}s cap");
            }
            self.turn = Some(turn);
        }

        // Deterministic machine-probe hits go to the store straight away (the app
        // persists them), so a model worker cut off at its deadline cannot lose
        // them. Done before the stop jump so a stop keeps them too.
        if !self.pending_machine_findings.is_empty() {
            let items = std::mem::take(&mut self.pending_machine_findings);
            self.log(
                LineKind::Finding,
                format!("Recording {} machine-probe hit(s)", items.len()),
                None,
            );
            actions.push(ScanAction::PersistFindings(items));
        }

        // 2. A stop request jumps to the report (keeping what was found);
        //    never twice — the report phase owns the scan from then on.
        if self.stop && self.phase != Phase::Report {
            self.pool.clear();
            self.turn = None;
            self.queue.clear();
            self.log(
                LineKind::Phase,
                "Stop requested: writing the report from what was collected",
                None,
            );
            self.trace("stop requested: the report is written from what was found");
            self.start_report();
            return actions;
        }

        // The report is the app's to write: it holds the findings. Asked for on every
        // pump until the app answers with `set_report`.
        if self.phase == Phase::Report {
            actions.push(ScanAction::ExportReport);
            return actions;
        }

        // 3. The very first pump starts the auth bootstrap.
        if self.phase == Phase::Auth && self.turn.is_none() && self.pool.is_empty() {
            if self.fenced() {
                self.log(LineKind::Phase, Lang::detect().t("scan.log.fenced"), None);
            }
            self.log(LineKind::Phase, "Auth bootstrap", None);
            self.trace("phase auth");
            self.start_turn(
                spawn,
                &auth_prompt(&self.target, &throwaway_user(), &throwaway_pass()),
                Some(AUTH_DEADLINE),
            );
            return actions;
        }

        // 4. Phase transitions.
        let turn_done = self.turn.as_ref().is_some_and(|turn| turn.done);
        match &self.phase {
            Phase::Auth if turn_done => {
                let stopped = self.turn_was_stopped();
                let failure = self.turn_failure();
                let text = self.take_turn_text();
                let authed = text.contains("AUTHED") && !text.contains("PUBLIC");
                // Neither word means the session was refused its tools or died. Said
                // as that, or a scan that never logged in reads as a site without a login.
                let answered = text.contains("AUTHED") || text.contains("PUBLIC");
                self.log(
                    LineKind::Phase,
                    if authed {
                        "Auth session established"
                    } else if answered {
                        "No auth gate (public scan)"
                    } else if stopped {
                        "Auth check timed out (continuing as public scan)"
                    } else {
                        "Auth check failed (continuing as public scan)"
                    },
                    None,
                );
                if !answered && !stopped {
                    self.unanswered("auth", failure);
                }
                if authed && self.intensity == "full" {
                    // A second identity is what confirms BOLA/IDOR: anonymous is
                    // denied, but can a different tenant read the owner's object?
                    self.log(LineKind::Phase, "Registering alternate tenant", None);
                    self.trace("phase alt-tenant");
                    self.start_turn(
                        spawn,
                        &alt_tenant_prompt(&self.origin(), &throwaway_user(), &throwaway_pass()),
                        Some(ALT_TENANT_DEADLINE),
                    );
                    self.phase = Phase::AltTenant;
                } else {
                    self.start_discovery(spawn);
                }
            }
            Phase::AltTenant if turn_done => {
                let stopped = self.turn_was_stopped();
                let failure = self.turn_failure();
                let text = self.take_turn_text();
                let ready = text.contains("ALT_READY") && !text.contains("NO_ALT");
                let answered = ready || text.contains("NO_ALT");
                self.log(
                    LineKind::Phase,
                    if ready {
                        "Attacker tenant ready (idor_probe cross-check available)"
                    } else if answered {
                        "No alternate tenant (IDOR stays a candidate)"
                    } else if stopped {
                        "Alternate tenant setup timed out (IDOR stays a candidate)"
                    } else {
                        "Alternate tenant setup failed (IDOR stays a candidate)"
                    },
                    None,
                );
                if !answered && !stopped {
                    self.unanswered("alt-tenant", failure);
                }
                self.start_discovery(spawn);
            }
            Phase::Discovery if turn_done => {
                let stopped = self.turn_was_stopped();
                let failure = self.turn_failure();
                let text = self.take_turn_text();
                let site = scope_key(&self.target).unwrap_or_default();
                self.links = parse_links(&text, &site, self.pages as usize);
                if self.links.is_empty() {
                    if !stopped && (failure.is_some() || !text.contains('[')) {
                        self.unanswered("discovery", failure);
                    }
                    // Whatever came back, the page the scan started on deserves a worker:
                    // with no page there is no worker, and so no scan at all.
                    self.links = vec![self.target.clone()];
                }
                self.log(
                    LineKind::Phase,
                    format!("{} page(s) to inspect", self.links.len()),
                    None,
                );
                // Scope follow for the hosts the app really talked to.
                let hosts = connected_hosts(captured, &site);
                if !hosts.is_empty() {
                    self.log(
                        LineKind::Phase,
                        format!("Scope expanded: {}", hosts.join(", ")),
                        None,
                    );
                    // No session for a call whose arguments are already known.
                    actions.push(ScanAction::AddScopeHosts(hosts));
                }
                self.enter_workers(spawn, captured, &mut actions);
            }
            Phase::Workers => {
                self.pump_pool(spawn, captured);
                if self.pool.is_empty() && self.queue.is_empty() {
                    if self.intensity == "readonly" {
                        self.start_report();
                    } else {
                        self.enter_probes(spawn, captured, &mut actions);
                    }
                }
            }
            Phase::Probing => {}
            Phase::ProbeWorkers => {
                // The sweep waits while the machine runs its probes; it starts once.
                if self.sweep_pending {
                    self.sweep_pending = false;
                    self.start_path_sweep(spawn);
                }
                self.pump_pool(spawn, captured);
                if self.pool.is_empty() && self.queue.is_empty() {
                    if self.intensity == "full" && self.aggressive {
                        self.log(LineKind::Phase, "Escalation: proving impact", None);
                        self.trace("phase escalate");
                        self.start_turn(spawn, &escalate_prompt(), Some(ESCALATE_DEADLINE));
                        self.phase = Phase::Escalate;
                    } else {
                        self.start_report();
                    }
                }
            }
            Phase::Escalate if turn_done => {
                // Its cap stopping it is not a failure of the phase.
                let failure = self
                    .turn_failure()
                    .filter(|_| !self.turn.as_ref().is_some_and(|turn| turn.stopped));
                self.take_turn_text();
                if let Some(failure) = failure {
                    self.unanswered("escalate", Some(failure));
                }
                self.start_report();
            }
            Phase::Failed(_) | Phase::Done => {}
            _ => {}
        }
        actions
    }

    /// Take out the workers that ended. One the model's API cut off before it could
    /// look at its page gets another worker, and the pool then runs narrower.
    fn reap_pool(&mut self) {
        let mut keep = Vec::new();
        for turn in std::mem::take(&mut self.pool) {
            if !turn.done {
                keep.push(turn);
                continue;
            }
            let label = turn.label.clone();
            let failed = turn.failed.clone();
            let again = turn
                .job
                .clone()
                .filter(|job| job.attempts + 1 < WORKER_TRIES && failed.is_some() && !turn.stopped);
            let named = label.as_deref().unwrap_or("scan");
            if let Some(error) = &failed {
                if turn.stopped {
                    // The scan's own time cap, or the user's stop: said, not counted.
                    self.log(LineKind::Error, error.clone(), label.clone());
                } else {
                    self.warnings += 1;
                    self.trace(format!("warning worker {named}: {error}"));
                    match &again {
                        Some(job) => {
                            self.slow_down(error);
                            self.log(
                                LineKind::Phase,
                                format!("Worker interrupted, restarting ({named})"),
                                label.clone(),
                            );
                            self.queue.push_back(Job {
                                attempts: job.attempts + 1,
                                ..job.clone()
                            });
                        }
                        None => self.log(LineKind::Error, error.clone(), label.clone()),
                    }
                }
            }
            self.findings += turn.outcome.finding_adds;
            if let Some(url) = &turn.url {
                self.trace(format!(
                    "worker done {named} findings={}{}",
                    turn.outcome.finding_adds,
                    if turn.failed.is_some() { " failed" } else { "" }
                ));
                // A page that gets another worker is back to waiting for one.
                let status = if failed.is_none() {
                    TabStatus::Done
                } else if again.is_some() {
                    TabStatus::Opening
                } else {
                    TabStatus::Failed
                };
                self.mark_tile(url, status, turn.outcome.finding_adds);
            }
        }
        self.pool = keep;
    }

    /// After the model's API cut a worker off: a moment of quiet, and fewer workers
    /// at once when it said why.
    fn slow_down(&mut self, error: &str) {
        self.pause_until = Some(Instant::now() + API_BACKOFF);
        if is_rate_limited(error) {
            self.parallel = (self.parallel / 2).max(MIN_PARALLEL);
        }
    }

    /// Keep the pool at its size, once the pause after an API refusal is over.
    fn pump_pool(&mut self, spawn: &mut Spawner, captured: &[CapturedRequest]) {
        self.reap_pool();
        if self.pause_until.is_some_and(|until| Instant::now() < until) {
            return;
        }
        while self.pool.len() < self.parallel {
            // A page worker starts once the app opened its tab, so it can be told the index.
            let ready =
                |job: &Job| self.phase != Phase::Workers || self.tab_of.contains_key(&job.url);
            let Some(at) = self.queue.iter().position(ready) else {
                break;
            };
            let Some(job) = self.queue.remove(at) else {
                break;
            };
            let url = &job.url;
            let tab = self.tab_of.get(url).copied();
            let limit = Some(if self.phase == Phase::ProbeWorkers {
                PROBE_DEADLINE
            } else {
                WORKER_DEADLINE
            });
            let (prompt, label) = if self.phase == Phase::ProbeWorkers {
                let (method, rest) = url.split_once(' ').unwrap_or(("GET", url.as_str()));
                // After the machine ran its probes, the model is asked for what is left.
                let checklist = if self.intensity == "full" {
                    match self.probe_fired.get(url) {
                        Some(fired) => checklist_keeping(method, rest, |check| {
                            !MACHINE_CHECKS.contains(&check.id) || fired.contains(&check.id)
                        }),
                        None => checklist_for(method, rest),
                    }
                } else {
                    String::new()
                };
                let tail = if checklist.is_empty() {
                    String::new()
                } else {
                    format!("{checklist}\n")
                };
                (
                    format!(
                        "{PROBE_PROMPT}\n\n{}\n대상: {url}\n{}\n{}{tail}",
                        level_line(&self.intensity, self.aggressive),
                        capture_note(method, rest, captured),
                        self.probe_notes
                            .get(url)
                            .map_or(String::new(), |note| format!("{note}\n")),
                    ),
                    Some(method.to_owned()),
                )
            } else {
                (
                    worker_prompt(tab, url, self.aggressive),
                    Some(short_tag(url)),
                )
            };
            let owned_tab = if self.phase == Phase::ProbeWorkers {
                None
            } else {
                Some(url.clone())
            };
            let prompt = self.with_cards(prompt);
            match Turn::spawn_into(
                &mut self.pool,
                spawn,
                &prompt,
                label.clone(),
                owned_tab.clone(),
                Some(job),
                limit,
            ) {
                Ok(()) => {
                    self.trace(format!(
                        "worker start {}",
                        label.as_deref().unwrap_or("scan")
                    ));
                    if let Some(url) = &owned_tab {
                        self.mark_tile(url, TabStatus::Inspecting, 0);
                    }
                }
                Err(error) => {
                    eprintln!("[scan] worker spawn failed: {error}");
                    self.log(LineKind::Error, error, label);
                    if let Some(url) = &owned_tab {
                        self.mark_tile(url, TabStatus::Failed, 0);
                    }
                }
            }
        }
    }

    /// Update one tile of the tab grid (no-op for unknown URLs).
    fn mark_tile(&mut self, url: &str, status: TabStatus, findings: u32) {
        if let Some(tile) = self.tabs.iter_mut().find(|tile| tile.url == url) {
            tile.status = status;
            if status == TabStatus::Done {
                tile.findings = findings;
            }
        }
    }

    fn start_discovery(&mut self, spawn: &mut Spawner) {
        let site = scope_key(&self.target).unwrap_or_default();
        let scope_host = url::Url::parse(&self.target)
            .map(|parsed| parsed.host_str().unwrap_or_default().to_owned())
            .unwrap_or_else(|_| self.target.clone());
        self.log(LineKind::Phase, format!("Discovery phase: {site}"), None);
        self.trace("phase discovery");
        self.start_turn(
            spawn,
            &discovery_prompt(&self.target, &scope_host, self.pages),
            Some(DISCOVERY_DEADLINE),
        );
        self.phase = Phase::Discovery;
    }

    /// The target's origin (scheme://host[:port]).
    fn origin(&self) -> String {
        url::Url::parse(&self.target)
            .map(|parsed| parsed.origin().ascii_serialization())
            .unwrap_or_else(|_| self.target.clone())
    }

    fn enter_workers(
        &mut self,
        spawn: &mut Spawner,
        captured: &[CapturedRequest],
        actions: &mut Vec<ScanAction>,
    ) {
        for url in self.links.clone() {
            actions.push(ScanAction::OpenTab(url.clone()));
            self.opened.push(url.clone());
            self.tabs.push(ScanTab {
                url,
                status: TabStatus::Opening,
                findings: 0,
            });
        }
        self.queue = self.links.clone().into_iter().map(Job::new).collect();
        self.log(
            LineKind::Phase,
            format!("Inspecting {} tab(s) in parallel", self.queue.len()),
            None,
        );
        self.trace("phase workers");
        // Workers can start before the tabs attach; their first browser_tabs
        // call just won't see them yet — they retry by listing again.
        self.phase = Phase::Workers;
        self.pump_pool(spawn, captured);
    }

    /// Enter the report phase: the next pump asks the app for the report.
    /// Read the endpoints to probe from what the tabs called. No session for it: the
    /// store already holds every call, and the session that listed them took minutes.
    fn enter_probes(
        &mut self,
        spawn: &mut Spawner,
        captured: &[CapturedRequest],
        actions: &mut Vec<ScanAction>,
    ) {
        let site = scope_key(&self.target).unwrap_or_default();
        let mut endpoints = api_endpoints(captured, &site, PROBE_CAP);
        endpoints = merge_query_endpoints(endpoints, &self.links, PROBE_CAP);
        if endpoints.is_empty() {
            self.unanswered(
                "collect",
                Some("no API call of the site was captured".to_owned()),
            );
        }
        self.log(
            LineKind::Phase,
            format!("{} active probe target(s)", endpoints.len()),
            None,
        );
        self.trace("phase collect");
        // Where a probe is really sent (a disposable target), the machine runs the
        // probes that are only a tool call. A model session then goes to an endpoint
        // where one fired: on 2026-11-30 sixteen sessions of four minutes each
        // added two findings, and the scan did not end inside thirty minutes.
        if self.aggressive && self.intensity == "full" {
            let mut all = Vec::new();
            self.probe_plan = endpoints
                .iter()
                .map(|endpoint| {
                    let (probes, judged) = probe_plan(endpoint, captured);
                    let from = all.len();
                    all.extend(probes);
                    ProbePlan {
                        endpoint: endpoint.clone(),
                        indices: (from..all.len()).collect(),
                        judged,
                    }
                })
                .collect();
            self.probe_checks = all.iter().map(|probe| probe.check).collect();
            self.phase = Phase::Probing;
            self.sweep_pending = true;
            self.trace(format!("probes to run: {}", all.len()));
            actions.push(ScanAction::RunProbes(all));
            return;
        }
        self.queue = endpoints.into_iter().map(Job::new).collect();
        self.start_probe_workers(spawn);
    }

    /// Start the endpoint probes that are queued, and the hidden-path sweep.
    fn start_probe_workers(&mut self, spawn: &mut Spawner) {
        self.phase = Phase::ProbeWorkers;
        self.trace("phase probe");
        self.start_path_sweep(spawn);
    }

    /// The hidden-path sweep, redteam only: one deterministic worker.
    fn start_path_sweep(&mut self, spawn: &mut Spawner) {
        self.sweep_pending = false;
        if self.intensity == "full" {
            let origin = url::Url::parse(&self.target)
                .map(|parsed| parsed.origin().ascii_serialization())
                .unwrap_or_else(|_| self.target.clone());
            let site = scope_key(&self.target).unwrap_or_default();
            let prompt = self.with_cards(path_probe_prompt(&origin, &site));
            if let Err(error) = Turn::spawn_into(
                &mut self.pool,
                spawn,
                &prompt,
                Some("scan".into()),
                None,
                None,
                Some(PROBE_DEADLINE),
            ) {
                self.log(LineKind::Error, error, None);
            }
        }
    }

    fn start_report(&mut self) {
        self.log(LineKind::Phase, "Writing report", None);
        self.trace("phase report");
        self.phase = Phase::Report;
    }

    /// The app wrote the report ([`ScanAction::ExportReport`]): the scan ends with
    /// it, well or badly. Either way its tabs are the app's to close.
    pub fn set_report(&mut self, report: Result<String, String>) -> Vec<ScanAction> {
        match report {
            Ok(report) => {
                self.report = if self.tools_unavailable {
                    format!(
                        "> {}\n\n{report}",
                        Lang::detect().t("scan.report.toolsUnavailable")
                    )
                } else {
                    report
                };
                let warnings = if self.warnings > 0 {
                    format!(" ({} warning(s))", self.warnings)
                } else {
                    String::new()
                };
                self.log(
                    LineKind::Phase,
                    format!("Done: {} finding(s){warnings}", self.findings),
                    None,
                );
                self.trace(format!(
                    "done findings={} warnings={}",
                    self.findings, self.warnings
                ));
                self.phase = Phase::Done;
            }
            Err(error) => {
                self.log(LineKind::Error, error.clone(), None);
                self.trace(format!("failed {error}"));
                self.phase = Phase::Failed(error);
            }
        }
        vec![ScanAction::CloseScanTabs]
    }

    /// `limit` is how long the turn may run before the scan stops it, as it stops
    /// a worker; `None` for the phases that cannot be skipped.
    fn start_turn(&mut self, spawn: &mut Spawner, prompt: &str, limit: Option<Duration>) {
        let prompt = self.with_cards(prompt);
        match spawn(&prompt) {
            Ok(session) => {
                let mut turn = Turn {
                    session: Some(session),
                    label: None,
                    url: None,
                    outcome: TurnOutcome::default(),
                    failed: None,
                    done: false,
                    started: Instant::now(),
                    limit,
                    job: None,
                    stopped: false,
                };
                if let Some(session) = turn.session.as_mut() {
                    let _ = session.send(&prompt);
                }
                self.turn = Some(turn);
            }
            Err(error) => {
                eprintln!("[scan] turn spawn failed: {error}");
                self.log(LineKind::Error, error, None);
                self.phase = Phase::Failed("could not start a session".into());
                self.trace("failed could not start a session");
            }
        }
    }

    fn take_turn_text(&mut self) -> String {
        self.turn
            .take()
            .map(|turn| {
                self.findings += turn.outcome.finding_adds;
                turn.outcome.final_text
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_only_same_site_page_links_excluding_assets() {
        let site = scope_key("https://shop.example.test/a").unwrap();
        let text = r#"설명 ["https://shop.example.test/a","https://shop.example.test/b?x=1","https://other.test/c","https://shop.example.test/logo.png","https://shop.example.test/a"]"#;
        assert_eq!(
            parse_links(text, &site, 10),
            vec![
                "https://shop.example.test/a".to_owned(),
                "https://shop.example.test/b?x=1".to_owned()
            ]
        );
        assert_eq!(parse_links("배열 없음", &site, 10), Vec::<String>::new());
    }

    fn api_call(id: &str, method: &str, url: &str, status: Option<u16>) -> CapturedRequest {
        CapturedRequest {
            url: url.to_owned(),
            method: method.to_owned(),
            status,
            request_id: id.to_owned(),
            resource_type: "XHR".to_owned(),
            body: None,
            response_acao: None,
            authorization: None,
            has_cookie: false,
            content_type: None,
            request_content_type: None,
            cache_poison_relevant: false,
            response_proxy: false,
            initiator: None,
        }
    }

    #[test]
    fn api_endpoints_are_one_per_method_path_and_query_names() {
        let site = scope_key("https://shop.example.test/a").unwrap();
        let store = [
            api_call(
                "r1",
                "GET",
                "https://shop.example.test/api/orders?id=1",
                Some(403),
            ),
            api_call(
                "r2",
                "get",
                "https://shop.example.test/api/orders?id=2",
                Some(200),
            ),
            api_call(
                "r3",
                "GET",
                "https://shop.example.test/api/orders",
                Some(200),
            ),
            api_call(
                "r4",
                "POST",
                "https://shop.example.test/api/orders",
                Some(201),
            ),
            api_call(
                "r5",
                "GET",
                "https://shop.example.test/api/orders?page=2",
                Some(200),
            ),
        ];
        // Three of one path are three endpoints; the successful capture stands for them.
        assert_eq!(
            api_endpoints(&store, &site, 30),
            [
                "GET https://shop.example.test/api/orders?id=2",
                "GET https://shop.example.test/api/orders",
                "POST https://shop.example.test/api/orders",
                "GET https://shop.example.test/api/orders?page=2",
            ]
        );
        assert_eq!(api_endpoints(&store, &site, 2).len(), 2);
    }

    #[test]
    fn api_endpoints_leave_out_static_files_and_other_sites() {
        let site = scope_key("https://shop.example.test/a").unwrap();
        let mut image = api_call(
            "r1",
            "GET",
            "https://shop.example.test/img/7.jpg?v=7",
            Some(200),
        );
        image.resource_type = "Image".to_owned();
        let mut page = api_call("r2", "GET", "https://shop.example.test/cart", Some(200));
        page.resource_type = "Document".to_owned();
        let mut search = api_call(
            "r3",
            "GET",
            "https://shop.example.test/search?q=x",
            Some(200),
        );
        search.resource_type = "Document".to_owned();
        let other = api_call("r4", "GET", "https://other.test/api/x", Some(200));
        // A page load is probed only when it carries something to test.
        assert_eq!(
            api_endpoints(&[image, page, search, other], &site, 30),
            ["GET https://shop.example.test/search?q=x"]
        );
    }

    #[test]
    fn api_endpoints_treat_a_cache_buster_as_no_parameter() {
        let site = scope_key("https://shop.example.test/a").unwrap();
        let store = [
            api_call(
                "r1",
                "GET",
                "https://shop.example.test/api/poll?t=1796",
                Some(200),
            ),
            api_call(
                "r2",
                "GET",
                "https://shop.example.test/api/poll?t=1800",
                Some(200),
            ),
            api_call(
                "r3",
                "GET",
                "https://shop.example.test/api/items?page=2&v=9#top",
                Some(200),
            ),
        ];
        assert_eq!(
            api_endpoints(&store, &site, 30),
            [
                "GET https://shop.example.test/api/poll",
                "GET https://shop.example.test/api/items?page=2#top",
            ]
        );
    }

    #[test]
    fn machine_probes_cover_auth_and_each_parameter_once() {
        let get = probes_for(
            "GET http://a.test/api/items?sort=asc&q=x&cb=now",
            "GET",
            "http://a.test/api/items?sort=asc&q=x&cb=now",
            "r1",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        // No body, so nothing to inject a template into; a cache-busting name is no parameter.
        assert_eq!(
            get.iter().map(|probe| probe.tool).collect::<Vec<_>>(),
            [
                "noauth_probe",
                "payload_probe",
                "crlf_test",
                "sqli_probe",
                "nosqli_probe",
                "cmd_probe",
                "payload_probe",
                "crlf_test",
                "sqli_probe",
                "nosqli_probe",
                "cmd_probe",
            ]
        );
        assert_eq!(get[7].args, json!({ "requestId": "r1", "param": "q" }));
        assert_eq!((get[7].check, get[7].severity), ("crlf", "medium"));
        // A write with a JSON body: its keys are parameters, and templates go in a body.
        let post = probes_for(
            "POST http://a.test/api/login",
            "POST",
            "http://a.test/api/login",
            "r2",
            Some(r#"{"username":"a","password":"b"}"#),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert_eq!(
            post.iter().map(|probe| probe.check).collect::<Vec<_>>(),
            [
                "broken_auth",
                // an auth endpoint (login): the host-header probe runs too.
                "host_header",
                "xss",
                "crlf",
                "ssti",
                "sqli",
                "nosqli",
                "cmdi",
                "xss",
                "crlf",
                "ssti",
                "sqli",
                "nosqli",
                "cmdi",
            ]
        );
        // A form body and a path with an id.
        let form = probes_for(
            "PUT http://a.test/api/order/7",
            "PUT",
            "http://a.test/api/order/7",
            "r3",
            Some("note=hi&status=open"),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(form.iter().any(|probe| probe.tool == "idor_probe"));
        assert_eq!(form[3].args, json!({ "requestId": "r3", "param": "note" }));
    }

    #[test]
    fn body_parameters_come_from_a_json_object_or_a_form_and_nothing_else() {
        assert_eq!(
            body_params(r#"{"username":"a","password":"b"}"#),
            ["username", "password"]
        );
        assert_eq!(body_params("note=hi&status=open"), ["note", "status"]);
        // No value yet, a bracketed name and an encoded one are still fields.
        assert_eq!(
            body_params("token=&filter[name]=x&user%20name=y"),
            ["token", "filter[name]", "user%20name"]
        );
        // A multipart part is no slot a probe can mark: six probes of a file
        // part either refused or appended their payload past the last boundary.
        assert!(body_params(
            "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nx\r\n--b--"
        )
        .is_empty());
        // Bodies that are not a form: six probes of an XML body each sent their
        // payloads into the declaration.
        assert!(body_params("<?xml version=\"1.0\"?><root><note>hello</note></root>").is_empty());
        assert!(body_params("[{\"a\":1}]").is_empty());
        assert!(body_params("hello world").is_empty());
    }

    #[test]
    fn cors_probe_attaches_only_when_the_response_carried_cors_headers() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);

        // The captured response returned an Access-Control-Allow-Origin header.
        let with_cors = probes_for(
            "GET http://a.test/api/me",
            "GET",
            "http://a.test/api/me",
            "r1",
            None,
            true,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(has("cors_probe", &with_cors));

        // The same endpoint with no CORS grant in the capture: no cors_probe, and
        // the needs_model_probe invariant holds because cors is a machine check.
        let no_cors = probes_for(
            "GET http://a.test/api/me",
            "GET",
            "http://a.test/api/me",
            "r2",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!has("cors_probe", &no_cors));
        assert!(!needs_model_probe("GET", "http://a.test/api/me"));
    }

    #[test]
    fn jwt_probe_attaches_only_when_a_token_is_present() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig";
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);

        // A Bearer header carries the JWT the URL and body cannot show.
        let bearer = probes_for(
            "GET http://a.test/api/orders?id=1",
            "GET",
            "http://a.test/api/orders?id=1",
            "r1",
            None,
            false,
            Some(&format!("Bearer {jwt}")),
            false,
            false,
            false,
            false,
            false,
        );
        assert!(has("jwt_probe", &bearer));
        // A token in the URL (an access_token query) is caught too.
        let in_url = probes_for(
            &format!("GET http://a.test/cb?access_token={jwt}"),
            "GET",
            &format!("http://a.test/cb?access_token={jwt}"),
            "r2",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(has("jwt_probe", &in_url));
        // A token in the body is caught.
        let in_body = probes_for(
            "POST http://a.test/api/session",
            "POST",
            "http://a.test/api/session",
            "r3",
            Some(&format!("{{\"token\":\"{jwt}\"}}")),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(has("jwt_probe", &in_body));

        // No token anywhere: no jwt_probe, and the invariant at the needs_model_probe
        // test holds because jwt is a machine check.
        let none = probes_for(
            "GET http://a.test/api/orders?id=1",
            "GET",
            "http://a.test/api/orders?id=1",
            "r4",
            None,
            false,
            Some("Basic dXNlcjpwYXNz"),
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!has("jwt_probe", &none));
        assert!(!needs_model_probe("GET", "http://a.test/api/orders?id=1"));
    }

    #[test]
    fn graphql_probe_attaches_only_to_graphql_endpoints() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);
        // A GraphQL endpoint: graphql_probe attaches.
        let gql = probes_for(
            "POST http://a.test/graphql",
            "POST",
            "http://a.test/graphql",
            "r1",
            Some(r#"{"query":"{ me { id } }"}"#),
            false,
            None,
            rever_tools_probe::is_graphql_endpoint(
                "http://a.test/graphql",
                Some(r#"{"query":"{ me { id } }"}"#),
            ),
            false,
            false,
            false,
            false,
        );
        assert!(has("graphql_probe", &gql));
        // A plain REST endpoint with the same shape: no graphql_probe, and the
        // needs_model_probe invariant holds because graphql is a machine check.
        let rest = probes_for(
            "POST http://a.test/api/login",
            "POST",
            "http://a.test/api/login",
            "r2",
            Some(r#"{"username":"a","password":"b"}"#),
            false,
            None,
            rever_tools_probe::is_graphql_endpoint(
                "http://a.test/api/login",
                Some(r#"{"username":"a","password":"b"}"#),
            ),
            false,
            false,
            false,
            false,
        );
        assert!(!has("graphql_probe", &rest));
        // graphql is not in checks_for and is a machine check, so a bare GraphQL
        // GET (only broken_auth applies) still needs no model probe.
        assert!(!needs_model_probe("GET", "http://a.test/graphql"));
    }

    #[test]
    fn oauth_probe_attaches_only_to_an_oauth_endpoint() {
        let authorize = "http://a.test/oauth/authorize?response_type=code&client_id=a&redirect_uri=http://app/cb";
        let probes = probes_for(
            authorize, "GET", authorize, "r1", None, false, None, false, false, false, false, false,
        );
        assert!(
            probes
                .iter()
                .any(|probe| probe.tool == "oauth_probe" && probe.check == "oauth"),
            "oauth_probe must attach to an /authorize request"
        );
        assert!(checks_for("GET", authorize).iter().any(|c| c.id == "oauth"));
        // A token exchange whose body carries the OAuth parameters also attaches.
        let token = "http://a.test/oauth/token";
        assert!(
            probes_for(
                token,
                "POST",
                token,
                "r2",
                Some("grant_type=authorization_code&client_id=a"),
                false,
                None,
                false,
                false,
                false,
                false,
                false,
            )
            .iter()
            .any(|probe| probe.tool == "oauth_probe")
        );
        // A plain endpoint does not, keeping the narrow-matcher invariants green.
        let plain = "http://a.test/api/items?q=1";
        assert!(
            probes_for(
                plain, "GET", plain, "r3", None, false, None, false, false, false, false, false
            )
            .iter()
            .all(|probe| probe.tool != "oauth_probe")
        );
        assert!(checks_for("GET", plain).iter().all(|c| c.id != "oauth"));
        // oauth is a machine check, so it never forces a model probe on its own.
        assert!(!needs_model_probe("GET", "http://a.test/api/orders?id=1"));
    }

    #[test]
    fn race_probe_attaches_only_to_single_use_state_changing_endpoints() {
        // A single-use state-changing action gets race_probe once, with the
        // "race" check at high severity.
        let redeem = probes_for(
            "POST http://a.test/api/coupon/redeem",
            "POST",
            "http://a.test/api/coupon/redeem",
            "r1",
            Some(r#"{"code":"SAVE10"}"#),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        let race: Vec<_> = redeem
            .iter()
            .filter(|probe| probe.tool == "race_probe")
            .collect();
        assert_eq!(race.len(), 1);
        assert_eq!((race[0].check, race[0].severity), ("race", "high"));
        assert_eq!(race[0].args, json!({ "requestId": "r1" }));
        // Body-only signal (generic path) still attaches in probes_for.
        let transfer = probes_for(
            "POST http://a.test/api/do",
            "POST",
            "http://a.test/api/do",
            "r2",
            Some(r#"{"action":"withdraw","amount":5}"#),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(transfer.iter().any(|probe| probe.tool == "race_probe"));
        // A plain POST and a GET on a sensitive path do NOT get race_probe.
        let login = probes_for(
            "POST http://a.test/api/login",
            "POST",
            "http://a.test/api/login",
            "r3",
            Some(r#"{"user":"a"}"#),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!login.iter().any(|probe| probe.tool == "race_probe"));
        let get = probes_for(
            "GET http://a.test/api/coupon/redeem?code=x",
            "GET",
            "http://a.test/api/coupon/redeem?code=x",
            "r4",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!get.iter().any(|probe| probe.tool == "race_probe"));
        // The checklist lists the race check for a sensitive path, and race is a
        // machine check, so it never forces a model probe on its own.
        assert!(checklist_for("POST", "http://a.test/api/wallet/transfer").contains("race"));
        assert!(MACHINE_CHECKS.contains(&"race"));
    }

    #[test]
    fn open_redirect_probe_attaches_only_to_redirect_params() {
        // A redirect-like query parameter gets the probe; a plain one does not.
        let probes = probes_for(
            "GET http://a.test/login?next=/home&q=x",
            "GET",
            "http://a.test/login?next=/home&q=x",
            "r1",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        let open_redirect: Vec<&Value> = probes
            .iter()
            .filter(|probe| probe.tool == "open_redirect_probe")
            .map(|probe| &probe.args)
            .collect();
        assert_eq!(
            open_redirect,
            [&json!({ "requestId": "r1", "param": "next" })]
        );
        // A redirect-like field in a form body is covered too.
        let form = probes_for(
            "POST http://a.test/login",
            "POST",
            "http://a.test/login",
            "r2",
            Some("return=/a&user=bob"),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(form.iter().any(|probe| probe.tool == "open_redirect_probe"
            && probe.args == json!({ "requestId": "r2", "param": "return" })));
        // No redirect-like parameter: the probe is never attached.
        let none = probes_for(
            "GET http://a.test/items?q=1&id=2",
            "GET",
            "http://a.test/items?q=1&id=2",
            "r3",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(none.iter().all(|probe| probe.tool != "open_redirect_probe"));
    }

    #[test]
    fn open_redirect_is_a_machine_check_that_does_not_force_a_model_probe() {
        // The checklist lists it for a redirect parameter, with medium severity.
        let list = checklist_for("GET", "http://a.test/login?next=/home");
        assert!(list.contains("open_redirect"), "{list}");
        // It is machine-run: a redirect parameter that is not also a broader
        // url-like one (so no model-only ssrf) needs no model probe.
        assert!(MACHINE_CHECKS.contains(&"open_redirect"));
        assert!(!needs_model_probe("GET", "http://a.test/go?u=/home"));
    }

    #[test]
    fn ssrf_probe_attaches_only_to_url_bearing_params_with_url_values() {
        // A url-bearing query param whose value is a server-fetched URL gets it.
        let probes = probes_for(
            "GET http://a.test/f?url=http://169.254.169.254/&q=x",
            "GET",
            "http://a.test/f?url=http://169.254.169.254/&q=x",
            "r1",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        let ssrf: Vec<&Value> = probes
            .iter()
            .filter(|probe| probe.tool == "ssrf_probe")
            .map(|probe| &probe.args)
            .collect();
        assert_eq!(ssrf, [&json!({ "requestId": "r1", "param": "url" })]);

        // A url-bearing name with a relative value (open-redirect territory, not a
        // server-fetched URL) is NOT attached.
        let relative = probes_for(
            "GET http://a.test/f?dest=/home",
            "GET",
            "http://a.test/f?dest=/home",
            "r2",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(relative.iter().all(|probe| probe.tool != "ssrf_probe"));

        // A url-bearing field in a form body with a URL value is covered too.
        let form = probes_for(
            "POST http://a.test/f",
            "POST",
            "http://a.test/f",
            "r3",
            Some("webhook=https://10.0.0.1/hook&name=bob"),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(form.iter().any(|probe| probe.tool == "ssrf_probe"
            && probe.args == json!({ "requestId": "r3", "param": "webhook" })));

        // A plain endpoint with no url-bearing param: never attached.
        let none = probes_for(
            "GET http://a.test/items?q=1&id=2",
            "GET",
            "http://a.test/items?q=1&id=2",
            "r4",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(none.iter().all(|probe| probe.tool != "ssrf_probe"));
    }

    #[test]
    fn ssrf_is_a_machine_check_listed_for_a_url_bearing_param() {
        let list = checklist_for("GET", "http://a.test/f?url=http://x/");
        assert!(list.contains("ssrf"), "{list}");
        assert!(MACHINE_CHECKS.contains(&"ssrf"));
        // Machine-run: a url-bearing param alone no longer forces a model probe.
        assert!(!needs_model_probe("GET", "http://a.test/f?url=http://x/"));
    }

    #[test]
    fn host_header_attaches_only_to_auth_reset_endpoints() {
        // Attaches to login / reset / forgot / password / account / verify paths.
        for url in [
            "http://a.test/api/login",
            "http://a.test/auth/password/reset",
            "http://a.test/forgot-password",
            "http://a.test/account/verify?token=1",
        ] {
            assert!(is_auth_endpoint(url), "{url}");
            assert!(
                checks_for("POST", url)
                    .iter()
                    .any(|c| c.id == "host_header"),
                "{url}"
            );
            assert!(
                probes_for(
                    &format!("POST {url}"),
                    "POST",
                    url,
                    "r1",
                    None,
                    false,
                    None,
                    false,
                    false,
                    false,
                    false,
                    false
                )
                .iter()
                .any(|p| p.tool == "host_header_probe"),
                "{url}"
            );
        }
        // Not on an unrelated endpoint.
        let url = "http://a.test/api/orders?id=1";
        assert!(!is_auth_endpoint(url));
        assert!(!checks_for("GET", url).iter().any(|c| c.id == "host_header"));
        assert!(
            !probes_for(
                &format!("GET {url}"),
                "GET",
                url,
                "r1",
                None,
                false,
                None,
                false,
                false,
                false,
                false,
                false
            )
            .iter()
            .any(|p| p.tool == "host_header_probe")
        );
        // host_header is a machine check, so attaching it does not force a model
        // probe: an auth GET with no judged check stays machine-only.
        assert!(MACHINE_CHECKS.contains(&"host_header"));
        assert!(!needs_model_probe(
            "GET",
            "http://a.test/account/verify?id=1"
        ));
    }

    #[test]
    fn csrf_probe_attaches_only_to_cookie_bearing_state_changing_form_requests() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);

        // A state-changing form POST that carries cookies: csrf_probe attaches.
        let form = probes_for(
            "POST http://a.test/account/update",
            "POST",
            "http://a.test/account/update",
            "r1",
            Some("name=bob&email=b@x.test"),
            false,
            None,
            false,
            true,
            false,
            false,
            false,
        );
        assert!(has("csrf_probe", &form));

        // The same request with no CSRF signal (cookie-less, or a JSON API):
        // csrf_probe does not attach, and the needs_model_probe invariant holds
        // because csrf is a machine check.
        let plain = probes_for(
            "POST http://a.test/account/update",
            "POST",
            "http://a.test/account/update",
            "r2",
            Some("name=bob"),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!has("csrf_probe", &plain));

        // csrf is a machine check, so attaching it never forces a model probe.
        assert!(MACHINE_CHECKS.contains(&"csrf"));
    }

    #[test]
    fn csrf_candidate_matcher_excludes_reads_cookieless_and_json_apis() {
        // The classic shape: a cookie-bearing form POST.
        assert!(rever_tools_probe::is_csrf_candidate(
            "POST",
            Some("application/x-www-form-urlencoded"),
            true
        ));
        // A JSON API is CSRF-resistant (custom content type → preflight).
        assert!(!rever_tools_probe::is_csrf_candidate(
            "POST",
            Some("application/json"),
            true
        ));
        // No cookie: nothing to ride.
        assert!(!rever_tools_probe::is_csrf_candidate(
            "POST",
            Some("application/x-www-form-urlencoded"),
            false
        ));
        // A read is never a candidate.
        assert!(!rever_tools_probe::is_csrf_candidate(
            "GET",
            Some("application/x-www-form-urlencoded"),
            true
        ));
    }

    #[test]
    fn file_upload_attaches_only_to_multipart_uploads_with_a_file_part() {
        let url = "http://a.test/api/avatar";
        let boundary = "----b";
        let upload = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nbytes\r\n--{boundary}--\r\n"
        );
        // A multipart POST that carries a file part attaches the probe.
        assert!(
            probes_for(
                &format!("POST {url}"),
                "POST",
                url,
                "r1",
                Some(&upload),
                false,
                None,
                false,
                false,
                false,
                false,
                false
            )
            .iter()
            .any(|p| p.tool == "file_upload_probe")
        );
        // A urlencoded form POST (no multipart, no file part) does not attach.
        assert!(
            !probes_for(
                &format!("POST {url}"),
                "POST",
                url,
                "r2",
                Some("name=a&avatar=b"),
                false,
                None,
                false,
                false,
                false,
                false,
                false
            )
            .iter()
            .any(|p| p.tool == "file_upload_probe")
        );
        // A GET with no body never attaches.
        assert!(
            !probes_for(
                &format!("GET {url}"),
                "GET",
                url,
                "r3",
                None,
                false,
                None,
                false,
                false,
                false,
                false,
                false
            )
            .iter()
            .any(|p| p.tool == "file_upload_probe")
        );
        // file_upload is a machine check and is not in checks_for (which has no
        // body), so attaching it does not change needs_model_probe.
        assert!(MACHINE_CHECKS.contains(&"file_upload"));
        assert!(!needs_model_probe("GET", "http://a.test/api/orders?id=1"));
    }

    #[test]
    fn cache_poison_attaches_only_to_cacheable_get_endpoints() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);

        // A cacheable GET (cache_relevant from the captured response): attaches.
        let cacheable = probes_for(
            "GET http://a.test/api/item",
            "GET",
            "http://a.test/api/item",
            "r1",
            None,
            false,
            None,
            false,
            false,
            true,
            false,
            false,
        );
        assert!(has("cache_poison_probe", &cacheable));

        // The same GET with no cache signal: no cache_poison_probe.
        let plain = probes_for(
            "GET http://a.test/api/item",
            "GET",
            "http://a.test/api/item",
            "r2",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!has("cache_poison_probe", &plain));

        // A non-GET method never attaches, even when the capture looked cacheable.
        let post = probes_for(
            "POST http://a.test/api/item",
            "POST",
            "http://a.test/api/item",
            "r3",
            None,
            false,
            None,
            false,
            false,
            true,
            false,
            false,
        );
        assert!(!has("cache_poison_probe", &post));

        // cache_poison is a machine check and is not in checks_for, so attaching it
        // never forces a model probe: the needs_model_probe invariant holds.
        assert!(MACHINE_CHECKS.contains(&"cache_poison"));
        assert!(!needs_model_probe("GET", "http://a.test/api/item"));
    }

    #[test]
    fn xxe_probe_attaches_only_to_xml_accepting_endpoints() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);

        // An XML Content-Type marks the endpoint as XML-accepting.
        let ct = rever_tools_probe::is_xml_endpoint(Some("application/xml"), Some("<a/>"));
        let xml = probes_for(
            "POST http://a.test/api/import",
            "POST",
            "http://a.test/api/import",
            "r1",
            Some("<a/>"),
            false,
            None,
            false,
            false,
            false,
            ct,
            false,
        );
        assert!(has("xxe_probe", &xml));

        // A SOAP body with no Content-Type is caught by the body heuristic.
        let body = "<soap:Envelope xmlns:soap=\"...\"><soap:Body/></soap:Envelope>";
        let soap_relevant = rever_tools_probe::is_xml_endpoint(None, Some(body));
        let soap = probes_for(
            "POST http://a.test/api/soap",
            "POST",
            "http://a.test/api/soap",
            "r2",
            Some(body),
            false,
            None,
            false,
            false,
            false,
            soap_relevant,
            false,
        );
        assert!(has("xxe_probe", &soap));

        // A JSON endpoint of the same shape does not attach, and the
        // needs_model_probe invariant holds because xxe is a machine check.
        let json_body = r#"{"name":"a"}"#;
        let json_relevant =
            rever_tools_probe::is_xml_endpoint(Some("application/json"), Some(json_body));
        let not_xml = probes_for(
            "POST http://a.test/api/import",
            "POST",
            "http://a.test/api/import",
            "r3",
            Some(json_body),
            false,
            None,
            false,
            false,
            false,
            json_relevant,
            false,
        );
        assert!(!has("xxe_probe", &not_xml));
        // xxe is machine-run and, like cors / jwt / graphql, body-and-header
        // dependent: it lives only in probes_for, never in the checklist, so it
        // can never force a model probe on its own.
        assert!(MACHINE_CHECKS.contains(&"xxe"));
        assert!(
            !checks_for("POST", "http://a.test/api/import")
                .iter()
                .any(|c| c.id == "xxe")
        );
    }

    #[test]
    fn websocket_attaches_only_to_ws_handshakes_and_is_the_only_probe() {
        let ws = "wss://a.test/socket";
        // A WebSocket handshake gets websocket_probe, and only that.
        let probes = probes_for(
            &format!("GET {ws}"),
            "GET",
            ws,
            "r1",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert_eq!(probes.len(), 1, "only websocket_probe on a WS handshake");
        assert_eq!(probes[0].tool, "websocket_probe");
        assert!(checks_for("GET", ws).iter().any(|c| c.id == "websocket"));
        // Not on a plain HTTP endpoint, which never gets a websocket check.
        let http = "https://a.test/socket";
        assert!(
            !probes_for(
                &format!("GET {http}"),
                "GET",
                http,
                "r1",
                None,
                false,
                None,
                false,
                false,
                false,
                false,
                false
            )
            .iter()
            .any(|p| p.tool == "websocket_probe")
        );
        assert!(!checks_for("GET", http).iter().any(|c| c.id == "websocket"));
        // websocket is a machine check, so a WS handshake needs no model probe.
        assert!(MACHINE_CHECKS.contains(&"websocket"));
        assert!(!needs_model_probe("GET", ws));
    }

    #[test]
    fn api_endpoints_include_a_websocket_handshake() {
        let site = scope_key("https://shop.example.test/a").unwrap();
        let mut ws = api_call("r1", "GET", "wss://shop.example.test/socket", Some(101));
        ws.resource_type = "WebSocket".to_owned();
        assert_eq!(
            api_endpoints(&[ws], &site, 30),
            ["GET wss://shop.example.test/socket"]
        );
    }

    #[test]
    fn ws_candidates_extracts_dedupes_and_respects_the_loopback_fence() {
        let target = "http://127.0.0.1:8099/app";
        let html = r#"<script>var s=new WebSocket("ws://127.0.0.1:8099/ws");
            connect("wss://127.0.0.1:8099/live");</script>
            <a href="ws://evil.example.com/ws">x</a>"#;
        // One captured ws handshake, plus a duplicate of the default, plus noise.
        let captured = ["http://127.0.0.1:8099/api", "ws://127.0.0.1:8099/ws"];
        let got = ws_candidates(target, html, &captured, 8);
        // Default first, then the page's own, the external host dropped, no dupes.
        assert_eq!(
            got,
            [
                "ws://127.0.0.1:8099/ws".to_owned(),
                "wss://127.0.0.1:8099/live".to_owned(),
            ]
        );
    }

    #[test]
    fn ws_candidates_is_empty_for_a_non_loopback_target() {
        // Even with a loopback ws:// in the page, an external target opens nothing.
        let html = r#"new WebSocket("ws://127.0.0.1:8099/ws")"#;
        assert!(ws_candidates("https://example.com/", html, &[], 8).is_empty());
    }

    #[test]
    fn ws_candidates_respects_the_cap() {
        let html = r#"a ws://localhost/one b ws://localhost/two c ws://localhost/three"#;
        // Cap counts the same-origin default too.
        assert_eq!(ws_candidates("http://localhost/", html, &[], 2).len(), 2);
    }

    #[test]
    fn http_smuggling_attaches_only_behind_a_proxy_chain() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);
        // A proxy-fronted endpoint (offline signals present) gets the probe once,
        // with the "http_smuggling" check at critical severity.
        let fronted = probes_for(
            "GET http://a.test/api/items",
            "GET",
            "http://a.test/api/items",
            "r1",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            true,
        );
        let smuggling: Vec<_> = fronted
            .iter()
            .filter(|probe| probe.tool == "http_smuggling_probe")
            .collect();
        assert_eq!(smuggling.len(), 1);
        assert_eq!(
            (smuggling[0].check, smuggling[0].severity),
            ("http_smuggling", "critical")
        );
        // The same endpoint with no proxy signal in the capture: no probe, and
        // the needs_model_probe invariant holds because http_smuggling is a
        // machine check that is not in checks_for.
        let plain = probes_for(
            "GET http://a.test/api/items",
            "GET",
            "http://a.test/api/items",
            "r2",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!has("http_smuggling_probe", &plain));
        assert!(MACHINE_CHECKS.contains(&"http_smuggling"));
        assert!(!needs_model_probe("GET", "http://a.test/api/items"));
    }

    #[test]
    fn a_probe_result_fires_only_on_a_true_in_its_json() {
        assert_eq!(
            probe_fired(r#"{"sqli": true, "contexts": ["error"]}"#),
            Some(true)
        );
        assert_eq!(
            probe_fired(r#"{"sqli": false, "contexts": []}"#),
            Some(false)
        );
        assert_eq!(
            probe_fired(r#"{"brokenAuth": true, "note": "x"}"#),
            Some(true)
        );
        assert_eq!(probe_fired("revb: no owner credential available"), None);
    }

    #[test]
    fn a_race_burst_that_ran_is_not_a_firing_unless_a_race_was_found() {
        // race_probe reports `fired: true` for "the burst was sent" next to its
        // own `vulnerable` verdict. A run that found no race must not persist as
        // a firing.
        let no_race = r#"{"vulnerable": false, "fired": true, "successes": 1, "rejects": 14}"#;
        assert_eq!(probe_fired(no_race), Some(false));
        let race = r#"{"vulnerable": true, "fired": true, "successes": 2, "rejects": 13}"#;
        assert_eq!(probe_fired(race), Some(true));
    }

    #[test]
    fn an_endpoint_where_a_probe_fired_gets_a_model_probe_and_the_others_none() {
        let mut scan = ScanRun::new("http://a.test/", 4, "full");
        let plan = |endpoint: &str, indices: Vec<usize>| ProbePlan {
            endpoint: endpoint.to_owned(),
            indices,
            judged: false,
        };
        scan.probe_plan = vec![
            plan("GET http://a.test/a", vec![0, 1]),
            plan("GET http://a.test/b", vec![2, 3]),
        ];
        let outcomes = vec![
            Ok(r#"{"brokenAuth": false}"#.to_owned()),
            Ok(r#"{"sqli": true}"#.to_owned()),
            Err("revb: no owner credential".to_owned()),
            Ok(r#"{"brokenAuth": false, "note": "enforced"}"#.to_owned()),
        ];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(outcomes);
        assert_eq!(queued(&scan), [("GET http://a.test/a".to_owned(), 0)]);
        assert!(scan.probe_notes["GET http://a.test/a"].contains(r#"{"sqli": true}"#));
        assert_eq!(scan.phase, Phase::ProbeWorkers);
        // Outcomes that come late, after the scan moved on, change nothing.
        scan.phase = Phase::Done;
        let before = queued(&scan);
        scan.set_probe_outcomes(vec![Ok(r#"{"brokenAuth": true}"#.to_owned())]);
        assert_eq!(queued(&scan), before);
    }

    #[test]
    fn an_endpoint_with_a_judged_check_gets_a_model_probe_even_when_nothing_fired() {
        assert!(!needs_model_probe("GET", "http://a.test/api/orders?id=1"));
        // A file path and a stored write (any request with a body) are judged. A
        // URL-bearing param is no longer judged: ssrf_probe is a machine check now.
        assert!(needs_model_probe("POST", "http://a.test/api/login"));
        assert!(needs_model_probe(
            "GET",
            "http://a.test/download?file=manual.pdf"
        ));
        assert!(!needs_model_probe(
            "GET",
            "http://a.test/fetch?url=http://x.test"
        ));
        assert!(needs_model_probe("POST", "http://a.test/form?a=1&b=2"));

        let mut scan = ScanRun::new("http://a.test/", 4, "full");
        scan.probe_plan = vec![ProbePlan {
            endpoint: "GET http://a.test/download?file=manual.pdf".to_owned(),
            indices: vec![0, 1],
            judged: true,
        }];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![
            Ok(r#"{"brokenAuth": false}"#.to_owned()),
            Err("no tool named lfi_probe".to_owned()),
        ]);
        assert_eq!(
            queued(&scan),
            [("GET http://a.test/download?file=manual.pdf".to_owned(), 0)]
        );
        assert!(
            scan.probe_notes.is_empty(),
            "nothing fired, so there is nothing to tell"
        );
        assert_eq!(
            scan.probe_fired["GET http://a.test/download?file=manual.pdf"],
            Vec::<&str>::new()
        );
    }

    #[test]
    fn a_probe_candidate_row_is_recorded_as_a_candidate_finding() {
        // csrf_probe offline: no token on a cookie-bearing form POST but the
        // cross-site replay did not confirm. `vulnerable` is false and the row
        // is a candidate the probe says to record. csrf is a machine check so no
        // model would ever be asked for it: the scan has to record it itself.
        let result = r#"{
  "vulnerable": false,
  "verdict": "candidate",
  "findings": [
    {"tag": "csrf", "severity": "low", "status": "candidate", "title": "CSRF: state-changing POST with session cookies and no anti-CSRF token"}
  ],
  "findingsCount": 1
}"#;
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        let endpoint = "POST http://127.0.0.1:8099/account/update";
        scan.probe_plan = vec![ProbePlan {
            endpoint: endpoint.to_owned(),
            indices: vec![0],
            judged: false,
        }];
        scan.probe_checks = vec!["csrf"];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![Ok(result.to_owned())]);
        let [finding] = scan.pending_machine_findings.as_slice() else {
            panic!("{:?}", scan.pending_machine_findings);
        };
        assert_eq!(
            finding.title,
            "Machine probe candidate: csrf (POST /account/update)"
        );
        assert_eq!(finding.severity, "low");
        assert_eq!(finding.check, "csrf");
        // The endpoint still goes to a model probe and is told what the probe found.
        assert_eq!(queued(&scan), [(endpoint.to_owned(), 0)]);
        assert_eq!(scan.probe_fired[endpoint], ["csrf"]);
    }

    #[test]
    fn a_candidate_finding_is_handed_to_the_store_like_a_firing() {
        // cache_poison_probe: a cacheable response reflected the attacker marker
        // and the clean request did not serve it. The row is a candidate.
        let result = r#"{"vulnerable": false, "findingsCount": 1, "findings": [{"header": "X-Forwarded-Host", "severity": "medium", "status": "candidate", "note": "reflected"}]}"#;
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        scan.probe_plan = vec![ProbePlan {
            endpoint: "GET http://127.0.0.1:8099/page".to_owned(),
            indices: vec![0],
            judged: false,
        }];
        scan.probe_checks = vec!["cache_poison"];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![Ok(result.to_owned())]);
        let (_, mut spawn) = asking();
        let actions = scan.pump(&mut spawn, &[]);
        let [ScanAction::PersistFindings(items), ..] = actions.as_slice() else {
            panic!("{actions:?}");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].title,
            "Machine probe candidate: cache_poison (GET /page)"
        );
        assert_eq!(items[0].severity, "medium");
    }

    #[test]
    fn a_result_without_candidate_rows_and_without_a_firing_records_nothing() {
        // A probe that found nothing and one that only refused leave no machine
        // finding. So do rows of another shape (oauth's carry `confirmed` and
        // not `status`) and a candidate flag that sits outside `findings`.
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        scan.probe_plan = vec![ProbePlan {
            endpoint: "GET http://127.0.0.1:8099/orders".to_owned(),
            indices: vec![0, 1, 2],
            judged: false,
        }];
        scan.probe_checks = vec!["http_smuggling", "oauth", "csrf"];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![
            Ok(r#"{"vulnerable": false, "findingsCount": 0, "findings": [], "active": [{"technique": "CL.TE", "candidate": true}]}"#.to_owned()),
            Ok(r#"{"vulnerable": false, "findingsCount": 1, "findings": [{"issue": "x", "confirmed": false}]}"#.to_owned()),
            Err("no tool named csrf_probe".to_owned()),
        ]);
        assert!(scan.pending_machine_findings.is_empty());
        assert!(
            queued(&scan).is_empty(),
            "nothing to confirm so no model probe"
        );
    }

    #[test]
    fn a_candidate_is_a_candidate_row_of_a_probe_that_did_not_fire() {
        assert!(probe_candidate(
            r#"{"vulnerable": false, "findings": [{"status": "candidate"}]}"#
        ));
        assert!(!probe_candidate(
            r#"{"vulnerable": false, "findings": [{"status": "validated"}]}"#
        ));
        assert!(!probe_candidate(r#"{"vulnerable": false, "findings": []}"#));
        // A firing is handled as one and is never also a candidate.
        assert!(!probe_candidate(
            r#"{"vulnerable": true, "findings": [{"status": "candidate"}]}"#
        ));
        assert!(!probe_candidate("revb: no owner credential available"));
    }

    #[test]
    fn a_probe_is_confirmed_only_when_it_actively_proved_impact() {
        // csrf / ssrf / open_redirect fold an active send into a top-level verdict.
        assert!(probe_confirmed(
            r#"{"vulnerable": true, "verdict": "confirmed", "severity": "high"}"#
        ));
        assert!(probe_confirmed(
            r#"{"vulnerable": true, "verdict": "confirmed", "param": "url"}"#
        ));
        // noauth_probe / idor_probe prove over a raw socket (brokenAuth).
        assert!(probe_confirmed(
            r#"{"brokenAuth": true, "note": "Broken auth (API2) confirmed over a raw socket."}"#
        ));
        // Offline / weak signals stay candidate: a candidate verdict (production
        // capture-not-send), a firing with no confirmation, and vulnerable=false.
        assert!(!probe_confirmed(
            r#"{"vulnerable": false, "verdict": "candidate", "severity": "medium"}"#
        ));
        assert!(!probe_confirmed(r#"{"sqli": true, "contexts": ["error"]}"#));
        assert!(!probe_confirmed(
            r#"{"vulnerable": false, "findings": [{"status": "candidate"}]}"#
        ));
        assert!(!probe_confirmed("revb: no owner credential available"));
    }

    #[test]
    fn a_proven_probe_persists_confirmed_and_an_offline_one_stays_candidate() {
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 2, "full");
        scan.probe_plan = vec![
            ProbePlan {
                endpoint: "POST http://127.0.0.1:8099/account/update".to_owned(),
                indices: vec![0],
                judged: false,
            },
            ProbePlan {
                endpoint: "GET http://127.0.0.1:8099/page".to_owned(),
                indices: vec![1],
                judged: false,
            },
        ];
        scan.probe_checks = vec!["csrf", "cache_poison"];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![
            // csrf confirmed its cross-site replay: actively proved -> confirmed.
            Ok(r#"{"vulnerable": true, "verdict": "confirmed", "findings": [{"tag": "csrf", "severity": "high", "status": "validated"}]}"#.to_owned()),
            // cache_poison reported an offline candidate: stays candidate.
            Ok(r#"{"vulnerable": false, "findings": [{"severity": "medium", "status": "candidate"}]}"#.to_owned()),
        ]);
        let csrf = scan
            .pending_machine_findings
            .iter()
            .find(|f| f.check == "csrf")
            .expect("csrf finding");
        assert!(csrf.confirmed, "{csrf:?}");
        assert!(
            csrf.title.starts_with("Machine probe confirmed:"),
            "{csrf:?}"
        );
        let cache = scan
            .pending_machine_findings
            .iter()
            .find(|f| f.check == "cache_poison")
            .expect("cache_poison finding");
        assert!(!cache.confirmed, "{cache:?}");
    }

    #[test]
    fn the_attach_gates_read_a_capture_the_way_the_loopback_lab_shaped_it() {
        use rever_core::traffic::{Headers, RequestPatch, StoredRequest, TrafficStore};
        fn stored(
            method: &str,
            url: &str,
            request: &[(&str, &str)],
            response: &[(&str, &str)],
        ) -> StoredRequest {
            let headers = |pairs: &[(&str, &str)]| {
                pairs
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect::<Headers>()
            };
            let mut store = TrafficStore::default();
            store.upsert(
                RequestPatch {
                    request_id: "r1".to_owned(),
                    url: Some(url.to_owned()),
                    method: Some(method.to_owned()),
                    status: Some(200),
                    request_headers: Some(headers(request)),
                    response_headers: Some(headers(response)),
                    ..RequestPatch::default()
                },
                0,
            );
            store.get("r1").cloned().expect("the stored request")
        }
        let cloudflare = [("Server", "cloudflare")];
        let form = [("Content-Type", "application/x-www-form-urlencoded")];
        // A form POST whose capture carries no Cookie header: nothing to ride
        // so csrf_probe does not attach.
        let cookieless = CapturedRequest::from(&stored(
            "POST",
            "http://127.0.0.1:8099/account/update",
            &form,
            &cloudflare,
        ));
        assert!(!cookieless.has_cookie);
        assert!(!rever_tools_probe::is_csrf_candidate(
            "POST",
            cookieless.content_type.as_deref(),
            cookieless.has_cookie
        ));
        // The same request with the session cookie attaches it.
        let cookie = [
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Cookie", "session=abc"),
        ];
        let cookied = CapturedRequest::from(&stored(
            "POST",
            "http://127.0.0.1:8099/account/update",
            &cookie,
            &cloudflare,
        ));
        assert!(rever_tools_probe::is_csrf_candidate(
            "POST",
            cookied.content_type.as_deref(),
            cookied.has_cookie
        ));
        // A cacheable GET attaches cache_poison_probe; the fronting Server header
        // on every lab response attaches http_smuggling_probe.
        let page = CapturedRequest::from(&stored(
            "GET",
            "http://127.0.0.1:8099/page",
            &[],
            &[
                ("Cache-Control", "public, max-age=300"),
                ("Server", "cloudflare"),
            ],
        ));
        assert!(page.cache_poison_relevant);
        assert!(page.response_proxy);
    }

    #[test]
    fn a_model_probe_after_machine_probes_is_asked_for_what_is_left() {
        let keep = |fired: &[&'static str]| {
            checklist_keeping("POST", "http://a.test/form?file=a.pdf&q=1", |check| {
                !MACHINE_CHECKS.contains(&check.id) || fired.contains(&check.id)
            })
        };
        // Nothing fired: only the checks the machine cannot run.
        let none = keep(&[]);
        assert!(
            none.contains("tags:[\"pathwrite\"]") && none.contains("tags:[\"lfi\"]"),
            "{none}"
        );
        assert!(!none.contains("ssti") && !none.contains("broken_auth") && !none.contains("sqli"));
        // What fired comes back, to be confirmed and recorded from the result.
        let some = keep(&["sqli"]);
        assert!(some.contains("tags:[\"sqli\"]") && some.contains("tags:[\"lfi\"]"));
        assert!(!some.contains("ssti"));
        // With every check kept it is the whole checklist.
        assert_eq!(
            checklist_keeping("POST", "http://a.test/form?file=a.pdf", |_| true),
            checklist_for("POST", "http://a.test/form?file=a.pdf")
        );
    }

    type Asked = std::rc::Rc<std::cell::RefCell<Vec<String>>>;
    type Recorder = Box<dyn FnMut(&str) -> Result<AgentSession, String>>;

    #[test]
    fn fenced_tracks_loopback_vs_external_host() {
        // External host: the fence holds the active probes off, so it is fenced.
        assert!(ScanRun::new("http://a.test/", 4, "full").fenced());
        // Loopback/lab host: the full probes run, so it is not fenced.
        assert!(!ScanRun::new("http://127.0.0.1:8780/", 4, "full").fenced());
    }

    /// A spawner that records what it is asked for and starts nothing.
    fn asking() -> (Asked, Recorder) {
        let asked: Asked = std::rc::Rc::default();
        let asked_again = asked.clone();
        let spawn = move |prompt: &str| {
            asked_again.borrow_mut().push(prompt.to_owned());
            Err(String::from("no CLI in a test"))
        };
        (asked, Box::new(spawn))
    }

    #[test]
    fn the_hidden_path_sweep_starts_once_whichever_way_ran_the_probes() {
        let url = "http://127.0.0.1:8780/";
        // A model runs every probe (off loopback): the sweep starts with them, once.
        let mut scan = ScanRun::new(url, 4, "full");
        scan.aggressive = false;
        scan.phase = Phase::Workers;
        let (asked, mut spawn) = asking();
        scan.queue.push_back(Job::new(format!("GET {url}x")));
        scan.start_probe_workers(&mut spawn);
        assert_eq!(
            asked
                .borrow()
                .iter()
                .filter(|prompt| prompt.starts_with("path_probe("))
                .count(),
            1,
            "{:?}",
            asked.borrow()
        );
        // The queued model probe starts with the next pump, after the sweep.
        scan.pump(&mut spawn, &[]);
        let asked = asked.borrow();
        assert_eq!(asked.len(), 2, "the sweep and the one model probe");
        assert!(asked[1].starts_with("Red Team 단일 엔드포인트"));

        // The machine runs them: the sweep waits for the outcomes, then starts once.
        let mut scan = ScanRun::new(url, 4, "full");
        scan.phase = Phase::Workers;
        scan.aggressive = true;
        let (asked, mut spawn) = asking();
        let actions = scan.pump(&mut spawn, &[]);
        assert!(
            matches!(actions[..], [ScanAction::RunProbes(_)]),
            "{actions:?}"
        );
        assert!(
            asked.borrow().is_empty(),
            "nothing starts while the machine runs"
        );
        scan.set_probe_outcomes(Vec::new());
        scan.pump(&mut spawn, &[]);
        assert!(
            asked.borrow()[0].starts_with("path_probe("),
            "the sweep is the first thing to start: {:?}",
            asked.borrow()
        );
        // With no model probe queued the scan goes straight on to its next phase,
        // so that is the second prompt; the sweep never starts twice.
        scan.pump(&mut spawn, &[]);
        assert_eq!(
            asked
                .borrow()
                .iter()
                .filter(|prompt| prompt.starts_with("path_probe("))
                .count(),
            1,
            "{:?}",
            asked.borrow()
        );
    }

    #[test]
    fn discovered_link_with_query_replaces_bare_get_on_same_path() {
        let endpoints = vec![
            "GET https://a.test/x".to_owned(),
            "POST https://a.test/y".to_owned(),
        ];
        let links = vec!["https://a.test/x?q=1".to_owned()];
        assert_eq!(
            merge_query_endpoints(endpoints, &links, 30),
            vec![
                "GET https://a.test/x?q=1".to_owned(),
                "POST https://a.test/y".to_owned()
            ]
        );
    }

    #[test]
    fn collects_only_same_site_connected_hosts() {
        let site = scope_key("https://app.test/").unwrap();
        let store = [
            api_call("1", "GET", "https://api.app.test/v1/x", Some(200)),
            api_call("2", "GET", "https://cdn.other.com/lib.js", Some(200)),
            api_call("3", "GET", "https://app.test:8080/ws", Some(200)),
        ];
        assert_eq!(
            connected_hosts(&store, &site),
            vec!["api.app.test".to_owned(), "app.test:8080".to_owned()]
        );
    }

    /// A call the page at `from` sent to `url`, as its `Origin` header names it.
    fn called_from(id: &str, url: &str, from: &str) -> CapturedRequest {
        CapturedRequest {
            initiator: scope_key(from),
            ..api_call(id, "GET", url, Some(200))
        }
    }

    #[test]
    fn a_loopback_site_takes_in_the_api_its_pages_called_on_another_port() {
        let site = scope_key("http://localhost:8080/").unwrap();
        let store = [
            called_from(
                "1",
                "http://localhost:3000/v1/users/me",
                "http://localhost:8080",
            ),
            called_from(
                "2",
                "http://127.0.0.1:3000/v1/jobs?page=1",
                "http://localhost:8080/my",
            ),
            // Another loopback app no page of the site called.
            api_call("3", "GET", "http://localhost:5188/api/doc", Some(200)),
            // Called from another loopback app, not from the scanned one.
            called_from(
                "4",
                "http://localhost:3000/v1/admin",
                "http://localhost:8090",
            ),
            // The same path on the site itself stays its own endpoint.
            api_call("5", "GET", "http://localhost:8080/v1/users/me", Some(200)),
        ];
        assert_eq!(
            api_endpoints(&store, &site, 30),
            vec![
                "GET http://localhost:3000/v1/users/me".to_owned(),
                "GET http://127.0.0.1:3000/v1/jobs?page=1".to_owned(),
                "GET http://localhost:8080/v1/users/me".to_owned(),
            ]
        );
        assert_eq!(
            connected_hosts(&store, &site),
            vec![
                "127.0.0.1:3000".to_owned(),
                "localhost:3000".to_owned(),
                "localhost:8080".to_owned(),
            ]
        );
    }

    #[test]
    fn a_public_site_does_not_take_in_a_loopback_call_its_pages_made() {
        let site = scope_key("https://app.test/").unwrap();
        let store = [called_from(
            "1",
            "http://localhost:3000/v1/x",
            "https://app.test/",
        )];
        assert!(api_endpoints(&store, &site, 30).is_empty());
        assert!(connected_hosts(&store, &site).is_empty());
    }

    #[test]
    fn checklist_is_picked_by_reflectability_and_params() {
        // No params, GET: only the auth replay.
        assert!(checklist_for("GET", "https://a.test/health").contains("broken_auth"));
        assert!(!checklist_for("GET", "https://a.test/health").contains("ssti"));
        // Query param: reflection suite + crlf; id value: idor.
        let list = checklist_for(
            "GET",
            "https://a.test/i?uuid=00000000-0000-0000-0000-000000000000&q=x",
        );
        for marker in [
            "broken_auth",
            "idor",
            "xss",
            "ssti",
            "cmdi",
            "sqli",
            "nosqli",
            "crlf",
        ] {
            assert!(list.contains(marker), "{marker} missing:\n{list}");
        }
        // URL param: ssrf.
        assert!(checklist_for("GET", "https://a.test/r?url=x").contains("ssrf"));
        // POST body: reflection even without query.
        assert!(checklist_for("POST", "https://a.test/form").contains("ssti"));
    }

    #[test]
    fn log_tag_is_short_last_path_segment() {
        assert_eq!(short_tag("https://a.test/api/v3/items?page=1"), "items");
        assert_eq!(short_tag("https://a.test/"), "a.test");
        assert_eq!(
            short_tag("https://a.test/경로이름이열여덟글자정도는됩니다"),
            "경로이름이열여덟글자정도는됩니…"
        );
    }

    #[test]
    fn level_line_follows_mode_and_one_shot_flag() {
        assert!(level_line("probe", true).contains("payload_probe/path_probe/crlf_test 금지"));
        assert!(level_line("full", true).contains("적응 재시도"));
        assert!(level_line("full", false).contains("변형 요청 최대 1개"));
    }

    #[test]
    fn dialog_redteam_maps_to_orchestrator_full() {
        assert_eq!(orchestrator_intensity("redteam"), "full");
        assert_eq!(orchestrator_intensity("full"), "full");
        assert_eq!(orchestrator_intensity("probe"), "probe");
        assert_eq!(orchestrator_intensity("readonly"), "readonly");
        assert_eq!(orchestrator_intensity("nonsense"), "readonly");
    }

    #[test]
    fn tab_tile_is_found_by_url_and_updates_status_and_finding_count() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.tabs = vec![
            ScanTab {
                url: "http://a.test/items".into(),
                status: TabStatus::Opening,
                findings: 0,
            },
            ScanTab {
                url: "http://a.test/about".into(),
                status: TabStatus::Inspecting,
                findings: 0,
            },
        ];
        scan.mark_tile("http://a.test/items", TabStatus::Inspecting, 0);
        scan.mark_tile("http://a.test/about", TabStatus::Done, 3);
        scan.mark_tile("http://unknown/", TabStatus::Failed, 9);
        assert_eq!(scan.tabs[0].status, TabStatus::Inspecting);
        assert_eq!(scan.tabs[1].status, TabStatus::Done);
        assert_eq!(scan.tabs[1].findings, 3);
        // Inspecting calls must not clobber a finished count with 0.
        scan.mark_tile("http://a.test/about", TabStatus::Inspecting, 0);
        assert_eq!(scan.tabs[1].findings, 3);
    }

    #[test]
    fn tile_name_uses_host_and_path() {
        assert_eq!(short_loc("https://a.test/"), "a.test");
        assert_eq!(short_loc("https://a.test/items?page=1"), "a.test/items");
        assert_eq!(short_loc("not a url"), "not a url");
    }

    /// A Bash tool call carrying a `finding_add` command for `title`.
    fn finding_add_call(title: &str) -> AgentEvent {
        AgentEvent::ToolCall(
            "Bash".to_owned(),
            json!({ "command": format!("revb call finding_add '{{\"title\":\"{title}\"}}'") }),
        )
    }

    #[test]
    fn finding_saved_tells_a_real_save_from_a_gate_refusal() {
        assert!(finding_saved(
            "{\n  \"id\": \"abc\",\n  \"title\": \"XSS in q\"\n}"
        ));
        assert!(!finding_saved(
            "not saved: an endpoint finding for the same host+path already exists — #7 \"old\""
        ));
        assert!(!finding_saved(
            "not saved: negative / false-positive results aren't recorded (scan-noise policy)"
        ));
        assert!(!finding_saved(
            "MCP error -32602: Input validation error: Invalid arguments for tool finding_add"
        ));
        assert!(!finding_saved(""));
    }

    #[test]
    fn a_finding_is_tallied_only_when_its_result_confirms_the_save() {
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        let mut turn = turn_with(None, Instant::now());
        scan.apply_events(
            &mut turn,
            vec![
                finding_add_call("XSS in q"),
                AgentEvent::ToolResult("Bash".to_owned(), "{\n  \"id\": \"abc\"\n}".to_owned()),
            ],
        );
        assert_eq!(turn.outcome.finding_adds, 1);
    }

    #[test]
    fn a_finding_add_cut_off_before_its_result_is_not_tallied() {
        // H1: the command fired, so the count used to rise, but the session was
        // dropped at its deadline before the result came back — nothing persisted.
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        let mut turn = turn_with(None, Instant::now());
        scan.apply_events(&mut turn, vec![finding_add_call("XSS in q")]);
        assert_eq!(turn.outcome.finding_adds, 0);
    }

    #[test]
    fn a_finding_add_refused_by_a_gate_is_not_tallied() {
        // H2: the command ran but the dedup/noise gate refused it, so the store
        // never changed and the report never holds it.
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        let mut turn = turn_with(None, Instant::now());
        scan.apply_events(
            &mut turn,
            vec![
                finding_add_call("dupe"),
                AgentEvent::ToolResult(
                    "Bash".to_owned(),
                    "not saved: an endpoint finding already exists".to_owned(),
                ),
            ],
        );
        assert_eq!(turn.outcome.finding_adds, 0);
    }

    /// The exact result a worker's `revb` call got on 2026-12-09 when the app's
    /// PATH had no `node` for the shim.
    const NODE_MISSING: &str = "Exit code 127\n/Users/u/Library/Application Support/rever-browser/bin/revb: line 2: exec: node: not found";

    #[test]
    fn a_revb_call_that_cannot_start_marks_the_report_incomplete() {
        let mut scan = ScanRun::new("http://localhost:8080/", 1, "full");
        let mut turn = turn_with(None, Instant::now());
        scan.apply_events(
            &mut turn,
            vec![
                finding_add_call("XSS in q"),
                AgentEvent::ToolResult("Bash".to_owned(), NODE_MISSING.to_owned()),
            ],
        );
        scan.set_report(Ok("No findings recorded yet for localhost:8080.".to_owned()));
        assert!(
            scan.report.starts_with("> ")
                && scan.report.contains("No findings recorded yet")
                && scan.report.lines().next()
                    != Some("No findings recorded yet for localhost:8080."),
            "{}",
            scan.report
        );
        assert_eq!(scan.warnings, 1);
    }

    #[test]
    fn a_failing_command_that_is_not_a_revb_call_leaves_the_report_alone() {
        let mut scan = ScanRun::new("http://localhost:8080/", 1, "full");
        let mut turn = turn_with(None, Instant::now());
        scan.apply_events(
            &mut turn,
            vec![
                AgentEvent::ToolCall("Bash".to_owned(), json!({ "command": "which foo" })),
                AgentEvent::ToolResult("Bash".to_owned(), "Exit code 127".to_owned()),
            ],
        );
        scan.set_report(Ok("report".to_owned()));
        assert_eq!(scan.report, "report");
    }

    #[test]
    fn saved_machine_findings_count_toward_the_panel_total() {
        let mut scan = ScanRun::new("http://localhost:8080/", 1, "full");
        scan.machine_findings_saved(2);
        assert_eq!(scan.findings, 2);
    }

    fn turn_with(limit: Option<Duration>, started: Instant) -> Turn {
        Turn {
            session: None,
            label: None,
            url: None,
            outcome: TurnOutcome::default(),
            failed: None,
            done: false,
            started,
            limit,
            job: None,
            stopped: false,
        }
    }

    /// The first `revb call` on a command line.
    fn one_call(command: &str) -> Option<(String, Option<Value>)> {
        own_cli_calls(command).into_iter().next()
    }

    /// A pooled worker that ended with `error` after `attempts` earlier workers.
    fn failed_turn(url: &str, attempts: u8, error: &str) -> Turn {
        let mut turn = turn_with(Some(WORKER_DEADLINE), Instant::now());
        turn.url = Some(url.to_owned());
        turn.job = Some(Job {
            url: url.to_owned(),
            attempts,
        });
        turn.failed = Some(error.to_owned());
        turn.done = true;
        turn
    }

    fn queued(scan: &ScanRun) -> Vec<(String, u8)> {
        scan.queue
            .iter()
            .map(|job| (job.url.clone(), job.attempts))
            .collect()
    }

    fn run_with_workers(urls: &[&str]) -> ScanRun {
        let mut run = ScanRun::new("http://a.test/", 4, "readonly");
        for url in urls {
            let mut turn = turn_with(None, Instant::now());
            turn.url = Some((*url).to_owned());
            run.pool.push(turn);
        }
        run
    }

    #[test]
    fn worker_on_is_true_only_for_unfinished_worker_url() {
        let mut run = run_with_workers(&["http://a.test/one", "http://a.test/two"]);
        run.pool[1].done = true;
        assert!(run.worker_on("http://a.test/one"));
        assert!(!run.worker_on("http://a.test/two"));
        assert!(!run.worker_on("http://a.test/other"));
    }

    #[test]
    fn stop_worker_ends_only_that_url_worker_and_records_reason() {
        let mut run = run_with_workers(&["http://a.test/one", "http://a.test/two"]);
        assert!(run.stop_worker("http://a.test/one"));
        assert!(run.pool[0].done);
        assert_eq!(
            run.pool[0].failed.as_deref(),
            Some("사용자가 워커를 중단했다")
        );
        assert!(!run.pool[1].done);
        // 이미 끝난 워커와 없는 주소는 건드리지 않는다.
        assert!(!run.stop_worker("http://a.test/one"));
        assert!(!run.stop_worker("http://a.test/other"));
    }

    #[test]
    fn worker_deadline_is_6_minutes_and_probe_is_4_minutes() {
        assert_eq!(WORKER_DEADLINE, Duration::from_secs(360));
        assert_eq!(PROBE_DEADLINE, Duration::from_secs(240));
    }

    #[test]
    fn phases_before_the_workers_have_time_caps_too() {
        // They run one after another and hold everything up.
        assert_eq!(AUTH_DEADLINE, Duration::from_secs(3 * 60));
        assert_eq!(ALT_TENANT_DEADLINE, Duration::from_secs(3 * 60));
        assert_eq!(DISCOVERY_DEADLINE, Duration::from_secs(5 * 60));
        assert_eq!(ESCALATE_DEADLINE, Duration::from_secs(4 * 60));
    }

    #[test]
    fn a_turn_the_scan_stopped_is_told_from_one_that_failed() {
        let mut scan = ScanRun::new("http://a.test/", 4, "full");
        assert!(!scan.turn_was_stopped());
        let mut turn = turn_with(
            Some(Duration::from_secs(60)),
            Instant::now() - Duration::from_secs(61),
        );
        turn.enforce_deadline();
        scan.turn = Some(turn);
        assert!(scan.turn_was_stopped());
        assert!(scan.turn_failure().is_some());
    }

    #[test]
    fn turn_over_deadline_drops_session_and_records_reason() {
        let started = Instant::now() - Duration::from_secs(61);
        let mut turn = turn_with(Some(Duration::from_secs(60)), started);
        assert!(turn.over_deadline());
        turn.enforce_deadline();
        assert!(turn.done);
        assert!(turn.session.is_none());
        assert_eq!(
            turn.failed.as_deref(),
            Some("60초 시간 상한 — 워커를 중단했다")
        );
    }

    #[test]
    fn leaves_turns_within_deadline_or_without_deadline_alone() {
        let mut inside = turn_with(Some(Duration::from_secs(60)), Instant::now());
        assert!(!inside.over_deadline());
        inside.enforce_deadline();
        assert!(!inside.done);
        assert!(inside.failed.is_none());

        // The sequential phases (auth, discovery, report) are not capped.
        let mut sequential = turn_with(None, Instant::now() - Duration::from_secs(3600));
        assert!(!sequential.over_deadline());
        sequential.enforce_deadline();
        assert!(!sequential.done);
    }

    #[test]
    fn leaves_finished_turn_alone_even_past_deadline() {
        let mut turn = turn_with(Some(Duration::from_secs(60)), Instant::now());
        turn.done = true;
        let started = Instant::now() - Duration::from_secs(120);
        turn.started = started;
        assert!(!turn.over_deadline());
        turn.enforce_deadline();
        assert!(turn.failed.is_none());
    }

    #[test]
    fn a_finding_added_through_the_cli_is_recognized_and_titled() {
        let finding =
            one_call("cd /repo && revb call finding_add '{\"title\":\"XSS in q\"}' 2>&1 | head");
        assert_eq!(
            finding.as_ref().map(|(tool, _)| tool.as_str()),
            Some("finding_add")
        );
        assert_eq!(
            finding.and_then(|(_, args)| finding_title(args.as_ref())),
            Some("XSS in q".to_owned())
        );
    }

    #[test]
    fn a_finding_without_a_title_is_counted_but_not_shown() {
        let finding = one_call("revb call finding_add '{}' | head");
        assert_eq!(
            finding.and_then(|(_, args)| finding_title(args.as_ref())),
            None
        );
    }

    #[test]
    fn the_report_the_app_writes_ends_the_scan_and_closes_its_tabs() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.phase = Phase::Report;
        scan.findings = 3;
        scan.warnings = 2;
        let actions = scan.set_report(Ok("# report".to_owned()));
        // A scan with warnings does not end on a clean "done".
        assert_eq!(
            scan.log.last().unwrap().text,
            "Done: 3 finding(s) (2 warning(s))"
        );
        assert_eq!(
            (scan.report.as_str(), scan.running(), scan.phase),
            ("# report", false, Phase::Done)
        );
        assert_eq!(actions, [ScanAction::CloseScanTabs]);
    }

    #[test]
    fn a_report_that_could_not_be_written_fails_the_scan() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.phase = Phase::Report;
        scan.set_report(Err("the store is unreadable".to_owned()));
        assert_eq!(
            scan.phase,
            Phase::Failed("the store is unreadable".to_owned())
        );
    }

    #[test]
    fn tool_cards_list_the_scan_tools_with_their_arguments_in_order() {
        let defs = [
            ToolDef::new("other", "", serde_json::json!({})),
            ToolDef::new(
                "finding_add",
                "",
                serde_json::json!({
                    "properties": { "title": { "type": "string" } }, "required": ["title"]
                }),
            ),
            ToolDef::new("list_requests", "", serde_json::json!({ "properties": {} })),
        ];
        let cards = tool_cards(&defs);
        // Only the scan's tools, in the scan's order; a missing one is left out.
        assert!(cards.ends_with("- list_requests({})\n- finding_add({ title: string })"));
        assert!(!cards.contains("other"));
        assert!(cards.starts_with("도구 인자 형태"));
    }

    #[test]
    fn tool_cards_go_under_a_prompt_once_the_app_set_them() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        assert_eq!(scan.with_cards("prompt"), "prompt");
        scan.set_tool_cards("- cards".to_owned());
        assert_eq!(scan.with_cards("prompt"), "prompt\n\n- cards");
    }

    #[test]
    fn an_unanswered_phase_is_a_warning() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.unanswered("auth", None);
        scan.unanswered("discovery", Some("API Error: 429".to_owned()));
        assert_eq!(scan.warnings, 2);
    }

    #[test]
    fn a_worker_the_api_cut_off_gets_another_and_the_pool_slows_down() {
        let mut scan = run_with_workers(&[]);
        scan.tabs = vec![ScanTab {
            url: "http://a.test/one".into(),
            status: TabStatus::Inspecting,
            findings: 0,
        }];
        scan.pool = vec![failed_turn(
            "http://a.test/one",
            0,
            "API Error: Request rejected (429) · [1302][Rate limit reached]",
        )];
        scan.reap_pool();
        assert_eq!(
            queued(&scan),
            [("http://a.test/one".to_owned(), 1)],
            "the page is queued for one more worker"
        );
        assert_eq!(scan.tabs[0].status, TabStatus::Opening);
        assert_eq!(scan.warnings, 1);
        assert_eq!(scan.parallel, *MAX_PARALLEL / 2);
        assert!(scan.pause_until.is_some());
    }

    #[test]
    fn a_second_cut_off_worker_is_the_last_one() {
        let mut scan = run_with_workers(&[]);
        scan.tabs = vec![ScanTab {
            url: "http://a.test/one".into(),
            status: TabStatus::Inspecting,
            findings: 0,
        }];
        scan.pool = vec![failed_turn("http://a.test/one", 1, "API Error: 429")];
        scan.reap_pool();
        assert!(scan.queue.is_empty());
        assert_eq!(scan.tabs[0].status, TabStatus::Failed);
        assert_eq!(scan.warnings, 1);
    }

    #[test]
    fn a_worker_the_scan_stopped_is_not_started_again_and_is_not_a_warning() {
        let mut scan = run_with_workers(&[]);
        scan.tabs = vec![ScanTab {
            url: "http://a.test/one".into(),
            status: TabStatus::Inspecting,
            findings: 0,
        }];
        let mut stopped = failed_turn("http://a.test/one", 0, "360초 시간 상한 — 워커를 중단했다");
        stopped.stopped = true;
        scan.pool = vec![stopped];
        scan.reap_pool();
        assert!(scan.queue.is_empty());
        assert_eq!(scan.tabs[0].status, TabStatus::Failed);
        assert_eq!(scan.warnings, 0);
    }

    #[test]
    fn a_cut_off_worker_with_another_cause_keeps_the_pool_size() {
        let mut scan = run_with_workers(&[]);
        scan.pool = vec![failed_turn(
            "http://a.test/one",
            0,
            "Claude Code turn failed: max_turns",
        )];
        scan.reap_pool();
        assert_eq!(scan.parallel, *MAX_PARALLEL);
        assert_eq!(queued(&scan).len(), 1);
    }

    #[test]
    fn rate_limits_are_recognized_by_their_status_and_words() {
        assert!(is_rate_limited(
            "API Error: Request rejected (429) · [1302][Rate limit reached for requests]"
        ));
        assert!(is_rate_limited(
            "API Error: 529 [1305][The service may be temporarily overloaded"
        ));

        assert!(!is_rate_limited("Claude Code turn failed: max_turns"));
    }

    fn captured(id: &str, method: &str, url: &str, status: Option<u16>) -> CapturedRequest {
        CapturedRequest {
            url: url.to_owned(),
            method: method.to_owned(),
            status,
            request_id: id.to_owned(),
            resource_type: "XHR".to_owned(),
            body: None,
            response_acao: None,
            authorization: None,
            has_cookie: false,
            content_type: None,
            request_content_type: None,
            cache_poison_relevant: false,
            response_proxy: false,
            initiator: None,
        }
    }

    #[test]
    fn a_probe_is_told_the_ids_of_its_endpoint_with_a_successful_one_first() {
        let store = [
            captured("r1", "GET", "http://a.test/api/orders?id=1", Some(403)),
            captured("r2", "POST", "http://a.test/api/orders", Some(401)),
            captured("r3", "GET", "http://a.test/api/orders?id=2", Some(200)),
            captured("r4", "GET", "http://a.test/other", Some(200)),
        ];
        // The same URL wins over the same path.
        assert_eq!(
            captures_of("GET", "http://a.test/api/orders?id=1", &store)
                .iter()
                .map(|request| request.request_id.as_str())
                .collect::<Vec<_>>(),
            ["r1"]
        );
        // No capture has that query, so the path's captures stand in, successful first.
        let note = capture_note("get", "http://a.test/api/orders?id=9", &store);
        assert!(note.contains("r3 (HTTP 200), r1 (HTTP 403)"), "{note}");
        assert!(!note.contains("r2"), "another method: {note}");
        assert!(!note.contains("r4"), "another path: {note}");
    }

    #[test]
    fn a_probe_of_an_endpoint_nothing_captured_is_told_to_look() {
        let note = capture_note("GET", "http://a.test/none", &[]);
        assert!(note.starts_with("이 요청은 아직 캡처되지 않았다."));
    }

    #[test]
    fn a_worker_told_its_tab_does_not_look_for_it_and_makes_no_refused_calls() {
        let told = worker_prompt(Some(3), "http://a.test/x", false);
        assert!(
            told.starts_with("탭 3 이 이 페이지다(URL http://a.test/x)."),
            "{told}"
        );
        assert!(!told.contains("browser_tabs("));
        assert!(!told.contains("ui_crawl({"));
        let untold = worker_prompt(None, "http://a.test/x", false);
        assert!(untold.contains("browser_tabs("));
    }

    #[test]
    fn a_page_worker_starts_once_the_app_opened_its_tab() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.phase = Phase::Workers;
        scan.tabs = vec![ScanTab {
            url: "http://a.test/one".into(),
            status: TabStatus::Opening,
            findings: 0,
        }];
        scan.queue.push_back(Job::new("http://a.test/one".into()));
        let asked = std::cell::RefCell::new(Vec::new());
        let mut spawn = |prompt: &str| {
            asked.borrow_mut().push(prompt.to_owned());
            Err(String::from("no CLI in a test"))
        };
        scan.pump_pool(&mut spawn, &[]);
        assert!(asked.borrow().is_empty(), "the tab is not open yet");
        scan.tab_opened("http://a.test/one", Some(4));
        scan.pump_pool(&mut spawn, &[]);
        assert!(asked.borrow()[0].starts_with("탭 4 이 이 페이지다"));
    }

    #[test]
    fn a_page_whose_tab_did_not_open_is_dropped_with_a_warning() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.tabs = vec![ScanTab {
            url: "http://a.test/one".into(),
            status: TabStatus::Opening,
            findings: 0,
        }];
        scan.queue.push_back(Job::new("http://a.test/one".into()));
        scan.tab_opened("http://a.test/one", None);
        assert!(scan.queue.is_empty());
        assert_eq!(scan.tabs[0].status, TabStatus::Failed);
        assert_eq!(scan.warnings, 1);
    }
}
