use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Instant;

use rever_scope::site_pause::SitePause;
use serde_json::{Value, json};

use super::checks::{
    CHECKS, has_id_param, is_auth_endpoint, leads_on, needs_model_probe, query_pairs,
};
use super::endpoints::{CapturedRequest, busts_cache, captures_of, is_signed_in};

/// What the probes the app ran came to, one per probe.
pub type ProbeOutcomes = Vec<Result<String, String>>;

/// One endpoint's part of the list of probes the app runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ProbePlan {
    pub(super) endpoint: String,
    pub(super) indices: Vec<usize>,
    /// It has a check the machine cannot run, so it gets a model probe anyway.
    pub(super) judged: bool,
}

/// The checks of the machine for the endpoints of a scan.
pub(super) struct Checks {
    /// What each endpoint gets.
    pub(super) plan: Vec<ProbePlan>,
    /// All of them in one list.
    pub(super) probes: Vec<Probe>,
    /// One is left out because the site has no second user here.
    pub(super) one_user: bool,
    /// The endpoints where one is, because the thing is no longer foreign to the second user.
    pub(super) left_out: Vec<String>,
    /// The endpoints where nobody can tell whether it is.
    pub(super) unjudged: std::collections::HashSet<String>,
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

/// Fields of one request body the machine probes at most: six tools and about 28
/// requests go to each (at most 40, when the answers show a sign), and a saved
/// document can hold thousands of them.
pub(super) const BODY_FIELD_CAP: usize = 20;

/// How many fields the body of `endpoint` has for the probes, before the cap.
pub(super) fn body_fields(endpoint: &str, captured: &[CapturedRequest]) -> usize {
    let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
    let captures = captures_of(method, url, captured);
    let body = captures.first().and_then(|request| request.body.as_deref());
    body.filter(|_| probes_body(method))
        .map_or(0, |body| body_params(body).len())
}

/// Whether the parameter probes go into the body of a `method` request.
fn probes_body(method: &str) -> bool {
    ["POST", "PUT", "PATCH"]
        .iter()
        .any(|write| method.eq_ignore_ascii_case(write))
}

/// The names of the parameters in a request body: the fields of a JSON object
/// ([`rever_tools_probe::json_fields`]), or the fields of a form. A multipart body has
/// no field a probe can mark (they rewrite `name=value` pairs), and a body of any
/// other kind has no fields.
pub(super) fn body_params(body: &str) -> Vec<String> {
    if let Some(fields) = rever_tools_probe::json_fields(body) {
        return fields.into_iter().map(|(name, _)| name).collect();
    }
    if body.starts_with("--") && body.contains("Content-Disposition: form-data") {
        return Vec::new();
    }
    let names = body.split('&').filter_map(|pair| pair.split('=').next());
    let names = names.filter(|name| is_field_name(name));
    each_once(names.map(str::to_owned).collect())
}

/// `?tag=a&tag=b` is one parameter, and a check of it goes by its name.
fn each_once(mut names: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    names.retain(|name| seen.insert(name.clone()));
    names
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
    let mut sent = query_pairs(url);
    let fields = body.filter(|_| probes_body(method)).unwrap_or_default();
    sent.extend(url::form_urlencoded::parse(fields.as_bytes()).into_owned());
    let leads = |name: &str| {
        let value = sent.iter().find(|(own, _)| own == name);
        leads_on(name, value.map_or("", |(_, value)| value))
    };
    let query = query_pairs(url)
        .into_iter()
        .filter(|(name, value)| !busts_cache(name, value))
        .map(|(name, _)| name)
        .collect();
    let query = each_once(query);
    let form = body
        .filter(|_| probes_body(method))
        .map(body_params)
        .unwrap_or_default();
    for param in &query {
        for (tool, check) in [
            ("payload_probe", "xss"),
            ("crlf_test", "crlf"),
            ("ssti_probe", "ssti"),
            ("sqli_probe", "sqli"),
            ("nosqli_probe", "nosqli"),
            ("cmd_probe", "cmdi"),
        ] {
            add(tool, with(Some(param)), check);
        }
        if leads(param) {
            add("open_redirect_probe", with(Some(param)), "open_redirect");
        }
        if ssrf_names.contains(param) {
            add("ssrf_probe", with(Some(param)), "ssrf");
        }
    }
    for name in form.into_iter().take(BODY_FIELD_CAP) {
        // The tools read a name as the query parameter first. The field of a JSON body
        // that has the same name goes by its pointer; a form field has no other name.
        let param = if !query.contains(&name) {
            name.clone()
        } else if body.is_some_and(|body| rever_tools_probe::json_fields(body).is_some()) {
            rever_tools_probe::json_pointer(&name)
        } else {
            continue;
        };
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
        if leads(rever_tools_probe::field_name(&name)) {
            add("open_redirect_probe", with(Some(&param)), "open_redirect");
        }
        if ssrf_names.contains(&name) {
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
            let mut probes = probes_for(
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
            );
            // What everybody gets has no login and no owner to look for.
            let signed_in = is_signed_in(request);
            probes.retain(|probe| signed_in || !["broken_auth", "idor"].contains(&probe.check));
            // Each request to it waits for the end of its time. A session looks at it.
            let endless = captures_of(method, url, captured)
                .iter()
                .any(|row| row.endless);
            // The two that wait for no end of an answer stay: one reads the token, and one knows
            // that it asks for a socket.
            probes.retain(|probe| !endless || ["jwt", "websocket"].contains(&probe.check));
            probes
        }
    };
    (probes, needs_model_probe(method, url))
}

/// The checks that run beside the sessions of a scan.
pub(super) struct Early {
    pub(super) probes: Vec<Probe>,
    /// The captured request that each of them starts from ([`ScanRun::keep_requests`]).
    pub(super) sources: Sources,
    /// One for each of them, once they ran.
    pub(super) outcomes: ProbeOutcomes,
    /// Those that one of the last checks stands for.
    pub(super) asked_again: std::collections::HashSet<usize>,
    pub(super) running: bool,
}

/// Each check, and the captured request that it starts from.
pub(super) type Sources = Vec<(Probe, Option<Arc<rever_core::traffic::StoredRequest>>)>;

/// The probes of one scan while the app runs them: a thread sends them, and the scan takes
/// what it found. Every scan has its own, so the outcomes of one never reach another.
#[derive(Default)]
pub(super) struct ProbeRun {
    stop: Arc<AtomicBool>,
    outcomes: Arc<Mutex<Option<ProbeOutcomes>>>,
}

impl ProbeRun {
    /// Run `probes` on a thread. `wake` is called when it sends nothing any more.
    pub(super) fn start(
        &self,
        probes: Vec<Probe>,
        context: Arc<rever_tools_api::tool::ToolContext>,
        registry: fn() -> rever_tools_api::tool::ToolRegistry,
        pause: Arc<SitePause>,
        wake: impl FnOnce() + Send + 'static,
    ) {
        let (stop, outcomes) = (self.stop.clone(), self.outcomes.clone());
        std::thread::spawn(move || {
            // The scan waits for this thread also when it was stopped, so it always answers.
            let ran = std::panic::catch_unwind(AssertUnwindSafe(|| {
                let pause = Some(&pause);
                run_probes(&probes, &context, registry, &stop, pause, |_, _, _| ())
            }))
            .unwrap_or_else(|_| {
                vec![Err("the checks ended on an internal error".to_owned()); probes.len()]
            });
            *outcomes.lock().unwrap_or_else(PoisonError::into_inner) = Some(ran);
            wake();
        });
    }

    /// No further request goes out. The outcomes come once the last one is answered.
    pub(super) fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    /// What tells a thread of the scan that it was stopped.
    pub(super) fn flag(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    /// The outcomes, once, when the thread is done.
    pub(super) fn take(&self) -> Option<ProbeOutcomes> {
        let mut outcomes = self.outcomes.lock().unwrap_or_else(PoisonError::into_inner);
        outcomes.take()
    }
}

/// Runs the probes as tool calls, four at a time: a probe mostly waits on its
/// socket. `done` hears of each probe as it ends, with its index in `probes`, how
/// long it took and how many requests it sent. The outcomes come back in the
/// order given. A check that found nothing while a request of it was held or got no answer
/// did not look at all of what it is for, so its outcome is the reason and not a clean
/// result. Once `stop` is set no request goes out: the checks left and those cut short did
/// not run. Nor does one while the site wants a `pause`: a check waits for its end.
pub fn run_probes(
    probes: &[Probe],
    context: &Arc<rever_tools_api::tool::ToolContext>,
    registry: fn() -> rever_tools_api::tool::ToolRegistry,
    stop: &Arc<AtomicBool>,
    pause: Option<&Arc<SitePause>>,
    done: impl Fn(usize, u64, u64) + Sync,
) -> ProbeOutcomes {
    let registry = registry();
    let slots: Vec<Mutex<Option<Result<String, String>>>> =
        probes.iter().map(|_| Mutex::new(None)).collect();
    // Each thread takes the next one: a slow check holds up none of the others.
    let next = AtomicUsize::new(0);
    // But nothing runs beside a race check. It counts what its own calls moved, and another
    // check that sends the same call would move it too. The lock stands here since a scan
    // never has two of these runs at once: the last one waits for the early one.
    let alone = RwLock::new(());
    std::thread::scope(|scope| {
        for _ in 0..probes.len().min(4) {
            let (registry, context, done) = (&registry, context, &done);
            let (slots, next, alone) = (&slots, &next, &alone);
            scope.spawn(move || {
                rever_tools_http::stop_on(stop.clone());
                if let Some(pause) = pause {
                    rever_tools_http::pause_on(pause.clone());
                }
                loop {
                    let at = next.fetch_add(1, Ordering::Relaxed);
                    let (Some(probe), Some(slot)) = (probes.get(at), slots.get(at)) else {
                        return;
                    };
                    // Before it takes its turn, so that nothing waits for a check that waits.
                    rever_tools_http::wait_for_site();
                    let slot = |outcome| {
                        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(outcome);
                    };
                    let race = (probe.check == "race")
                        .then(|| alone.write().unwrap_or_else(PoisonError::into_inner));
                    let _beside = race
                        .is_none()
                        .then(|| alone.read().unwrap_or_else(PoisonError::into_inner));
                    if stop.load(Ordering::Relaxed) {
                        slot(Err(rever_tools_http::STOPPED.to_owned()));
                        continue;
                    }
                    let started = Instant::now();
                    let sent = rever_tools_http::sent_on_this_thread();
                    rever_tools_http::take_held();
                    let outcome = match registry.find(probe.tool) {
                        Some(tool) => run_probe(&tool, context, probe.args.clone()),
                        None => Err(format!("no tool named {}", probe.tool)),
                    };
                    let outcome = match (outcome, rever_tools_http::take_held()) {
                        // Also a hit: a check compares answers, and one of them is missing.
                        (_, Some(held)) if held == rever_tools_http::STOPPED => Err(held),
                        (Ok(result), held) if !says(probe.check, &result) => {
                            let why = held.or_else(|| rever_tools_probe::unanswered_in(&result));
                            why.map_or(Ok(result), Err)
                        }
                        (outcome, _) => outcome,
                    };
                    done(
                        at,
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        rever_tools_http::sent_on_this_thread() - sent,
                    );
                    slot(outcome);
                }
            });
        }
    });
    slots
        .into_iter()
        .map(|slot| {
            let slot = slot.into_inner().unwrap_or_else(PoisonError::into_inner);
            slot.unwrap_or_else(|| Err("the probe did not run".to_owned()))
        })
        .collect()
}

/// One probe tool called in this process, the way the control server calls it. The
/// probe tools wait on sockets with timers, so they get a runtime that has them.
pub(super) fn run_probe(
    tool: &Arc<dyn rever_tools_api::tool::Tool>,
    context: &Arc<rever_tools_api::tool::ToolContext>,
    args: serde_json::Value,
) -> Result<String, String> {
    answer_of(tool.call(context, args))
}

/// The text of a tool `call`, run here.
pub(super) fn answer_of(
    call: impl Future<Output = rever_tools_api::utils::ToolResult>,
) -> Result<String, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    let result = runtime.block_on(call);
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

/// Whether a probe's result says it fired ([`rever_tools_probe::fired`]). `None` for a
/// result that is not such a JSON (the tool refused, or failed).
pub fn probe_fired(result: &str) -> Option<bool> {
    let Value::Object(fields) = serde_json::from_str::<Value>(result).ok()? else {
        return None;
    };
    Some(rever_tools_probe::fired(&fields))
}

/// The address that a check of the whole site names in its `result`.
pub(super) fn found_at(result: &str) -> Option<String> {
    let result = serde_json::from_str::<Value>(result).ok()?;
    result["opened"]
        .is_array()
        .then(|| result["url"].as_str().map(str::to_owned))?
}

/// The check of the whole site at `origin` for addresses that it refuses.
pub(super) fn refused_paths(origin: &str) -> Probe {
    Probe {
        endpoint: format!("GET {origin}"),
        tool: "refused_path_probe",
        args: json!({ "baseUrl": origin }),
        check: "access_control",
        severity: "high",
    }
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

/// Whether the `result` of a `check` is one to record: a hit or a candidate. A call that may
/// be repeated succeeds each time: without a limit that a burst got past there is no race to
/// report.
pub(super) fn says(check: &str, result: &str) -> bool {
    probe_fired(result) == Some(true) || check != "race" && probe_candidate(result)
}

/// Whether the site did not answer all requests of a check that found nothing.
pub(super) fn is_silent(outcome: &Result<String, String>) -> bool {
    outcome
        .as_ref()
        .is_err_and(|why| rever_tools_probe::is_unanswered(why))
}

/// A jwt_probe result as one result for each kind of token in it, with that kind and the
/// tags of its issues. A token is about the site and not about the address that carried it.
pub(super) fn by_token_kind(result: &str) -> Vec<(String, Vec<String>, String)> {
    let result: Value = serde_json::from_str(result).unwrap_or_default();
    let mut kinds: Vec<(String, Vec<Value>)> = Vec::new();
    for row in result["findings"].as_array().into_iter().flatten() {
        let kind = row["kind"].as_str().unwrap_or_default();
        match kinds.iter_mut().find(|(known, _)| known == kind) {
            Some((_, rows)) => rows.push(row.clone()),
            None => kinds.push((kind.to_owned(), vec![row.clone()])),
        }
    }
    kinds
        .into_iter()
        .map(|(kind, rows)| {
            let tags = rows.iter().filter_map(|row| row["tag"].as_str());
            let tags = tags.map(str::to_owned).collect();
            let titles: Vec<&Value> = rows.iter().map(|row| &row["title"]).collect();
            let part = json!({
                "vulnerable": rows.iter().any(|row| row["status"] == "validated"),
                "issues": titles,
                "findings": rows,
            });
            (kind, tags, part.to_string())
        })
        .collect()
}

const RANKS: [&str; 5] = ["info", "low", "medium", "high", "critical"];

/// The place of a severity in [`RANKS`].
pub(super) fn rank(severity: &str) -> Option<usize> {
    RANKS.iter().position(|known| *known == severity)
}

/// The severity of the worst thing the finding rows of a probe prove (`validated`). `None`
/// while a row that is only a candidate claims more: the record is about that one then.
/// Read from the rows and not from `vulnerable`, which some probes also set for a candidate.
pub(super) fn proven_severity(result: &str) -> Option<&'static str> {
    let result: Value = serde_json::from_str(result).ok()?;
    let rows = result.get("findings")?.as_array()?;
    let worst = |proven: bool| {
        rows.iter()
            .filter(|row| (row["status"] == "validated") == proven)
            .filter_map(|row| rank(row["severity"].as_str()?))
            .max()
    };
    let proven = worst(true).filter(|_| result["vulnerable"] == true)?;
    RANKS
        .get(proven)
        .copied()
        .filter(|_| worst(false) <= Some(proven))
}

/// Checks that say yes only to what the server did each time it was asked: an error of its
/// database that comes with the quote mark and not without it, or an answer that follows a
/// condition with new numbers three times.
const SEEN_EACH_TIME: [&str; 2] = ["sqli", "nosqli"];

/// Whether a probe's result says it ACTIVELY PROVED impact, not just read an
/// offline signal, so the scan can persist it Confirmed without a model session.
/// Four shapes carry that proof: the probes that fold an active send into a
/// top-level `verdict` (csrf, ssrf, open_redirect) report `verdict:"confirmed"`
/// only when their guarded send reproduced the vuln (and then `vulnerable` is
/// true); noauth_probe proves over a raw socket and reports `brokenAuth:true` only in
/// that proven case; a probe with finding rows calls the proven ones `validated`
/// ([`proven_severity`]); and a row that is `evaluated` holds the result of a random sum
/// between two random marks, which no page shows unless it did the sum, or `injected`: a header
/// with the number of that one request, or a script with it at the start of the body, where a
/// split header puts it. An offline-only or
/// production (capture-not-send) run leaves `verdict:"candidate"` and is not promoted.
/// [`SEEN_EACH_TIME`] has the checks whose hit is a proof by itself.
pub fn probe_confirmed(result: &str) -> bool {
    let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(result) else {
        return false;
    };
    if fields.get("verdict").and_then(Value::as_str) == Some("confirmed") {
        return fields.get("vulnerable") == Some(&Value::Bool(true));
    }
    if SEEN_EACH_TIME
        .iter()
        .any(|hit| fields.get(*hit) == Some(&Value::Bool(true)))
    {
        return true;
    }
    let rows = fields.get("results").and_then(Value::as_array);
    // The answer did the sum, or it has a header that only this request can have written.
    let did = |row: &Value| row["evaluated"] == true || row["injected"] == true;
    // `vulnerable` of a burst says that something moved once for each call of it.
    let moved =
        fields.get("fired").is_some() && fields.get("vulnerable") == Some(&Value::Bool(true));
    fields.get("brokenAuth") == Some(&Value::Bool(true))
        || moved
        || rows.is_some_and(|rows| rows.iter().any(did))
        || proven_severity(result).is_some()
}

#[cfg(test)]
mod tests {
    use super::super::checks::MACHINE_CHECKS;
    use super::super::log::machine_finding;
    use super::super::{Phase, ScanAction, ScanRun};
    use super::*;
    use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
    use rever_tools_api::utils::{ToolResult, ok};

    #[test]
    fn a_check_whose_requests_were_held_is_missed_and_not_clean() {
        use rever_core::traffic::{RequestPatch, TrafficStore};
        use rever_scope::fence::{OwnSiteScan, judge_tools, set_own_site_scan};
        use std::sync::Mutex;

        let _serial = crate::intercept::fence_serial();
        let _own = super::super::own_hosts_for_test(&["notes.own-site.test"]);
        let mut store = TrafficStore::default();
        let json = [("Content-Type".to_owned(), "application/json".to_owned())];
        let request = RequestPatch {
            request_id: "r".to_owned(),
            url: Some("https://notes.own-site.test/api/orders".to_owned()),
            method: Some("POST".to_owned()),
            request_headers: Some(json.into()),
            request_post_data: Some(r#"{"q":"shoes"}"#.to_owned()),
            ..Default::default()
        };
        store.upsert(request, 1);
        let context = Arc::new(rever_tools_api::tool::ToolContext::new(
            Arc::new(Mutex::new(store)),
            Arc::new(rever_tools_api::tool::NoBrowser),
            std::env::temp_dir(),
        ));
        let tools = [
            "payload_probe",
            "crlf_test",
            "ssti_probe",
            "sqli_probe",
            "nosqli_probe",
            "cmd_probe",
        ];
        let probes = tools.map(|tool| Probe {
            endpoint: "POST https://notes.own-site.test/api/orders".to_owned(),
            tool,
            args: json!({ "requestId": "r", "param": "q" }),
            check: "sqli",
            severity: "high",
        });
        let registry = || {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            rever_tools_probe::register(&mut registry);
            registry
        };
        set_own_site_scan(Some(OwnSiteScan::Held));
        judge_tools();
        let outcomes = run_probes(
            &probes,
            &context,
            registry,
            &Arc::default(),
            None,
            |_, _, sent| assert_eq!(sent, 0),
        );
        set_own_site_scan(None);
        for (tool, outcome) in tools.iter().zip(outcomes) {
            let missed = outcome.expect_err(tool);
            assert!(
                missed.starts_with(rever_scope::own_send::NOT_SENT),
                "{tool}: {missed}"
            );
        }
    }

    /// The site was away while the checks ran. None of them is clean, and one line says so.
    #[test]
    fn checks_that_the_site_did_not_answer_are_one_line_of_the_report() {
        use rever_core::traffic::{RequestPatch, TrafficStore};
        use rever_ui_kit::i18n::Lang;

        let _serial = crate::intercept::fence_serial();
        let mut store = TrafficStore::default();
        let request = RequestPatch {
            request_id: "r".to_owned(),
            // Nobody listens on port 1.
            url: Some("http://127.0.0.1:1/search?q=a&t=k3yOfTheUser".to_owned()),
            method: Some("GET".to_owned()),
            ..Default::default()
        };
        store.upsert(request, 1);
        let context = Arc::new(ToolContext::new(
            Arc::new(Mutex::new(store)),
            Arc::new(rever_tools_api::tool::NoBrowser),
            std::env::temp_dir(),
        ));
        let checks = [
            ("cmdi", "cmd_probe"),
            ("crlf", "crlf_test"),
            ("nosqli", "nosqli_probe"),
            ("sqli", "sqli_probe"),
            ("xss", "payload_probe"),
        ];
        let endpoint = "GET http://127.0.0.1:1/search?q=a&t=k3yOfTheUser";
        let probes = checks.map(|(check, tool)| Probe {
            endpoint: endpoint.to_owned(),
            tool,
            args: json!({ "requestId": "r", "param": "q" }),
            check,
            severity: "high",
        });
        let registry = || {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            rever_tools_probe::register(&mut registry);
            registry
        };
        let outcomes = run_probes(
            &probes,
            &context,
            registry,
            &Arc::default(),
            None,
            |_, _, _| (),
        );
        assert!(outcomes.iter().all(is_silent), "{outcomes:?}");

        let mut scan = ScanRun::new("http://127.0.0.1:1/", 1, "full");
        scan.probe_checks = checks.map(|(check, _)| check).to_vec();
        scan.probe_params = vec![Some("q".to_owned()); checks.len()];
        scan.probe_plan = vec![ProbePlan {
            endpoint: endpoint.to_owned(),
            indices: (0..checks.len()).collect(),
            judged: false,
        }];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(outcomes);
        let line = "Not checked, since the site did not answer all requests: 5 (cmdi GET /search q, crlf GET /search q, nosqli GET /search q, sqli GET /search q, xss GET /search q). It refused the connection. No finding there does not mean that the place is safe.";
        assert_eq!(scan.notes(Lang::En), [line]);
        let korean = scan.notes(Lang::Ko);
        assert!(
            korean.len() == 1
                && korean[0].contains("점검이 5개")
                && korean[0].contains("연결을 거부했습니다"),
            "{korean:?}"
        );
        scan.set_report(Ok("# Findings".to_owned()), Lang::En);
        assert!(
            scan.report.starts_with(&format!("> {line}\n")),
            "{}",
            scan.report
        );
    }

    #[test]
    fn each_reason_for_no_answer_has_a_sentence_of_its_own() {
        let sentences = [
            "호스트 이름을 찾지 못했습니다.",
            "사이트가 연결을 거부했습니다.",
            "제한 시간 안에 응답이 오지 않았습니다.",
            "연결이 끊겼습니다.",
            "HTTP 429나 502나 503이나 504로 응답했습니다.",
            "리디렉션이 끝나지 않았습니다.",
            "모두 HTTP 403으로 응답했습니다. 앞에 방화벽이 있거나 로그인이 끝났을 수 있습니다.",
        ];
        assert_eq!(sentences.len(), rever_tools_http::SILENCE.len());
        let mut scan = ScanRun::new("http://127.0.0.1:1/", 1, "full");
        for (why, sentence) in rever_tools_http::SILENCE.into_iter().zip(sentences) {
            let why = format!("Could not tell: 1 of 1 requests had no answer ({why}).");
            scan.silent = vec![("xss GET /s q".to_owned(), why)];
            let notes = scan.notes(rever_ui_kit::i18n::Lang::Ko);
            let said = format!("점검이 1개 있습니다(xss GET /s q). {sentence} 그곳에");
            assert!(notes[0].contains(&said), "{notes:?}");
        }
    }

    /// A check that says what it is told.
    struct Says;

    impl Tool for Says {
        fn def(&self) -> ToolDef {
            ToolDef::new("sqli_probe", "Says it.", json!({ "type": "object" }))
        }

        fn call<'a>(&'a self, _: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
            Box::pin(async move { ok(args.to_string()) })
        }
    }

    #[test]
    fn a_check_with_part_of_its_answers_is_not_clean_and_what_it_found_stays() {
        let part = "1 of 2 requests had no answer (connection failed).";
        let sign = json!([{ "status": "candidate" }]);
        let rows = [
            ("sqli", json!({ "vulnerable": false }), true),
            (
                "sqli",
                json!({ "unanswered": part, "vulnerable": false }),
                false,
            ),
            (
                "sqli",
                json!({ "unanswered": part, "vulnerable": true }),
                true,
            ),
            (
                "sqli",
                json!({ "unanswered": part, "vulnerable": false, "findings": sign }),
                true,
            ),
            // Nothing records what a race check only suspects.
            (
                "race",
                json!({ "unanswered": part, "vulnerable": false, "findings": sign }),
                false,
            ),
        ];
        let probes = rows.clone().map(|(check, args, _)| Probe {
            endpoint: "GET http://a.test/".to_owned(),
            tool: "sqli_probe",
            args,
            check,
            severity: "high",
        });
        let registry = || {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            registry.register(Says);
            registry
        };
        let context = Arc::new(ToolContext::for_tests());
        let outcomes = run_probes(
            &probes,
            &context,
            registry,
            &Arc::default(),
            None,
            |_, _, _| (),
        );
        for ((check, says, stands), outcome) in rows.iter().zip(outcomes) {
            let expected = if *stands {
                Ok(says.to_string())
            } else {
                Err(part.to_owned())
            };
            assert_eq!(outcome, expected, "{check}");
        }
    }

    /// A check that says how many ran at the same time, itself too.
    struct Beside(&'static str);

    impl Tool for Beside {
        fn def(&self) -> ToolDef {
            ToolDef::new(self.0, "Counts.", json!({ "type": "object" }))
        }

        fn call<'a>(&'a self, _: &'a ToolContext, _: Value) -> BoxFuture<'a, ToolResult> {
            static NOW: AtomicUsize = AtomicUsize::new(0);
            Box::pin(async move {
                let first = NOW.fetch_add(1, Ordering::SeqCst) + 1;
                std::thread::sleep(std::time::Duration::from_millis(30));
                ok(first.max(NOW.fetch_sub(1, Ordering::SeqCst)).to_string())
            })
        }
    }

    /// What another check sends would count as the effect of a call of the burst.
    #[test]
    fn nothing_runs_beside_a_race_check() {
        let registry = || {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            registry.register(Beside("noauth_probe"));
            registry.register(Beside("race_probe"));
            registry
        };
        let checks = ["broken_auth", "race", "broken_auth", "broken_auth", "race"];
        let probes = checks.map(|check| Probe {
            endpoint: "POST http://a.test/pay".to_owned(),
            tool: ["noauth_probe", "race_probe"][usize::from(check == "race")],
            args: json!({}),
            check,
            severity: "high",
        });
        let context = Arc::new(ToolContext::for_tests());
        let stop = Arc::default();
        let outcomes = run_probes(&probes, &context, registry, &stop, None, |_, _, _| ());
        for at in [1, 4] {
            assert_eq!(outcomes[at], Ok("1".to_owned()), "{outcomes:?}");
        }
    }

    /// A check that sends two requests and says it hit when their answers differ.
    struct TwoRequests;

    impl Tool for TwoRequests {
        fn def(&self) -> ToolDef {
            ToolDef::new("sqli_probe", "Compares.", json!({ "type": "object" }))
        }

        fn call<'a>(&'a self, _: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
            Box::pin(async move {
                let request = rever_tools_http::RequestSpec {
                    url: args["url"].as_str().unwrap().to_owned(),
                    method: "GET".to_owned(),
                    ..Default::default()
                };
                let limit = std::time::Duration::from_secs(20);
                let first = rever_tools_http::send(&request, limit).await.status;
                let second = rever_tools_http::send(&request, limit).await.status;
                ok(json!({ "sqli": first != second }).to_string())
            })
        }
    }

    /// A check that reads the captured call and sends nothing.
    struct NoRequest;

    impl Tool for NoRequest {
        fn def(&self) -> ToolDef {
            ToolDef::new("jwt_probe", "Reads.", json!({ "type": "object" }))
        }

        fn call<'a>(&'a self, _: &'a ToolContext, _: Value) -> BoxFuture<'a, ToolResult> {
            Box::pin(async { ok(r#"{"vulnerable": false}"#) })
        }
    }

    /// The scan holds its limits for as long as it runs, so it may not end before the last
    /// check has sent.
    #[test]
    fn a_stopped_scan_sends_no_further_request_and_ends_after_its_checks() {
        use std::io::{Read as _, Write as _};

        let _serial = crate::intercept::fence_serial();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", server.local_addr().unwrap());
        let endpoint = format!("GET {url}");
        // Four threads take one after the other.
        let probes = Vec::from_iter((0..8).map(|at| Probe {
            endpoint: endpoint.clone(),
            tool: ["sqli_probe", "jwt_probe"][at % 2],
            args: json!({ "url": url }),
            check: "sqli",
            severity: "high",
        }));
        let mut scan = ScanRun::new(&url, 1, "full");
        scan.probe_checks = vec!["sqli"; 8];
        scan.probe_plan = vec![ProbePlan {
            endpoint,
            indices: (0..8).collect(),
            judged: false,
        }];
        scan.phase = Phase::Probing;
        let context = ToolContext::new(
            Arc::default(),
            Arc::new(rever_tools_api::tool::NoBrowser),
            std::env::temp_dir(),
        );
        let registry = || {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            registry.register(TwoRequests);
            registry.register(NoRequest);
            registry
        };
        let (wake, woken) = std::sync::mpsc::channel();
        scan.run_probes(probes, Arc::new(context), registry, move || {
            wake.send(()).unwrap();
        });
        let pump = |scan: &mut ScanRun| scan.pump(&mut |_| Err("no session".to_owned()), &[]);

        // Every thread waits for the answer to its first request when the user stops.
        let waiting = Vec::from_iter((0..4).map(|_| server.accept().unwrap().0));
        scan.stop();
        assert_eq!((pump(&mut scan), pump(&mut scan)), (vec![], vec![]));
        assert!(scan.running());

        for mut socket in waiting {
            let _ = socket.read(&mut [0; 1024]).unwrap();
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            socket.write_all(answer).unwrap();
        }
        woken
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        server.set_nonblocking(true).unwrap();
        assert!(server.accept().is_err(), "a request came after the stop");
        // No hit from a check that has one of its two answers. The three that send nothing
        // were done, and the other five count as not run.
        let mut actions = pump(&mut scan);
        actions.extend(pump(&mut scan));
        assert_eq!(actions, [ScanAction::ExportReport]);
        assert_eq!(scan.missed, 5);
    }

    #[test]
    fn a_check_takes_its_turn_after_the_pause_and_not_in_it() {
        let url = "http://127.0.0.1:1/";
        let pause = Arc::new(SitePause::new(url));
        pause.answered(rever_scope::site_pause::Answer {
            url,
            sent_ms: crate::app::now_ms(),
            status: 429,
            retry_after: Some("1"),
            is_page: false,
        });
        // It sends nothing, so no request of it waits.
        let probe = Probe {
            endpoint: format!("GET {url}"),
            tool: "sqli_probe",
            args: json!({}),
            check: "sqli",
            severity: "high",
        };
        let registry = || {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            registry.register(Says);
            registry
        };
        let context = Arc::new(ToolContext::for_tests());
        let (began, stop) = (Instant::now(), Arc::default());
        run_probes(
            &[probe],
            &context,
            registry,
            &stop,
            Some(&pause),
            |_, ms, _| {
                assert!(ms < 700, "the pause is in its time: {ms} ms");
            },
        );
        assert!(began.elapsed().as_millis() >= 900, "it did not wait");
    }

    #[test]
    fn a_scan_that_is_stopped_while_its_checks_wait_for_the_site_ends_at_once() {
        let _serial = crate::intercept::fence_serial();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", server.local_addr().unwrap());
        let probe = Probe {
            endpoint: format!("GET {url}"),
            tool: "sqli_probe",
            args: json!({ "url": url }),
            check: "sqli",
            severity: "high",
        };
        let mut scan = ScanRun::new(&url, 1, "full");
        // The checks that run beside the sessions.
        scan.phase = Phase::Workers;
        scan.early = Some(Early {
            probes: vec![probe.clone()],
            sources: Vec::new(),
            outcomes: Vec::new(),
            asked_again: Default::default(),
            running: true,
        });
        scan.site_pause.answered(rever_scope::site_pause::Answer {
            url: &url,
            sent_ms: crate::app::now_ms(),
            status: 429,
            retry_after: Some("60"),
            is_page: false,
        });
        let context = ToolContext::new(
            Arc::default(),
            Arc::new(rever_tools_api::tool::NoBrowser),
            std::env::temp_dir(),
        );
        let registry = || {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            registry.register(TwoRequests);
            registry
        };
        let (wake, woken) = std::sync::mpsc::channel();
        scan.run_probes(vec![probe], Arc::new(context), registry, move || {
            wake.send(()).unwrap();
        });
        let second = std::time::Duration::from_secs(1);
        assert!(woken.recv_timeout(second).is_err(), "it did not wait");
        scan.stop();
        woken.recv_timeout(10 * second).unwrap();
        server.set_nonblocking(true).unwrap();
        assert!(server.accept().is_err(), "a request came in the pause");
        let mut pump = || scan.pump(&mut |_| Err("no session".to_owned()), &[]);
        let mut actions = pump();
        actions.extend(pump());
        assert_eq!(actions, [ScanAction::ExportReport]);
    }

    /// What each check answers when it has proven something and when it has not: whether the
    /// record is confirmed, and with which severity it goes to the store.
    #[test]
    fn a_result_is_proven_only_when_it_says_so_itself() {
        let rows = [
            (
                "broken_auth",
                r#"{"brokenAuth": true, "note": "a GARBAGE credential is served the owner's resource. Broken auth (API2) confirmed over a raw socket.", "results": [{"label": "baseline", "status": 200, "bytes": 1563}, {"label": "noauth", "status": 303, "bytes": 0}, {"label": "garbage", "status": 200, "bytes": 1563}]}"#,
                (true, "high"),
            ),
            (
                "broken_auth",
                r#"{"brokenAuth": false, "note": "Not proven: compare the two answers.", "results": [], "vulnerable": false, "findings": [{"title": "The call may work without a valid session", "status": "candidate", "severity": "medium"}]}"#,
                (false, "medium"),
            ),
            (
                "idor",
                r#"{"bola": true, "note": "cross-tenant", "results": [{"label": "owner", "status": 200, "bytes": 90}]}"#,
                (false, "high"),
            ),
            // The value of the sum stands in the answer, and only the sum in the request.
            (
                "cmdi",
                r#"{"cmdi": true, "contexts": ["semicolon"], "note": "Command injection confirmed", "results": [{"context": "single-quote", "status": 200, "evaluated": false, "preview": ""}, {"context": "semicolon", "status": 200, "evaluated": true, "preview": "zk3x9az10403zk3x9az"}]}"#,
                (true, "critical"),
            ),
            (
                "cmdi",
                r#"{"cmdi": false, "contexts": [], "note": "No context let the shell execute", "results": [{"context": "semicolon", "status": 200, "evaluated": false, "preview": ""}]}"#,
                (false, "critical"),
            ),
            (
                "ssti",
                r#"{"ssti": true, "engines": ["jinja2/twig"], "note": "SSTI confirmed", "results": [{"engine": "velocity", "status": 200, "evaluated": false, "preview": ""}, {"engine": "jinja2/twig", "status": 200, "evaluated": true, "preview": "zk3x9az10403zk3x9az"}]}"#,
                (true, "high"),
            ),
            (
                "ssti",
                r#"{"ssti": false, "engines": [], "note": "No engine evaluated the payload", "results": [{"engine": "velocity", "status": 200, "evaluated": false, "preview": ""}]}"#,
                (false, "high"),
            ),
            (
                "sqli",
                r#"{"sqli": true, "contexts": ["boolean"], "difference": "status", "note": "SQL injection confirmed", "results": [{"context": "bool-true", "status": 200, "preview": ""}]}"#,
                (true, "critical"),
            ),
            (
                "sqli",
                r#"{"sqli": false, "contexts": [], "difference": null, "note": "No database error", "results": [{"context": "bool-true", "status": 200, "preview": ""}]}"#,
                (false, "critical"),
            ),
            (
                "nosqli",
                r#"{"nosqli": true, "contexts": ["operator"], "difference": "status", "note": "NoSQL/Cypher injection confirmed", "results": [{"context": "op-true", "status": 200, "preview": ""}]}"#,
                (true, "critical"),
            ),
            (
                "xss",
                r#"{"count": 1, "reflections": [{"payload": "<b>", "status": 200, "reflectedRaw": true, "contextHint": "html"}]}"#,
                (false, "medium"),
            ),
            (
                "crlf",
                r#"{"vulnerable": true, "results": [{"payload": "\r\nX-Injected: 1", "status": 200, "injectedHeaderPresent": true, "injected": true}]}"#,
                (true, "medium"),
            ),
            // The header came, and nobody can say that it is of that request.
            (
                "crlf",
                r#"{"vulnerable": false, "findings": [{"tag": "crlf", "severity": "low", "category": "vuln", "status": "candidate"}], "results": [{"payload": "\r\nX-Injected: yes", "status": 200, "injectedHeaderPresent": true, "injected": false}]}"#,
                (false, "low"),
            ),
            (
                "ssrf",
                r#"{"vulnerable": true, "verdict": "confirmed", "param": "url", "severity": "high", "active": {"sent": true, "requests": 3}}"#,
                (true, "high"),
            ),
            (
                "ssrf",
                r#"{"vulnerable": false, "verdict": "candidate", "param": "url", "severity": "medium", "active": {"sent": false}}"#,
                (false, "high"),
            ),
            (
                "open_redirect",
                r#"{"vulnerable": true, "verdict": "confirmed", "param": "next", "severity": "medium", "active": {"sent": true, "redirectKind": "location", "offsite": true}}"#,
                (true, "medium"),
            ),
            (
                "csrf",
                r#"{"vulnerable": true, "verdict": "confirmed", "endpoint": {"method": "POST"}, "findings": [{"tag": "csrf", "severity": "high", "category": "vuln", "status": "validated"}]}"#,
                (true, "medium"),
            ),
            (
                "csrf",
                r#"{"vulnerable": false, "verdict": "candidate", "endpoint": {"method": "POST"}, "findings": [{"tag": "csrf", "severity": "low", "category": "vuln", "status": "candidate"}]}"#,
                (false, "low"),
            ),
            // `vulnerable` is also true for a row that is only a candidate.
            (
                "cors",
                r#"{"vulnerable": true, "active": {"sent": true, "acac": true}, "findings": [{"tag": "cors_reflect_credentials", "severity": "high", "category": "vuln", "status": "validated"}], "findingsCount": 1}"#,
                (true, "high"),
            ),
            (
                "cors",
                r#"{"vulnerable": true, "active": {"sent": false}, "findings": [{"tag": "cors_reflect_credentials", "severity": "high", "category": "vuln", "status": "candidate"}], "findingsCount": 1}"#,
                (false, "high"),
            ),
            // Proven, and less than the worst that the check looks for.
            (
                "cors",
                r#"{"vulnerable": true, "active": {"sent": true}, "findings": [{"tag": "cors_null_origin", "severity": "medium", "category": "vuln", "status": "validated"}], "findingsCount": 1}"#,
                (true, "medium"),
            ),
            (
                "websocket",
                r#"{"vulnerable": true, "active": {"sent": true, "status": 101, "completed": true}, "findings": [{"tag": "cswsh", "severity": "high", "category": "vuln", "status": "validated"}, {"tag": "ws_cleartext", "severity": "medium", "category": "vuln", "status": "validated"}], "findingsCount": 2}"#,
                (true, "high"),
            ),
            // What it proves is not the worst it claims.
            (
                "websocket",
                r#"{"vulnerable": true, "active": {"sent": false}, "findings": [{"tag": "cswsh", "severity": "high", "category": "vuln", "status": "candidate"}, {"tag": "ws_cleartext", "severity": "medium", "category": "vuln", "status": "validated"}], "findingsCount": 2}"#,
                (false, "high"),
            ),
            (
                "xxe",
                r#"{"vulnerable": true, "active": [{"stage": "file_read", "sent": true}], "findings": [{"tag": "xxe_file_read", "severity": "critical", "category": "vuln", "status": "validated"}], "findingsCount": 1}"#,
                (true, "high"),
            ),
            (
                "xxe",
                r#"{"vulnerable": true, "active": [{"stage": "detect", "sent": true}], "findings": [{"tag": "xxe_external_entity", "severity": "high", "category": "vuln", "status": "candidate"}], "findingsCount": 1}"#,
                (false, "high"),
            ),
            (
                "graphql",
                r#"{"vulnerable": true, "active": [{"probe": "introspection", "sent": true}], "findings": [{"tag": "graphql_introspection", "severity": "medium", "category": "vuln", "status": "validated"}, {"tag": "graphql_field_authz", "severity": "medium", "category": "vuln", "status": "candidate"}, {"tag": "graphql_dangerous_operations", "severity": "low", "category": "info", "status": "candidate"}], "findingsCount": 3}"#,
                (true, "medium"),
            ),
            (
                "graphql",
                r#"{"vulnerable": true, "active": [{"probe": "depth", "sent": true}], "findings": [{"tag": "graphql_no_depth_limit", "severity": "medium", "category": "vuln", "status": "candidate"}], "findingsCount": 1}"#,
                (false, "medium"),
            ),
            (
                "cache_poison",
                r#"{"vulnerable": true, "findingsCount": 1, "headerProbed": "X-Forwarded-Host", "findings": [{"header": "X-Forwarded-Host", "severity": "high", "status": "validated", "note": "served from the cache"}]}"#,
                (true, "high"),
            ),
            (
                "cache_poison",
                r#"{"vulnerable": false, "findingsCount": 1, "headerProbed": "X-Forwarded-Host", "findings": [{"header": "X-Forwarded-Host", "severity": "medium", "status": "candidate", "note": "reflected"}]}"#,
                (false, "medium"),
            ),
            (
                "jwt",
                r#"{"vulnerable": true, "issues": ["secret recovered"], "findings": [{"tag": "jwt_weak_secret", "severity": "critical", "status": "validated", "kind": "user"}]}"#,
                (true, "high"),
            ),
            (
                "jwt",
                r#"{"vulnerable": false, "issues": ["no exp"], "findings": [{"tag": "jwt_exp_missing", "severity": "medium", "status": "candidate", "kind": "user"}]}"#,
                (false, "medium"),
            ),
            // Something moved once for each call.
            (
                "race",
                r#"{"vulnerable": true, "fired": true, "note": "the balance moved 15 times", "fired_count": 15, "successes": 15, "rejects": 0, "results": [{"status": 200, "length": 29}]}"#,
                (true, "high"),
            ),
            (
                "race",
                r#"{"vulnerable": false, "fired": true, "note": "none was rejected", "fired_count": 15, "successes": 15, "rejects": 0, "findings": [{"severity": "medium", "status": "candidate"}]}"#,
                (false, "medium"),
            ),
            // These have no word for a proven row, `confirmed` says that a request was sent.
            (
                "file_upload",
                r#"{"vulnerable": true, "findingsCount": 1, "offline": {"filename": "shell.php", "confirmed": true}, "active": [{"variant": "php", "accepted": true, "confirmed": true, "severity": "critical"}], "findings": [{"stage": "offline", "variant": "php", "severity": "critical", "note": "accepted"}]}"#,
                (false, "high"),
            ),
            (
                "oauth",
                r#"{"vulnerable": true, "summary": "1 issue(s): pkce_missing", "findingsCount": 1, "findings": [{"issue": "pkce_missing", "severity": "medium", "confirmed": true, "note": "PKCE is missing"}]}"#,
                (false, "high"),
            ),
            (
                "host_header",
                r#"{"vulnerable": true, "findingsCount": 1, "active": [{"header": "Host", "status": 200, "confirmed": true, "severity": "high"}], "findings": [{"header": "Host", "stage": "active", "severity": "high", "note": "reflected into a link"}]}"#,
                (false, "high"),
            ),
            (
                "access_control",
                r#"{"vulnerable": true, "verdict": "confirmed", "url": "http://a.test/desk", "opened": [{"address": "/desk", "opensAs": "/Desk", "status": 200}]}"#,
                (true, "high"),
            ),
            (
                "http_smuggling",
                r#"{"vulnerable": true, "findingsCount": 1, "active": [{"technique": "CL.TE", "vulnerable": true}], "findings": [{"endpoint": "http://a.test/", "technique": "CL.TE", "severity": "critical", "note": "late answer"}]}"#,
                (false, "critical"),
            ),
        ];
        for (check, result, expected) in rows {
            let confirmed = probe_confirmed(result);
            let fired = probe_fired(result) == Some(true);
            let url = "http://127.0.0.1:8099/a";
            let record = machine_finding(check, "GET", url, None, result, fired, confirmed);
            assert_eq!(
                (confirmed, &*record.severity),
                expected,
                "{check}: {result}"
            );
        }
        for check in MACHINE_CHECKS {
            assert!(rows.iter().any(|row| row.0 == check), "{check} has no row");
        }
    }
}
