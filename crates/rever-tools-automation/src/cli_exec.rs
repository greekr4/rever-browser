//! Compiling captured requests into a site
//! CLI, the recording window of `cli_arm`, and running one saved command.
//!
//! Every request leaves from the page of the tab: a command with an extract through a
//! script of its own, any other through [`TabSender`], the repeater's fetch.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rever_cli_spec::calls::body_to_compile;
use rever_cli_spec::cli_spec::{
    CapturedCall, CliCommand, CliData, CliEffect, CliExtract, CompileOptions, ExtractSpec,
    OUTCOME_UNKNOWN, Record, body_kind, build_cli_request, build_extract_expression,
    compile_counted, parse_extract, present_raw_body, run_effect, run_gate, scrub_extract_items,
    scrub_secrets,
};
use rever_core::call_kind::{CallKind, call_kind};
use rever_core::traffic::{ListFilter, MAX_ENTRIES, site_call};
use rever_scope::own_send::{Outgoing, refusal};
use rever_scope::scope::{PageFetch, same_origin, scope_block_for_url};
use rever_tools_api::caller::{AgentId, is_external, is_scans, sender};
use rever_tools_api::tool::{BoxFuture, Browser, ToolContext, unsupported};
use rever_tools_http::repeater::{build_eval_expression_with, page_of_site};
use rever_tools_http::request_spec::RequestSpec;
use serde::Serialize;
use serde_json::{Number, Value, json};
use url::Url;

use crate::js::{js_truthy, now_ms};
use crate::lock;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CliRunResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<Number>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// True when an HTML body was shortened so the page is not the result.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub body_cut: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<Record<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched: Option<Number>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl CliRunResult {
    fn failed(error: impl Into<String>) -> Self {
        Self {
            error: Some(error.into()),
            ..Self::default()
        }
    }
}

/// `Err` is the message of the error `compileCli` throws.
pub fn compile_captured(
    ctx: &ToolContext,
    ids: &[String],
    opts: &CompileOptions,
) -> Result<CliData, String> {
    compile_captured_counted(ctx, ids, opts).map(|(data, _)| data)
}

/// [`compile_captured`], and the request ids of each endpoint that did not fit into the CLI.
pub(crate) fn compile_captured_counted(
    ctx: &ToolContext,
    ids: &[String],
    opts: &CompileOptions,
) -> Result<(CliData, Vec<Vec<String>>), String> {
    let traffic = lock(&ctx.traffic);
    let mut calls: Vec<CapturedCall> = Vec::new();
    let mut cut: Vec<&String> = Vec::new();
    for id in ids {
        let Some(row) = traffic.get(id) else { continue };
        if row.check_body_is_whole().is_err() {
            cut.push(id);
        }
        let headers = row.request_headers.as_ref();
        calls.push(CapturedCall {
            request_id: row.request_id.clone(),
            method: row.method.clone(),
            url: row.url.clone(),
            // A command runs one request to its answer: a stream and a socket have none.
            kind: call_kind(row)
                .filter(|kind| !kind.is_open_ended())
                .unwrap_or_default(),
            resource_type: Some(row.resource_type.clone()),
            status: row.status,
            held: row.held_by_fence(),
            mime_type: row.mime_type.clone(),
            request_headers: headers.map(|headers| headers.clone().into_iter().collect()),
            request_post_data: body_to_compile(row),
            response_body: match row.response_body_base64 {
                Some(true) => None,
                _ => row.response_body.clone(),
            },
        });
    }
    drop(traffic);
    let (mut data, left_out) = compile_counted(&calls, opts)?;
    for command in &mut data.commands {
        if command
            .evidence_request_ids
            .iter()
            .any(|id| cut.contains(&id))
        {
            command.desc.push_str(
                " The capture does not have the whole body of one of these calls, so its fields are not read and flags can be missing.",
            );
        }
    }
    Ok((data, left_out))
}

#[derive(Clone, Copy)]
struct ArmWindow {
    started_at: u64,
    stopped_at: Option<u64>,
    /// The page the caller was on at the start, by the id that captured requests carry and
    /// by the number of its tab; `None` when the engine does not say.
    tab: Option<(u64, u32)>,
}

/// The recording windows of `cli_arm`, one for each caller: agents that work at the same
/// time must not end each other's.
#[derive(Default)]
pub struct CliArm(Mutex<HashMap<Option<AgentId>, ArmWindow>>);

/// How many calls of a window are listed.
const MAX_ARMED: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmAction {
    Start,
    Stop,
    List,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArmedCall {
    pub request_id: String,
    pub method: String,
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArmState {
    pub recording: bool,
    pub started_at: Option<u64>,
    pub stopped_at: Option<u64>,
    pub requests: Vec<ArmedCall>,
    /// Says when calls may be missing in `requests`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub async fn arm_cli(ctx: &ToolContext, action: ArmAction) -> ArmState {
    let caller = sender();
    let started = match action {
        ArmAction::Start => Some(ArmWindow {
            tab: active_page(ctx).await,
            started_at: now_ms(),
            stopped_at: None,
        }),
        _ => None,
    };
    let window = {
        let arm = ctx.state::<CliArm>();
        let mut armed = lock(&arm.0);
        if let Some(window) = started {
            armed.insert(caller.clone(), window);
        }
        let window = armed.get_mut(&caller);
        window.map(|window| {
            if action == ArmAction::Stop && window.stopped_at.is_none() {
                window.stopped_at = Some(now_ms());
            }
            *window
        })
    };
    let (mut requests, full) = window.map_or_else(Default::default, |window| {
        (calls_in_window(ctx, window), log_was_full(ctx, window))
    });
    let older = requests.len().saturating_sub(MAX_ARMED);
    requests.truncate(MAX_ARMED);
    let mut notes = Vec::new();
    if older > 0 {
        notes.push(format!(
            "Only the newest {MAX_ARMED} calls are listed. {older} older ones of this window are left out."
        ));
    }
    if full {
        notes.push(
            "The log of requests was full, so the first calls of this window may be missing."
                .to_owned(),
        );
    }
    if let Some((_, number)) = window.and_then(|window| window.tab)
        && requests.is_empty()
    {
        notes.push(format!(
            "This window holds only the calls of tab t{number}. To record another tab, select it and start again."
        ));
    }
    ArmState {
        recording: window.is_some_and(|window| window.stopped_at.is_none()),
        started_at: window.map(|window| window.started_at),
        stopped_at: window.and_then(|window| window.stopped_at),
        requests,
        note: (!notes.is_empty()).then(|| notes.join(" ")),
    }
}

/// The page a call without a tab works in: the one a scan worker holds, else the one in front.
async fn active_page(ctx: &ToolContext) -> Option<(u64, u32)> {
    let tabs = ctx.browser.tabs().await.ok()?;
    let held = tabs.iter().find(|tab| tab.held);
    let page = held.or_else(|| tabs.iter().find(|tab| tab.active))?;
    Some((page.id, page.number)).filter(|(id, _)| *id != 0)
}

/// Whether the store had to drop rows and holds none from before the window.
fn log_was_full(ctx: &ToolContext, window: ArmWindow) -> bool {
    let traffic = lock(&ctx.traffic);
    let all = traffic.list(&ListFilter {
        limit: Some(usize::MAX),
        ..ListFilter::default()
    });
    all.len() >= MAX_ENTRIES
        && all
            .last()
            .is_some_and(|row| row.started_at >= window.started_at)
}

/// Every call of the window, newest first.
fn calls_in_window(ctx: &ToolContext, window: ArmWindow) -> Vec<ArmedCall> {
    let end = window.stopped_at.unwrap_or(u64::MAX);
    let traffic = lock(&ctx.traffic);
    let rows = traffic.list(&ListFilter {
        tab_id: window.tab.map(|(id, _)| id),
        since: Some(window.started_at),
        limit: Some(usize::MAX),
        ..ListFilter::default()
    });
    let mut out = Vec::new();
    for row in rows {
        if row.started_at > end {
            continue;
        }
        // A command runs one HTTP request, so a socket is none to keep.
        if site_call(row).is_none_or(|kind| kind == CallKind::WebSocket)
            || Url::parse(&row.url).is_err()
        {
            continue;
        }
        out.push(ArmedCall {
            request_id: row.request_id.clone(),
            method: row.method.clone(),
            url: row.url.clone(),
        });
    }
    out
}

/// `URL.origin` as text: an opaque origin is "null", so two of them compare equal.
fn origin_of(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// Header values copied into the request only. Never returned to the model.
pub fn session_header_values(ctx: &ToolContext, origin: &str, names: &[String]) -> Record<String> {
    let mut found: Record<String> = Record::new();
    if names.is_empty() {
        return found;
    }
    let Ok(base) = Url::parse(origin) else {
        return found;
    };
    let mut want: Vec<String> = names.iter().map(|name| name.to_lowercase()).collect();
    want.sort();
    want.dedup();
    // `URL.host`: the port is part of it unless it is the scheme's default.
    let host = match (base.host_str(), base.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_owned(),
        (None, _) => String::new(),
    };
    let traffic = lock(&ctx.traffic);
    let rows = traffic.list(&ListFilter {
        host: Some(host),
        limit: Some(200),
        ..ListFilter::default()
    });
    for row in rows {
        match Url::parse(&row.url) {
            Ok(url) if origin_of(&url) == origin_of(&base) => {}
            _ => continue,
        }
        for (key, value) in row.request_headers.iter().flatten() {
            let lower = key.to_lowercase();
            if !want.contains(&lower) || value.is_empty() || found.contains_key(&lower) {
                continue;
            }
            found.insert(lower, value.clone());
        }
        if found.len() == want.len() {
            break;
        }
    }
    found
}

// ── Sending one request ─────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendRequest {
    pub url: String,
    pub method: String,
    pub headers: Record<String>,
    pub body: Option<String>,
}

/// The part of the repeater's response a CLI run reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendResponse {
    /// 0 when no response arrived.
    pub status: u16,
    pub body: String,
    /// The body was cut at the sender's size cap.
    pub body_truncated: bool,
    /// The request was sent, or may have been, and failed: a network error or a
    /// timeout. A run of a write command then reports `action_outcome_unknown`.
    pub error: Option<String>,
}

/// Sends one request the way the repeater does. `Err` is a refusal before
/// anything was sent (out of scope, no page to send from).
pub trait RequestSender: Send + Sync {
    fn send<'a>(
        &'a self,
        page: &'a dyn Browser,
        request: &'a SendRequest,
    ) -> BoxFuture<'a, Result<SendResponse, String>>;
}

/// The sender CLI runs use.
pub struct SenderSlot(Mutex<Arc<dyn RequestSender>>);

impl Default for SenderSlot {
    fn default() -> Self {
        Self(Mutex::new(Arc::new(TabSender)))
    }
}

impl SenderSlot {
    pub fn set(&self, sender: Arc<dyn RequestSender>) {
        *lock(&self.0) = sender;
    }

    pub fn get(&self) -> Arc<dyn RequestSender> {
        lock(&self.0).clone()
    }
}

/// How much of a response body a run reads, as the Repeater panel does.
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Sends from a page of the site: its cookies go along, and none of them comes back.
pub struct TabSender;

impl RequestSender for TabSender {
    fn send<'a>(
        &'a self,
        page: &'a dyn Browser,
        request: &'a SendRequest,
    ) -> BoxFuture<'a, Result<SendResponse, String>> {
        Box::pin(async move {
            if let Some(blocked) = scope_block_for_url(Some(&request.url)) {
                return Err(blocked);
            }
            // The request hook holds what the page may not send, but the page would read
            // its 204 as an answer. It also counts what goes out.
            let body = request.body.as_deref();
            let outgoing = Outgoing::new(&request.method, &request.url, &request.headers, body);
            if is_scans()
                && let Some(refusal) = refusal(&outgoing)
            {
                return Err(refusal);
            }
            let spec = RequestSpec {
                url: request.url.clone(),
                method: request.method.clone(),
                headers: request.headers.clone(),
                body: request.body.clone(),
                binary_body: None,
            };
            // The page cannot show where a redirect goes, so an outside caller's request
            // follows none: its headers could reach another origin.
            let script = build_eval_expression_with(&spec, !is_external(), MAX_BODY_BYTES);
            let page = match page.evaluate(&script).await {
                Ok(page) => page,
                // The engine cannot evaluate at all: nothing was sent, so say so plainly.
                Err(error) if error == unsupported("evaluate") => return Err(error),
                // Otherwise the script may have failed after the request left.
                Err(error) => json!({ "error": error }),
            };
            let text = |name: &str| page.get(name).and_then(Value::as_str).unwrap_or_default();
            let error = match text("error") {
                "" if page.get("status").is_none() => Some("empty result".to_owned()),
                "" => None,
                error => Some(error.to_owned()),
            };
            let status = page.get("status").and_then(Value::as_u64);
            Ok(SendResponse {
                status: status.and_then(|n| u16::try_from(n).ok()).unwrap_or(0),
                body: text("body").to_owned(),
                body_truncated: page.get("bodyTruncated") == Some(&Value::Bool(true)),
                error,
            })
        })
    }
}

// ── Running one command ─────────────────────────────────────────────────────

pub struct CliRun<'a> {
    pub base_url: &'a str,
    pub writes: bool,
    pub command: &'a CliCommand,
    pub inputs: &'a Record<String>,
}

/// What a refused write says after its reason.
pub(crate) const HOW_TO_SEND: &str = "To send it, turn on Allow writes in the Workflows panel. An agent can call cli_writes once the user agrees.";

pub async fn execute_cli(ctx: &ToolContext, input: CliRun<'_>) -> CliRunResult {
    let command = input.command;
    if let Some(blocked) = run_gate(command, input.inputs, input.writes) {
        return CliRunResult::failed(format!("{blocked}. {HOW_TO_SEND}"));
    }
    let effect = run_effect(command, input.inputs);
    let built = match build_cli_request(input.base_url, command, input.inputs) {
        Ok(built) => built,
        Err(error) => return CliRunResult::failed(error),
    };
    // The login of the tab goes to the recorded site only: a path like `//host/x` names
    // another one.
    if !same_origin(&built.url, command.base_url(input.base_url)) {
        return CliRunResult::failed(
            "Not sent: the path of this command leads to another site than the recorded one.",
        );
    }
    // Before a tab is looked for: the answer without one says to open the site.
    if let Some(blocked) = scope_block_for_url(Some(&built.url)) {
        return CliRunResult::failed(blocked);
    }
    let (tab, page) = match page_of_site(ctx, &built.url).await {
        Ok(found) => found,
        Err(error) => return CliRunResult::failed(error),
    };
    let body = built.body.filter(|body| !body.is_empty());

    let mut headers: Record<String> = Record::new();
    let sends = body_kind(command, input.inputs).ok().flatten();
    if let Some(sends) = sends.filter(|_| body.is_some()) {
        headers.insert(
            "content-type".to_owned(),
            command.content_type(sends).to_owned(),
        );
    }
    headers.extend(built.headers);
    // Of the origin the command goes to, which can be another than the one of its CLI.
    headers.extend(session_header_values(
        ctx,
        command.base_url(input.base_url),
        &command.session_headers,
    ));

    // The saved extract goes through the same checks as one an agent passes.
    let saved = serde_json::to_value(&command.extract).unwrap_or(Value::Null);
    let extract = match parse_extract(&saved) {
        Ok(extract) => extract,
        Err(error) => return CliRunResult::failed(error),
    };
    let fetch = PageFetch::new(tab, &built.url);
    let result = if let Some(extract) = extract {
        let spec = ExtractSpec {
            url: built.url,
            method: built.method,
            headers,
            body,
            extract,
        };
        execute_extract(page.as_ref(), effect, &spec).await
    } else {
        let request = SendRequest {
            url: built.url,
            method: built.method,
            headers,
            body,
        };
        let sender = ctx.state::<SenderSlot>().get();
        match sender.send(page.as_ref(), &request).await {
            Ok(response) => raw_result(response, effect),
            Err(error) => CliRunResult::failed(error),
        }
    };
    // What the page got then is no answer of the site.
    match fetch.stopped() {
        Some(note) => CliRunResult {
            ok: true,
            note: Some(scrub_secrets(&note)),
            ..CliRunResult::default()
        },
        None => result,
    }
}

/// The result of a command without an extract.
fn raw_result(response: SendResponse, effect: CliEffect) -> CliRunResult {
    let error = response.error.filter(|error| !error.is_empty());
    if error.is_some() && effect != CliEffect::Read {
        return CliRunResult::failed(OUTCOME_UNKNOWN);
    }
    let presented = present_raw_body(&scrub_secrets(&response.body), response.body_truncated);
    CliRunResult {
        ok: error.is_none(),
        error: error.as_deref().map(scrub_secrets),
        status: Some(response.status.into()),
        body: Some(presented.body),
        body_cut: presented.body_cut,
        ..CliRunResult::default()
    }
}

fn as_items(value: Option<&Value>) -> Vec<Record<String>> {
    let rows = value.and_then(Value::as_array);
    let rows = rows.into_iter().flatten().filter_map(Value::as_object);
    rows.map(|row| {
        let fields = row
            .iter()
            .filter_map(|(key, field)| Some((key.clone(), field.as_str()?.to_owned())));
        fields.collect()
    })
    .collect()
}

/// Read the full response in the tab and return rows. The page itself stays in the tab.
async fn execute_extract(
    page: &dyn Browser,
    effect: CliEffect,
    spec: &ExtractSpec,
) -> CliRunResult {
    let unknown_unless_read = |error: &str| {
        if effect == CliEffect::Read {
            CliRunResult::failed(scrub_secrets(error))
        } else {
            CliRunResult::failed(OUTCOME_UNKNOWN)
        }
    };

    let page = match page.evaluate(&build_extract_expression(spec)).await {
        Ok(page) => page,
        // The engine cannot evaluate at all: nothing was sent, so say so plainly.
        Err(error) if error == unsupported("evaluate") => return CliRunResult::failed(error),
        // Otherwise the script may have failed after the request left, the case
        // the TypeScript reads off `exceptionDetails`.
        Err(error) => return unknown_unless_read(&error),
    };
    if !js_truthy(&page) {
        return CliRunResult::failed("empty result");
    }
    let status = page.get("status").and_then(Value::as_number).cloned();
    if let Some(error) = page
        .get("error")
        .and_then(Value::as_str)
        .filter(|e| !e.is_empty())
    {
        return CliRunResult {
            // An unknown outcome carries nothing but its name.
            status: status.filter(|_| effect == CliEffect::Read),
            ..unknown_unless_read(error)
        };
    }
    let extract: &CliExtract = &spec.extract;
    let mut items = scrub_extract_items(&as_items(page.get("items")), &extract.fields);
    items.truncate(extract.limit as usize);
    let matched = page.get("matched").and_then(Value::as_number).cloned();
    let note = page
        .get("note")
        .and_then(Value::as_str)
        .filter(|note| !note.is_empty());
    CliRunResult {
        ok: true,
        status,
        matched: Some(matched.unwrap_or_else(|| items.len().into())),
        items: Some(items),
        note: note.map(scrub_secrets),
        ..CliRunResult::default()
    }
}

#[cfg(test)]
mod tests {
    use rever_cli_spec::cli_spec::{CliExtractField, WRITES_DISABLED};
    use rever_scope::fence::{
        OwnSiteScan, clear_owned_hosts, judge_tools, set_own_site_scan, set_owned_hosts,
    };
    use rever_scope::scope::{clear_scope, set_scope};
    use rever_tools_api::caller::as_own_agent;
    use rever_tools_api::tool::TabInfo;

    use super::*;
    use crate::test_support::{
        FakeBrowser, FakeSender, Led, capture, capture_shop, context, context_on, headers, shop_tab,
    };

    fn names(pairs: &[(&str, &str)]) -> CompileOptions {
        let names = pairs
            .iter()
            .map(|(id, name)| ((*id).to_owned(), (*name).to_owned()));
        CompileOptions {
            names: Some(names.collect()),
            ..CompileOptions::default()
        }
    }

    /// The shop's four calls compiled: `search`, `create`, `item` and `page`.
    fn shop(ctx: &ToolContext) -> CliData {
        capture_shop(ctx);
        let ids: Vec<String> = ["r1", "r2", "r3", "r4"].map(str::to_owned).to_vec();
        let opts = names(&[
            ("r1", "search"),
            ("r2", "create"),
            ("r3", "item"),
            ("r4", "page"),
        ]);
        compile_captured(ctx, &ids, &opts).unwrap()
    }

    fn command<'a>(data: &'a CliData, name: &str) -> &'a CliCommand {
        data.commands
            .iter()
            .find(|command| command.name == name)
            .unwrap()
    }

    fn inputs(pairs: &[(&str, &str)]) -> Record<String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    async fn run(
        ctx: &ToolContext,
        data: &CliData,
        name: &str,
        writes: bool,
        pairs: &[(&str, &str)],
    ) -> CliRunResult {
        let run = CliRun {
            base_url: &data.base_url,
            writes,
            command: command(data, name),
            inputs: &inputs(pairs),
        };
        execute_cli(ctx, run).await
    }

    #[test]
    fn compiles_captured_requests_into_commands() {
        let ctx = context();
        let data = shop(&ctx);
        assert_eq!(data.base_url, "https://shop.test");
        assert!(!data.writes);
        let search = command(&data, "search");
        assert_eq!(
            (search.method.as_str(), search.path.as_str()),
            ("GET", "/api/items")
        );
        assert_eq!(search.effect, CliEffect::Read);
        assert_eq!(search.evidence_request_ids, ["r1"]);
        assert_eq!(search.session_headers, ["x-csrf-token"]);
        assert_eq!(search.response_pointers, ["/ok"]);
        assert!(search.query.contains_key("q"));
        assert_eq!(command(&data, "create").effect, CliEffect::Write);
        assert_eq!(command(&data, "item").path, "/api/items/{id0}");
    }

    #[test]
    fn skips_unknown_ids_and_keeps_base64_bodies_out_of_compile() {
        let ctx = context();
        capture(&ctx, "bin", "GET", "https://shop.test/api/blob", |patch| {
            patch.response_body = Some("eyJvayI6dHJ1ZX0=".to_owned());
            patch.response_body_base64 = Some(true);
        });
        let ids = ["gone".to_owned(), "bin".to_owned()];
        let data = compile_captured(&ctx, &ids, &CompileOptions::default()).unwrap();
        assert_eq!(data.commands.len(), 1);
        assert_eq!(data.commands[0].evidence_request_ids, ["bin"]);
        assert!(data.commands[0].response_pointers.is_empty());

        let none = compile_captured(&ctx, &["gone".to_owned()], &CompileOptions::default());
        assert!(none.unwrap().commands.is_empty());
        // The 204 of the fence is no status of the site, and that of an intercept rule is one.
        for (id, status) in [("servo-1", 418), ("servo-2", 204)] {
            capture(&ctx, id, "GET", "https://shop.test/api/tea", |patch| {
                patch.status = Some(status);
            });
        }
        let teas = ["servo-1", "servo-2"].map(str::to_owned);
        let data = compile_captured(&ctx, &teas, &CompileOptions::default()).unwrap();
        let desc = &data.commands[0].desc;
        assert!(desc.contains("2 time(s), last status 418"), "{desc}");
        // What compileCli throws comes back as the error text.
        let opts = CompileOptions {
            base_url: Some("not a url".to_owned()),
            ..CompileOptions::default()
        };
        assert_eq!(
            compile_captured(&ctx, &ids, &opts),
            Err("Invalid URL".to_owned())
        );
    }

    #[tokio::test]
    async fn recording_window_returns_only_the_calls_between_start_and_stop() {
        let ctx = context();
        assert_eq!(
            serde_json::to_value(arm_cli(&ctx, ArmAction::List).await).unwrap(),
            json!({ "recording": false, "startedAt": null, "stoppedAt": null, "requests": [] })
        );
        // Stop without a window changes nothing.
        assert_eq!(arm_cli(&ctx, ArmAction::Stop).await.started_at, None);

        let started = arm_cli(&ctx, ArmAction::Start).await;
        assert!(started.recording);
        let t0 = started.started_at.unwrap();
        // Everything inside the window starts in its first millisecond, so the
        // stop below, however soon it comes, is not before any of it.
        capture(
            &ctx,
            "before",
            "GET",
            "https://shop.test/api/old",
            |patch| {
                patch.started_at = Some(t0 - 1);
            },
        );
        capture(&ctx, "a", "GET", "https://shop.test/api/a", |patch| {
            patch.started_at = Some(t0);
        });
        capture(&ctx, "b", "POST", "https://shop.test/api/b", |patch| {
            patch.started_at = Some(t0);
            patch.resource_type = Some("XHR".to_owned());
        });
        capture(&ctx, "doc", "GET", "https://shop.test/", |patch| {
            patch.started_at = Some(t0);
            patch.resource_type = Some("Document".to_owned());
            patch.mime_type = Some("text/html".to_owned());
        });
        capture(
            &ctx,
            "asset",
            "GET",
            "https://shop.test/static/App.JS?v=1",
            |patch| {
                patch.started_at = Some(t0);
            },
        );
        capture(&ctx, "broken", "GET", "not a url", |patch| {
            patch.started_at = Some(t0);
        });
        for (id, method, url, kind) in [
            ("form", "POST", "https://shop.test/contact", "Document"),
            ("live", "GET", "wss://shop.test/live", "WebSocket"),
            ("asks", "OPTIONS", "https://shop.test/api/b", "XHR"),
            (
                "thumb",
                "GET",
                "https://shop.test/thumb.jpg?url=/a.jpg",
                "Fetch",
            ),
        ] {
            capture(&ctx, id, method, url, |patch| {
                patch.started_at = Some(t0);
                patch.resource_type = Some(kind.to_owned());
            });
        }

        let listed = arm_cli(&ctx, ArmAction::List).await;
        assert_eq!(
            serde_json::to_value(&listed.requests).unwrap(),
            json!([
                { "requestId": "thumb", "method": "GET", "url": "https://shop.test/thumb.jpg?url=/a.jpg" },
                { "requestId": "form", "method": "POST", "url": "https://shop.test/contact" },
                { "requestId": "b", "method": "POST", "url": "https://shop.test/api/b" },
                { "requestId": "a", "method": "GET", "url": "https://shop.test/api/a" },
            ])
        );

        // Every id of the list compiles.
        let ids: Vec<String> = listed.requests.into_iter().map(|r| r.request_id).collect();
        let data = compile_captured(&ctx, &ids, &CompileOptions::default()).unwrap();
        assert_eq!(data.commands.len(), ids.len());

        let stopped = arm_cli(&ctx, ArmAction::Stop).await;
        assert!(!stopped.recording);
        let t1 = stopped.stopped_at.unwrap();
        assert!(t1 >= t0);
        capture(&ctx, "late", "GET", "https://shop.test/api/late", |patch| {
            patch.started_at = Some(t1 + 1);
        });
        // A second stop keeps the first stop time, and the list stays closed.
        let again = arm_cli(&ctx, ArmAction::Stop).await;
        assert_eq!(again.stopped_at, Some(t1));
        assert_eq!(again.requests.len(), 4);

        let restarted = arm_cli(&ctx, ArmAction::Start).await;
        assert!(restarted.recording);
        assert_eq!(restarted.stopped_at, None);
    }

    #[test]
    fn finds_session_header_values_in_latest_same_origin_request() {
        let ctx = context();
        let want = ["X-CSRF-Token".to_owned(), "authorization".to_owned()];
        capture(&ctx, "old", "GET", "https://shop.test/a", |patch| {
            patch.request_headers =
                headers(&[("x-csrf-token", "old"), ("Authorization", "Bearer old")]);
        });
        capture(&ctx, "other-origin", "GET", "http://shop.test/a", |patch| {
            patch.request_headers = headers(&[("x-csrf-token", "http")]);
        });
        capture(
            &ctx,
            "other-port",
            "GET",
            "https://shop.test:8443/a",
            |patch| {
                patch.request_headers = headers(&[("x-csrf-token", "port")]);
            },
        );
        capture(&ctx, "new", "GET", "https://shop.test/b", |patch| {
            patch.request_headers = headers(&[("X-Csrf-Token", "new"), ("authorization", "")]);
        });
        // Newest first; an empty value does not count as found.
        let found = session_header_values(&ctx, "https://shop.test", &want);
        assert_eq!(
            found,
            inputs(&[("x-csrf-token", "new"), ("authorization", "Bearer old")])
        );

        let on_port = session_header_values(&ctx, "https://shop.test:8443/", &want);
        assert_eq!(on_port, inputs(&[("x-csrf-token", "port")]));
        assert!(session_header_values(&ctx, "https://shop.test", &[]).is_empty());
        assert!(session_header_values(&ctx, "not a url", &want).is_empty());
        assert!(session_header_values(&ctx, "https://nobody.test", &want).is_empty());
    }

    #[tokio::test]
    async fn read_command_sends_with_session_headers_and_returns_body() {
        let ctx = shop_tab();
        let data = shop(&ctx);
        let sender = FakeSender::body(&ctx, 200, r#"{"items":[1]}"#);
        let result = run(&ctx, &data, "search", false, &[("q", "red shoes")]).await;
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            json!({ "ok": true, "status": 200, "body": "{\"items\":[1]}" })
        );
        let sent = lock(&sender.sent);
        assert_eq!(
            *sent,
            [SendRequest {
                url: "https://shop.test/api/items?q=red+shoes".to_owned(),
                method: "GET".to_owned(),
                // The newest capture of that origin carries the header.
                headers: inputs(&[("x-csrf-token", "tok2")]),
                body: None,
            }]
        );
    }

    /// Two origins in one CLI: each command goes to its own, with the session headers of that
    /// one alone.
    #[tokio::test]
    async fn a_command_of_another_origin_gets_nothing_of_the_first() {
        let tab = |number: u32, url: &str| TabInfo {
            url: url.to_owned(),
            id: u64::from(number),
            number,
            active: number == 1,
            ..TabInfo::default()
        };
        let strip = Arc::new(Strip {
            tabs: vec![
                tab(1, "https://shop.test/"),
                tab(2, "https://www.other.test/"),
            ],
            ..Strip::default()
        });
        let ctx = context_on(strip.clone());
        for (id, url, token) in [
            ("a", "https://shop.test/api/cart", "of-shop"),
            ("b", "https://api.other.test/v1/users", "of-other"),
        ] {
            capture(&ctx, id, "GET", url, |patch| {
                patch.request_headers = headers(&[("x-csrf-token", token)]);
            });
        }
        let ids = ["a", "b"].map(str::to_owned);
        let opts = names(&[("a", "cart"), ("b", "users")]);
        let data = compile_captured(&ctx, &ids, &opts).unwrap();
        assert_eq!(data.base_url, "https://shop.test");
        for name in ["cart", "users"] {
            assert!(run(&ctx, &data, name, false, &[]).await.ok);
        }
        assert_eq!(*lock(&strip.ran), [1, 2]);
        let sender = FakeSender::body(&ctx, 200, "{}");
        for name in ["cart", "users"] {
            assert!(run(&ctx, &data, name, false, &[]).await.ok);
        }
        let sent: Vec<(String, Record<String>)> = lock(&sender.sent)
            .iter()
            .map(|request| (request.url.clone(), request.headers.clone()))
            .collect();
        assert_eq!(
            sent,
            [
                (
                    "https://shop.test/api/cart".to_owned(),
                    inputs(&[("x-csrf-token", "of-shop")])
                ),
                (
                    "https://api.other.test/v1/users".to_owned(),
                    inputs(&[("x-csrf-token", "of-other")])
                ),
            ]
        );
    }

    /// The fields of a part would be flags that the call never had.
    #[test]
    fn a_body_that_was_cut_gives_no_flags_and_the_command_says_so() {
        let ctx = context();
        let url = "https://shop.test/login";
        capture(&ctx, "cut", "POST", url, |patch| {
            patch.request_post_data = Some("user=kim&passwo".to_owned());
            patch.request_post_data_truncated = Some(true);
        });
        capture(&ctx, "file", "POST", "https://shop.test/upload", |patch| {
            patch.request_headers = headers(&[("content-type", "multipart/form-data; boundary=b")]);
            patch.request_post_data = Some("--b".to_owned());
            patch.request_post_data_truncated = Some(true);
        });
        let ids = ["cut", "file"].map(str::to_owned);
        let data = compile_captured(&ctx, &ids, &names(&[("cut", "login"), ("file", "upload")]));
        let data = data.unwrap();
        let login = command(&data, "login");
        assert_eq!(login.body, None);
        assert!(
            login.desc.contains("does not have the whole body"),
            "{}",
            login.desc
        );
        assert!(command(&data, "upload").multipart);
        // Another call of the same endpoint has the fields.
        capture(&ctx, "whole", "POST", url, |patch| {
            patch.request_post_data = Some("user=kim&password=x".to_owned());
        });
        let ids = ["cut", "whole"].map(str::to_owned);
        let data = compile_captured(&ctx, &ids, &names(&[("cut", "login")])).unwrap();
        let body = command(&data, "login").body.as_ref().unwrap();
        let fields = body.form.as_ref().unwrap().keys();
        assert_eq!(fields.collect::<Vec<_>>(), ["user", "password"]);
    }

    #[tokio::test]
    async fn flags_of_a_form_go_out_as_a_form_beside_a_json_body() {
        let ctx = shop_tab();
        for (id, body) in [("j", r#"{"username":"kim"}"#), ("f", "user=kim&note=hi")] {
            capture(&ctx, id, "POST", "https://shop.test/login", |patch| {
                patch.request_post_data = Some(body.to_owned());
            });
        }
        let ids = ["j", "f"].map(str::to_owned);
        let data = compile_captured(&ctx, &ids, &names(&[("j", "login")])).unwrap();
        let sender = FakeSender::body(&ctx, 200, "{}");
        assert!(run(&ctx, &data, "login", true, &[("user", "lee")]).await.ok);
        assert!(
            run(&ctx, &data, "login", true, &[("username", "lee")])
                .await
                .ok
        );
        let both = [("user", "lee"), ("username", "lee")];
        let refused = run(&ctx, &data, "login", true, &both).await;
        assert!(
            refused
                .error
                .is_some_and(|error| error.contains("one call sends one body"))
        );
        let sent: Vec<(Option<String>, String)> = lock(&sender.sent)
            .iter()
            .map(|request| {
                (
                    request.body.clone(),
                    request.headers["content-type"].clone(),
                )
            })
            .collect();
        assert_eq!(
            sent,
            [
                (
                    Some("user=lee".to_owned()),
                    "application/x-www-form-urlencoded".to_owned()
                ),
                (
                    Some(r#"{"username":"lee"}"#.to_owned()),
                    "application/json".to_owned()
                ),
            ]
        );
    }

    #[tokio::test]
    async fn write_command_is_not_sent_while_writes_are_off() {
        let ctx = shop_tab();
        let data = shop(&ctx);
        let sender = FakeSender::body(&ctx, 200, "{}");
        let result = run(&ctx, &data, "create", false, &[("title", "Boot")]).await;
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            json!({ "ok": false, "error": format!("{WRITES_DISABLED}. {HOW_TO_SEND}") })
        );
        assert!(lock(&sender.sent).is_empty());

        let result = run(&ctx, &data, "create", true, &[("title", "Boot")]).await;
        assert!(result.ok);
        let sent = lock(&sender.sent);
        assert_eq!(sent[0].method, "POST");
        assert_eq!(sent[0].body.as_deref(), Some(r#"{"title":"Boot"}"#));
        assert_eq!(
            sent[0].headers,
            inputs(&[
                ("content-type", "application/json"),
                ("x-csrf-token", "tok2")
            ])
        );
    }

    /// A list saved by an older Rever calls both commands a read.
    #[tokio::test]
    async fn a_saved_read_that_changes_something_is_sent_with_writes_on_only() {
        let ctx = shop_tab();
        for (id, path) in [("d", "deleteuser?id=7"), ("a", "ajax.php?action=list")] {
            capture(
                &ctx,
                id,
                "GET",
                &format!("https://shop.test/{path}"),
                |_| {},
            );
        }
        let ids = ["d", "a"].map(str::to_owned);
        let named = names(&[("d", "delete-user"), ("a", "ajax")]);
        let mut data = compile_captured(&ctx, &ids, &named).unwrap();
        for command in &mut data.commands {
            command.effect = CliEffect::Read;
        }
        let gone = SendResponse {
            error: Some("Failed to fetch".to_owned()),
            ..SendResponse::default()
        };
        let sender = FakeSender::answering(&ctx, Ok(gone));
        for (name, given, place) in [
            ("delete-user", [("id", "7")], "its address"),
            ("ajax", [("action", "deleteuser")], "--action"),
        ] {
            let held = run(&ctx, &data, name, false, &given).await;
            let why = format!(
                "writes disabled for this CLI: this looks like a write, since {place} holds \"delete\". To send it, turn on Allow writes in the Workflows panel. An agent can call cli_writes once the user agrees."
            );
            assert_eq!(held.error, Some(why), "{name}");
            assert!(lock(&sender.sent).is_empty(), "{name}");
            let sent = run(&ctx, &data, name, true, &given).await;
            assert_eq!(sent.error.as_deref(), Some(OUTCOME_UNKNOWN), "{name}");
            assert_eq!(lock(&sender.sent).drain(..).count(), 1, "{name}");
        }
        let list = run(&ctx, &data, "ajax", false, &[("action", "list")]).await;
        assert_eq!(list.error.as_deref(), Some("Failed to fetch"));
    }

    #[tokio::test]
    async fn a_header_flag_goes_out_as_its_header() {
        let ctx = shop_tab();
        capture(
            &ctx,
            "h1",
            "POST",
            "https://shop.test/api/checkout",
            |patch| {
                patch.request_headers = headers(&[("X-Tenant", "acme")]);
            },
        );
        let data =
            compile_captured(&ctx, &["h1".to_owned()], &names(&[("h1", "checkout")])).unwrap();
        let sender = FakeSender::body(&ctx, 200, "{}");
        let result = run(&ctx, &data, "checkout", true, &[("x-tenant", "beta")]).await;
        assert!(result.ok);
        assert_eq!(
            lock(&sender.sent)[0].headers,
            inputs(&[("x-tenant", "beta")])
        );
    }

    #[tokio::test]
    async fn form_body_sends_form_content_type_and_no_body_sends_no_type() {
        let ctx = shop_tab();
        capture(&ctx, "f1", "POST", "https://shop.test/login", |patch| {
            patch.request_headers =
                headers(&[("Content-Type", "application/x-www-form-urlencoded")]);
            patch.request_post_data = Some("user=kim&note=hi".to_owned());
        });
        let data = compile_captured(&ctx, &["f1".to_owned()], &names(&[("f1", "login")])).unwrap();
        let login = command(&data, "login");
        assert!(login.body.as_ref().is_some_and(|body| body.form.is_some()));
        let sender = FakeSender::body(&ctx, 200, "ok");
        let result = run(
            &ctx,
            &data,
            "login",
            true,
            &[("user", "lee kim"), ("note", "a&b")],
        )
        .await;
        assert!(result.ok);
        {
            let sent = lock(&sender.sent);
            assert_eq!(sent[0].body.as_deref(), Some("user=lee+kim&note=a%26b"));
            assert_eq!(
                sent[0].headers,
                inputs(&[("content-type", "application/x-www-form-urlencoded")])
            );
        }

        // A command that sends no body says nothing about its type either.
        let mut bare = login.clone();
        for param in bare.body.iter_mut().flat_map(|body| body.form.iter_mut()) {
            for (_, param) in param.iter_mut() {
                param.required = false;
            }
        }
        let run = CliRun {
            base_url: &data.base_url,
            writes: true,
            command: &bare,
            inputs: &Record::new(),
        };
        assert!(execute_cli(&ctx, run).await.ok);
        let sent = lock(&sender.sent);
        assert_eq!(sent[1].body, None);
        assert!(sent[1].headers.is_empty());
    }

    /// Three pages, one of them in front.
    struct Pages(Mutex<u64>);

    impl Browser for Pages {
        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            let front = *lock(&self.0);
            let tab = move |id| TabInfo {
                id,
                number: id as u32 - 70,
                active: id == front,
                ..TabInfo::default()
            };
            Box::pin(async move { Ok(vec![tab(71), tab(72), tab(73)]) })
        }
    }

    #[tokio::test]
    async fn each_agent_records_its_own_window_on_the_page_it_started_on() {
        let pages = Arc::new(Pages(Mutex::new(71)));
        let ctx = context_on(pages.clone());
        let [claude, codex] = ["pid:7:1", "pid:8:1"].map(AgentId::own);
        let first = as_own_agent(claude.clone(), arm_cli(&ctx, ArmAction::Start)).await;
        *lock(&pages.0) = 72;
        let second = as_own_agent(codex.clone(), arm_cli(&ctx, ArmAction::Start)).await;
        let t0 = first.started_at.max(second.started_at);
        for (id, page) in [("a", 71), ("b", 72)] {
            let url = format!("https://shop.test/api/{id}");
            capture(&ctx, id, "GET", &url, |patch| {
                patch.started_at = t0;
                patch.tab_id = Some(page);
            });
        }
        let ids = |state: ArmState| -> Vec<String> {
            state.requests.into_iter().map(|r| r.request_id).collect()
        };
        // The end of one is not the end of the other.
        let stopped = as_own_agent(codex, arm_cli(&ctx, ArmAction::Stop)).await;
        assert_eq!(ids(stopped), ["b"]);
        let listed = as_own_agent(claude, arm_cli(&ctx, ArmAction::List)).await;
        assert!(listed.recording);
        assert_eq!(ids(listed), ["a"]);
        // A page that sent nothing is named.
        *lock(&pages.0) = 73;
        let empty = as_own_agent(AgentId::own("pid:9:1"), arm_cli(&ctx, ArmAction::Start)).await;
        let note = "This window holds only the calls of tab t3. To record another tab, select it and start again.";
        assert_eq!(
            (empty.requests.len(), empty.note.as_deref()),
            (0, Some(note))
        );
        // Without a window there is nothing to say.
        assert_eq!(arm_cli(&ctx, ArmAction::List).await.started_at, None);
    }

    #[tokio::test]
    async fn recording_window_lists_the_latest_200_and_says_what_it_left_out() {
        let ctx = context();
        let t0 = arm_cli(&ctx, ArmAction::Start).await.started_at.unwrap();
        for n in 0..205 {
            let url = format!("https://shop.test/api/n{n}");
            capture(&ctx, &format!("n{n}"), "GET", &url, |patch| {
                patch.started_at = Some(t0);
            });
        }
        let state = arm_cli(&ctx, ArmAction::List).await;
        let note =
            "Only the newest 200 calls are listed. 5 older ones of this window are left out.";
        assert_eq!(state.note.as_deref(), Some(note));
        let listed = state.requests;
        assert_eq!(listed.len(), 200);
        // Newest first: the five oldest are the ones left out.
        assert_eq!(listed[0].request_id, "n204");
        assert_eq!(listed[199].request_id, "n5");

        // The store drops its oldest rows, those of the window among them.
        for n in 205..=MAX_ENTRIES {
            capture(
                &ctx,
                &format!("n{n}"),
                "GET",
                "https://shop.test/api/n",
                |patch| {
                    patch.started_at = Some(t0 + 1);
                },
            );
        }
        let note = arm_cli(&ctx, ArmAction::List).await.note.unwrap();
        assert!(
            note.ends_with("so the first calls of this window may be missing."),
            "{note}"
        );
    }

    #[tokio::test]
    async fn fails_before_sending_when_required_value_is_missing() {
        let ctx = shop_tab();
        let data = shop(&ctx);
        let sender = FakeSender::body(&ctx, 200, "{}");
        let result = run(&ctx, &data, "item", false, &[]).await;
        assert_eq!(result.error.as_deref(), Some("missing id0"));
        assert!(lock(&sender.sent).is_empty());

        let result = run(&ctx, &data, "item", false, &[("id0", "a/b")]).await;
        assert!(result.ok);
        assert_eq!(
            lock(&sender.sent)[0].url,
            "https://shop.test/api/items/a%2Fb"
        );
    }

    #[tokio::test]
    async fn failure_after_send_reports_unknown_outcome_for_writes() {
        let ctx = shop_tab();
        let data = shop(&ctx);
        let failed = SendResponse {
            error: Some("Failed to fetch with Bearer abc.def-123".to_owned()),
            ..SendResponse::default()
        };
        FakeSender::answering(&ctx, Ok(failed));
        let write = run(&ctx, &data, "create", true, &[("title", "Boot")]).await;
        assert_eq!(
            serde_json::to_value(&write).unwrap(),
            json!({ "ok": false, "error": OUTCOME_UNKNOWN })
        );
        // A read can simply be told what went wrong, with secrets scrubbed.
        let read = run(&ctx, &data, "search", false, &[]).await;
        assert_eq!(
            serde_json::to_value(&read).unwrap(),
            json!({ "ok": false, "error": "Failed to fetch with Bearer ****", "status": 0, "body": "" })
        );

        // A refusal before anything was sent is reported as it is, even for a write.
        FakeSender::answering(&ctx, Err("Out of scope: x".to_owned()));
        let refused = run(&ctx, &data, "create", true, &[("title", "Boot")]).await;
        assert_eq!(refused.error.as_deref(), Some("Out of scope: x"));
        assert_eq!(refused.status, None);
    }

    #[tokio::test]
    async fn html_page_is_cut_to_preview_and_secrets_are_masked() {
        let ctx = shop_tab();
        let data = shop(&ctx);
        let page = format!("<!doctype html><html>{}</html>", "가".repeat(3_000));
        FakeSender::body(&ctx, 200, &page);
        let result = run(&ctx, &data, "search", false, &[]).await;
        assert!(result.ok && result.body_cut);
        assert_eq!(
            result.body.as_deref().map(|b| b.chars().count()),
            Some(1_500)
        );

        FakeSender::body(&ctx, 200, r#"{"token":"Bearer abc.def-123"}"#);
        let result = run(&ctx, &data, "search", false, &[]).await;
        assert_eq!(result.body.as_deref(), Some(r#"{"token":"Bearer ****"}"#));
        assert!(!result.body_cut);
        assert!(
            serde_json::to_value(&result)
                .unwrap()
                .get("bodyCut")
                .is_none()
        );
    }

    fn with_extract(data: &CliData, name: &str, effect: CliEffect) -> CliCommand {
        let mut page = command(data, name).clone();
        page.effect = effect;
        page.extract = Some(CliExtract {
            selector: "li.item".to_owned(),
            limit: 2,
            fields: vec![
                CliExtractField {
                    name: "title".to_owned(),
                    selector: Some("a".to_owned()),
                    attr: None,
                },
                CliExtractField {
                    name: "link".to_owned(),
                    selector: Some("a".to_owned()),
                    attr: Some("href".to_owned()),
                },
            ],
        });
        page
    }

    async fn run_extract(
        answer: Result<Value, String>,
        effect: CliEffect,
    ) -> (CliRunResult, Vec<String>, usize) {
        let browser = FakeBrowser::new(answer);
        let ctx = context_on(browser.clone());
        let data = shop(&ctx);
        let sender = FakeSender::body(&ctx, 200, "never");
        let page = with_extract(&data, "page", effect);
        let run = CliRun {
            base_url: &data.base_url,
            writes: true,
            command: &page,
            inputs: &Record::new(),
        };
        let result = execute_cli(&ctx, run).await;
        let evaluated = lock(&browser.evaluated).clone();
        let sent = lock(&sender.sent).len();
        (result, evaluated, sent)
    }

    #[tokio::test]
    async fn command_with_extract_reads_in_tab_and_returns_only_fields() {
        let page = json!({
            "status": 200,
            "matched": 12,
            "items": [
                { "link": "/a", "title": "A Bearer abc.def-123", "n": 5 },
                "junk",
                { "title": "B" },
                { "title": "C" }
            ],
            "note": "page read was capped"
        });
        let (result, evaluated, sent) = run_extract(Ok(page), CliEffect::Read).await;
        // Rows in field order, cut at the limit, only string fields, scrubbed.
        assert_eq!(
            serde_json::to_string(&result).unwrap(),
            r#"{"ok":true,"status":200,"items":[{"title":"A Bearer ****","link":"/a"},{"title":"B"}],"matched":12,"note":"page read was capped"}"#
        );
        // The page did the fetch; nothing went through the sender.
        assert_eq!(sent, 0);
        assert_eq!(evaluated.len(), 1);
        assert!(evaluated[0].contains(r#""url":"https://shop.test/list""#));
        assert!(evaluated[0].contains(r#""selector":"li.item""#));
    }

    #[tokio::test]
    async fn counts_rows_when_extract_result_lacks_count_and_status() {
        let (result, ..) =
            run_extract(Ok(json!({ "items": [{ "title": "A" }] })), CliEffect::Read).await;
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            json!({ "ok": true, "items": [{ "title": "A" }], "matched": 1 })
        );
        let (result, ..) = run_extract(
            Ok(json!({ "items": "nope", "matched": "3" })),
            CliEffect::Read,
        )
        .await;
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            json!({ "ok": true, "items": [], "matched": 0 })
        );
        let (result, ..) = run_extract(Ok(Value::Null), CliEffect::Read).await;
        assert_eq!(result.error.as_deref(), Some("empty result"));
    }

    #[tokio::test]
    async fn extract_failure_gives_reason_for_reads_and_unknown_for_writes() {
        let failed = json!({ "error": "HTTP 500 Bearer abc.def-123", "status": 500 });
        let (read, ..) = run_extract(Ok(failed.clone()), CliEffect::Read).await;
        assert_eq!(
            serde_json::to_value(&read).unwrap(),
            json!({ "ok": false, "error": "HTTP 500 Bearer ****", "status": 500 })
        );
        let (write, ..) = run_extract(Ok(failed), CliEffect::Write).await;
        assert_eq!(
            serde_json::to_value(&write).unwrap(),
            json!({ "ok": false, "error": OUTCOME_UNKNOWN })
        );

        // The script throwing, which may be after the request left.
        let thrown = || Err("TypeError: Bearer abc.def-123".to_owned());
        let (read, ..) = run_extract(thrown(), CliEffect::Read).await;
        assert_eq!(read.error.as_deref(), Some("TypeError: Bearer ****"));
        let (unknown, ..) = run_extract(thrown(), CliEffect::Unknown).await;
        assert_eq!(unknown.error.as_deref(), Some(OUTCOME_UNKNOWN));
    }

    #[tokio::test]
    async fn extract_reports_not_sent_on_engine_that_cannot_evaluate() {
        let ctx = context_on(FakeBrowser::new(Err(unsupported("evaluate"))));
        let data = shop(&ctx);
        let page = with_extract(&data, "page", CliEffect::Read);
        let run = CliRun {
            base_url: &data.base_url,
            writes: false,
            command: &page,
            inputs: &Record::new(),
        };
        let result = execute_cli(&ctx, run).await;
        assert_eq!(result.error, Some(unsupported("evaluate")));
    }

    #[tokio::test]
    async fn a_command_is_sent_by_the_logged_in_tab_with_its_cookies() {
        let answer = json!({ "status": 200, "body": r#"{"items":[1]}"#, "bodyTruncated": false });
        let browser = FakeBrowser::new(Ok(answer));
        let ctx = context_on(browser.clone());
        let data = shop(&ctx);
        let result = run(&ctx, &data, "search", false, &[("q", "red shoes")]).await;
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            json!({ "ok": true, "status": 200, "body": "{\"items\":[1]}" })
        );
        let evaluated = lock(&browser.evaluated);
        assert_eq!(evaluated.len(), 1);
        for part in [
            r#"fetch("https://shop.test/api/items?q=red+shoes", init)"#,
            "credentials: 'include'",
            r#""x-csrf-token":"tok2""#,
        ] {
            assert!(evaluated[0].contains(part), "{part} in {}", evaluated[0]);
        }
    }

    #[tokio::test]
    async fn a_path_that_names_another_host_sends_nothing() {
        let browser = FakeBrowser::new(Ok(json!({ "status": 200, "body": "", "items": [] })));
        let ctx = context_on(browser.clone());
        let data = shop(&ctx);
        for command in [
            command(&data, "search").clone(),
            with_extract(&data, "page", CliEffect::Read),
        ] {
            let command = CliCommand {
                path: "//evil.test/steal".to_owned(),
                ..command
            };
            let run = CliRun {
                base_url: &data.base_url,
                writes: false,
                command: &command,
                inputs: &Record::new(),
            };
            let error = execute_cli(&ctx, run).await.error.unwrap();
            assert!(error.starts_with("Not sent: "), "{error}");
        }
        assert!(lock(&browser.evaluated).is_empty());
    }

    /// Open tabs, and the numbers of those that ran a script.
    #[derive(Default)]
    struct Strip {
        tabs: Vec<TabInfo>,
        number: u32,
        ran: Arc<Mutex<Vec<u32>>>,
    }

    impl Browser for Strip {
        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            Box::pin(async { Ok(self.tabs.clone()) })
        }

        fn for_tab_number(&self, number: u32) -> Option<Arc<dyn Browser>> {
            Some(Arc::new(Strip {
                number,
                ran: self.ran.clone(),
                ..Strip::default()
            }))
        }

        fn evaluate<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Value, String>> {
            lock(&self.ran).push(self.number);
            Box::pin(async { Ok(json!({ "status": 200, "body": "{}", "items": [] })) })
        }
    }

    /// Runs `name` of the shop with these tabs, given as address, in front, of the caller and
    /// loaded. Returns the number of the tab it left from, and the error.
    async fn left_from(
        tabs: &[(&str, bool, bool, bool)],
        name: &str,
        extract: bool,
    ) -> (Vec<u32>, Option<String>) {
        let tab = |(at, (url, active, held, loaded)): (usize, &(&str, bool, bool, bool))| TabInfo {
            url: (*url).to_owned(),
            id: if *loaded { at as u64 + 1 } else { 0 },
            number: at as u32 + 1,
            active: *active,
            held: *held,
            ..TabInfo::default()
        };
        let strip = Arc::new(Strip {
            tabs: tabs.iter().enumerate().map(tab).collect(),
            ..Strip::default()
        });
        let ctx = context_on(strip.clone());
        let data = shop(&ctx);
        let command = if extract {
            with_extract(&data, name, CliEffect::Read)
        } else {
            command(&data, name).clone()
        };
        let run = CliRun {
            base_url: &data.base_url,
            writes: true,
            command: &command,
            inputs: &inputs(if name == "create" {
                &[("title", "Boot")]
            } else {
                &[]
            }),
        };
        let error = execute_cli(&ctx, run).await.error;
        (lock(&strip.ran).clone(), error)
    }

    #[tokio::test]
    async fn a_command_leaves_from_an_open_tab_of_its_site() {
        let (news, shop, www) = (
            "https://news.test/today",
            "https://shop.test/cart",
            "https://www.shop.test/",
        );
        // A page of another site in front, and one of the shop behind it.
        let behind = [(news, true, false, true), (shop, false, false, true)];
        for (name, extract) in [("search", false), ("create", false), ("page", true)] {
            assert_eq!(left_from(&behind, name, extract).await, (vec![2], None));
        }
        // The tab of the caller, then the one in front, then any other.
        let other = (shop, false, false, true);
        let front = (shop, true, false, true);
        let own = (shop, false, true, true);
        assert_eq!(
            left_from(&[other, front, own], "create", false).await.0,
            [3]
        );
        assert_eq!(left_from(&[other, front], "create", false).await.0, [2]);
        // Another host of the site is home too, but the recorded one needs no permission.
        let host = (www, true, false, true);
        assert_eq!(left_from(&[host], "create", false).await.0, [1]);
        assert_eq!(left_from(&[host, other], "create", false).await.0, [2]);
    }

    #[tokio::test]
    async fn without_a_loaded_page_of_the_site_nothing_is_sent() {
        let tabs = [
            ("https://news.test/today", true, false, true),
            ("", false, false, true),
            // Asleep.
            ("https://shop.test/", false, false, false),
        ];
        for (name, extract) in [("search", false), ("create", false), ("page", true)] {
            let (ran, error) = left_from(&tabs, name, extract).await;
            let error = error.unwrap();
            assert!(ran.is_empty() && error.starts_with("Not sent: "), "{error}");
            assert!(error.contains("Open https://shop.test in a tab"), "{error}");
            // The page in front is not told.
            assert!(!error.contains("news.test"), "{error}");
        }
    }

    #[tokio::test]
    async fn a_tab_that_cannot_answer_reports_not_sent_or_an_unknown_outcome() {
        // An engine without a page sent nothing, so a write says so plainly.
        let ctx = context();
        let data = shop(&ctx);
        let result = run(&ctx, &data, "create", true, &[("title", "Boot")]).await;
        assert_eq!(result.error, Some(unsupported("listing tabs")));

        // The script failing, which may be after the request left.
        let ctx = context_on(FakeBrowser::new(Err("The page went away".to_owned())));
        let data = shop(&ctx);
        let result = run(&ctx, &data, "create", true, &[("title", "Boot")]).await;
        assert_eq!(result.error.as_deref(), Some(OUTCOME_UNKNOWN));
        let result = run(&ctx, &data, "search", false, &[]).await;
        assert_eq!(result.error.as_deref(), Some("The page went away"));
    }

    // The scope and the scan are process-wide, so this is the only test that sets
    // them, and every other test here stays on hosts it keeps in scope.
    #[tokio::test]
    async fn does_not_send_out_of_scope_targets_and_what_the_running_scan_may_not() {
        set_scope(&["shop.test"]);
        let browser = FakeBrowser::new(Ok(json!({ "status": 200, "items": [] })));
        let ctx = context_on(browser.clone());
        let mut request = SendRequest {
            url: "https://evil.example/api".to_owned(),
            method: "POST".to_owned(),
            headers: Record::new(),
            body: None,
        };
        let refused = TabSender
            .send(ctx.browser.as_ref(), &request)
            .await
            .unwrap_err();
        assert!(refused.starts_with("Out of scope: evil.example is not within the allowed scope"));

        // A redirect that leaves the scope is not followed, and the answer says where it led.
        let led = context_on(Arc::new(Led {
            first: "https://shop.test/led",
            next: "https://files.example.net/a.png?key=made-up",
            held: false,
        }));
        let data = shop(&led);
        for command in [
            command(&data, "search").clone(),
            with_extract(&data, "page", CliEffect::Read),
        ] {
            let command = CliCommand {
                path: "/led".to_owned(),
                ..command
            };
            let run = CliRun {
                base_url: &data.base_url,
                writes: false,
                command: &command,
                inputs: &Record::new(),
            };
            let note = "The site redirects to https://files.example.net/a.png, and that was not \
                        followed. Out of scope: example.net is not within the allowed scope \
                        [shop.test]. Add it with scope_add if this target is intended.";
            assert_eq!(
                execute_cli(&led, run).await,
                CliRunResult {
                    ok: true,
                    note: Some(note.to_owned()),
                    ..CliRunResult::default()
                }
            );
        }

        // A saved command is told so before a tab of the site is asked for.
        let data = shop(&ctx);
        for command in [
            command(&data, "search").clone(),
            with_extract(&data, "page", CliEffect::Read),
        ] {
            let command = CliCommand {
                path: "/list".to_owned(),
                ..command
            };
            let run = CliRun {
                base_url: "https://evil.example",
                writes: false,
                command: &command,
                inputs: &Record::new(),
            };
            let error = execute_cli(&ctx, run).await.error.unwrap();
            assert!(error.starts_with("Out of scope: evil.example"), "{error}");
        }

        clear_scope();
        assert!(lock(&browser.evaluated).is_empty());

        // A write the running Red Team scan may not send. An outside agent's is not its.
        request.url = "https://own-site.invalid/api/items".to_owned();
        set_owned_hosts(&["own-site.invalid"]);
        set_own_site_scan(Some(OwnSiteScan::Held));
        judge_tools();
        let refused = TabSender.send(ctx.browser.as_ref(), &request).await;
        let outside = TabSender.send(ctx.browser.as_ref(), &request);
        let outside = rever_tools_api::caller::as_external(outside).await;
        set_own_site_scan(None);
        clear_owned_hosts();
        assert!(refused.unwrap_err().starts_with("Not sent, because "));
        assert_eq!(outside.map(|response| response.status), Ok(200));
        assert_eq!(lock(&browser.evaluated).len(), 1);
    }
}
