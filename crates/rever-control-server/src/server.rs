//! The control server: it exposes a tool registry over a Unix socket, guards
//! it with a token, and publishes the socket in `control-endpoint.json`.
//!
//! The tools come ready in a [`ToolRegistry`]; this crate adds the two the
//! catalog needs (`tool_result_more`, `tool_profile_set`) and answers calls.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rever_scope::scope::{scope_off_warning, site_of};
use rever_tool_profile::external_access::{
    APPROVAL_REQUIRED, DRIVE_TOOLS, READ_TOOLS, external_may_call, refusal_message,
};
use rever_tools_api::caller::{AgentId, as_action, as_external_agent, as_own_agent};
use rever_tools_api::handoff::{
    ControlState, HELD_REQUEST_REFUSAL, HIDING_TOOLS, PAGE_READS, held_refusal, names_held_request,
};
use rever_tools_api::tool::{Browser, TabInfo, Tool, ToolContext, ToolDef, ToolRegistry, one_line};
use rever_tools_api::utils::{Content, ToolResult, err};
use serde::Serialize;
use serde_json::Value;
use tokio::runtime::Handle;

use rever_control::paging::ToolResultMore;
use rever_control::socket::Access;
use rever_control::tool_profile::ToolProfileSet;
use rever_control::tool_profile_state::ToolProfileState;
use rever_control::write_private_file;

const ENDPOINT_FILE: &str = "control-endpoint.json";

/// `Date.now()`.
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

// ── What the page did around a tool call ────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialogAnswer {
    pub accept: bool,
    /// Epoch milliseconds.
    pub at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialogRecord {
    /// `alert`, `confirm`, `prompt` or `beforeunload`.
    pub kind: String,
    pub message: String,
    /// Who closed it and how; unset while it is still open.
    pub answer: Option<DialogAnswer>,
    /// Opened while the user held its tab (or any tab, when its tab is not known):
    /// a caller outside the app never reads its message.
    pub user_held: bool,
}

/// The page-side facts and effects the TypeScript took from `chrome-cdp`,
/// `downloads`, `ai-events` and `cdp-eval`. The app supplies them once its
/// engine can; every method defaults to "nothing happened".
pub trait PageEvents: Send + Sync {
    /// A dialog on screen waiting for the user, if any.
    fn open_dialog(&self) -> Option<DialogRecord> {
        None
    }

    /// The last `limit` dialogs, oldest first.
    fn dialog_history(&self, _limit: usize) -> Vec<DialogRecord> {
        Vec::new()
    }

    /// File names of the downloads started at or after `since` (epoch milliseconds),
    /// each with whether it was made while the user held its tab.
    fn downloads_started_since(&self, _since: i64) -> Vec<(String, bool)> {
        Vec::new()
    }

    /// A tool call starts (`true`) or ends (`false`). Dialogs that open in
    /// between are answered for the agent; calls overlap, so count them.
    fn agent_busy(&self, _busy: bool) {}

    /// A non-browser tool starts: `label` is its name with spaces, `detail` its
    /// first arguments. Drives the activity log and the on-page "analyzing…" HUD.
    fn activity_started(&self, _label: &str, _detail: Option<&str>) {}

    /// The tool started above finished, or `failed`.
    fn activity_finished(&self, _failed: bool) {}
}

/// No page facts: the default until the app supplies its own.
pub struct NoPageEvents;

impl PageEvents for NoPageEvents {}

tokio::task_local! {
    /// Set for the task a tool call runs in.
    static TOOL_CALL: ();
}

/// Run `call` as a tool call: what it asks of the app counts as the agent's.
pub async fn as_tool_call<T>(call: impl Future<Output = T>) -> T {
    TOOL_CALL.scope((), call).await
}

/// Whether the running task is a tool call an outside client made, not the app's own work.
pub fn in_tool_call() -> bool {
    TOOL_CALL.try_with(|_| ()).is_ok()
}

/// Run `call` as its caller's: an outside agent's, or that of the app's own process
/// `agent` names. With none it is the app itself.
async fn as_caller<T>(access: Access, agent: Option<AgentId>, call: impl Future<Output = T>) -> T {
    match (access, agent) {
        (Access::ReadOnly, agent) => {
            as_external_agent(agent.unwrap_or_else(AgentId::legacy), call).await
        }
        (Access::Full, Some(agent)) => as_own_agent(agent, call).await,
        (Access::Full, None) => call.await,
    }
}

/// Marks the agent busy for as long as it lives, also when the call panics.
struct AgentBusy(Arc<dyn PageEvents>);

impl AgentBusy {
    fn enter(page: Arc<dyn PageEvents>) -> Self {
        page.agent_busy(true);
        Self(page)
    }
}

impl Drop for AgentBusy {
    fn drop(&mut self) {
        self.0.agent_busy(false);
    }
}

/// Tell the agent about dialogs answered, downloads started and an unscoped attack tool — all invisible otherwise.
/// A caller `outside` the app hears nothing of what a tab the user held did.
fn with_page_notes(
    mut res: ToolResult,
    since: i64,
    tool_name: &str,
    page: &dyn PageEvents,
    outside: bool,
) -> ToolResult {
    let mut lines: Vec<String> = scope_off_warning(tool_name).into_iter().collect();
    for dialog in page.dialog_history(100) {
        let Some(answer) = dialog.answer.filter(|answer| answer.at >= since) else {
            continue;
        };
        if outside && dialog.user_held {
            continue;
        }
        // Page text on one line: a message cannot start a line that reads as a note.
        lines.push(format!(
            "[page {}] \"{}\" → auto-answered {}",
            dialog.kind,
            one_line(&dialog.message),
            if answer.accept { "OK" } else { "Cancel" }
        ));
    }
    for (filename, user_held) in page.downloads_started_since(since) {
        if outside && user_held {
            continue;
        }
        lines.push(format!(
            "[download started] \"{}\" → call wait_for_download for the saved file",
            one_line(&filename)
        ));
    }
    if !lines.is_empty() {
        res.content.push(Content::Text {
            text: lines.join("\n"),
        });
    }
    res
}

/// Tell an outside agent about the dialogs its call raised. The app never accepts
/// its confirm or prompt for it, so the note says how to get an OK from the user.
async fn with_dialog_notes(mut res: ToolResult, since: i64, browser: &dyn Browser) -> ToolResult {
    let Ok((_, dialogs)) = browser.dialog_history(20).await else {
        return res;
    };
    let since = u64::try_from(since).unwrap_or(0);
    let lines: Vec<String> = dialogs
        .into_iter()
        // Only an outside caller is told: never of a tab the user held.
        .filter(|dialog| !dialog.user_held)
        .filter_map(|dialog| {
            let answer = dialog
                .answer
                .filter(|answer| answer.by == "agent" && answer.at >= since)?;
            // Page text on one line: a message cannot start a line that reads as a note.
            let message = one_line(&dialog.message);
            Some(if answer.accept {
                format!("[page {}] \"{message}\" answered OK", dialog.kind)
            } else {
                format!(
                    "[page {}] \"{message}\" was cancelled. Ask the user. If they agree, call browser_handle_dialog with accept true, then repeat the action.",
                    dialog.kind
                )
            })
        })
        .collect();
    if !lines.is_empty() {
        res.content.push(Content::Text {
            text: lines.join("\n"),
        });
    }
    res
}

/// Tell an outside agent or a scan's worker about windows its actions opened. Each
/// became a tab of the agent's, so the note gives the id to read it by or to close it
/// with. The app hands each one out once, to the agent whose action opened it, so a
/// popup that opened after an earlier call ended is told at that agent's next call.
/// Which of its own processes is a scan's worker the app knows: any other gets none.
async fn with_popup_notes(mut res: ToolResult, browser: &dyn Browser) -> ToolResult {
    let Ok(popups) = browser.take_popups().await else {
        return res;
    };
    let mut lines: Vec<String> = popups
        .iter()
        .filter(|popup| popup.closed == 0)
        .map(|popup| {
            let url = if popup.url.is_empty() {
                "a page that is still loading".to_owned()
            } else {
                // Credential values in the address stay in the app.
                one_line(&rever_core::secret_scan::mask_url_secrets(&popup.url))
            };
            match popup.index {
                Some(index) => format!("[popup] tab {index} opened {url}"),
                None => format!("[popup] tab t{} opened {url}", popup.number),
            }
        })
        .collect();
    // One line however often a page called window.open.
    let closed: usize = popups.iter().map(|popup| popup.closed).sum();
    if closed > 0 {
        lines.push(format!(
            "[popup] a page opened {closed} window(s), and they were closed at once: agents \
             already have the most tabs allowed open. Close a tab with browser_tabs close and \
             repeat the action to see it."
        ));
    }
    if !lines.is_empty() {
        res.content.push(Content::Text {
            text: lines.join("\n"),
        });
    }
    res
}

/// JavaScript's `Number.prototype.toString`: plain digits from 1e-6 up to 1e21,
/// exponent form outside that.
fn js_number(x: f64) -> String {
    if x == 0.0 {
        return "0".to_owned(); // -0 prints as "0" too
    }
    if (1e-6..1e21).contains(&x.abs()) {
        return format!("{x}");
    }
    let text = format!("{x:e}");
    match text.split_once('e') {
        Some((mantissa, exponent)) if !exponent.starts_with('-') => {
            format!("{mantissa}e+{exponent}")
        }
        _ => text,
    }
}

/// `text.slice(0, units)` counted in UTF-16 units. A character that straddles
/// the cut is dropped whole: Rust cannot hold the lone half JavaScript keeps.
fn slice_utf16(text: &str, units: usize) -> &str {
    let mut seen = 0;
    for (byte, ch) in text.char_indices() {
        seen += ch.len_utf16();
        if seen > units {
            return text.get(..byte).unwrap_or(text);
        }
    }
    text
}

fn summarize_tool_args(schema: &Value, input: &Value) -> Option<String> {
    let Value::Object(input) = input else {
        return None;
    };
    // The TypeScript handler was handed zod's parse of the arguments, not the
    // client's object: the schema's keys in the schema's order, defaults filled
    // in, unknown keys dropped.
    let entries: Vec<(&String, &Value)> = match schema.get("properties") {
        Some(Value::Object(properties)) => properties
            .iter()
            .filter_map(|(key, property)| {
                Some((key, input.get(key).or_else(|| property.get("default"))?))
            })
            .collect(),
        _ => input.iter().collect(),
    };
    let mut parts: Vec<String> = Vec::new();
    for (key, value) in entries {
        let text = match value {
            Value::Null | Value::Array(_) | Value::Object(_) => continue,
            Value::Bool(flag) => flag.to_string(),
            Value::Number(number) => number
                .as_f64()
                .map_or_else(|| number.to_string(), js_number),
            Value::String(text) => text.clone(),
        };
        parts.push(format!("{key}: {}", slice_utf16(&text, 40)));
        if parts.len() >= 2 {
            break;
        }
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

// ── One tool catalog ───────────────────────────────────────────────────────

/// What every call of one server shares.
struct Shared {
    registry: Arc<ToolRegistry>,
    context: Arc<ToolContext>,
    page: Arc<dyn PageEvents>,
    version: String,
    runtime: Handle,
}

impl Shared {
    /// The registry's tools, then this crate's own two unless the app already
    /// registered them (which is how it fixes their place in the list).
    fn defs(&self) -> Vec<ToolDef> {
        let mut defs = self.registry.defs();
        for own in [ToolResultMore.def(), ToolProfileSet.def()] {
            if !defs.iter().any(|def| def.name == own.name) {
                defs.push(own);
            }
        }
        defs
    }

    fn find(&self, name: &str) -> Option<Arc<dyn Tool>> {
        self.registry.find(name).or_else(|| match name {
            "tool_result_more" => Some(Arc::new(ToolResultMore) as Arc<dyn Tool>),
            "tool_profile_set" => Some(Arc::new(ToolProfileSet) as Arc<dyn Tool>),
            _ => None,
        })
    }

    /// Wrap EVERY non-browser tool call in a lightweight activity event. Browser
    /// tools already emit their own visual actions (cursor/box); the
    /// static-analysis tools (scripts, crypto, wasm, probes, …) otherwise run
    /// invisibly, which makes the UI look frozen. This surfaces them in the AI
    /// activity overlay so the user always sees what the agent is doing.
    async fn call_with_activity(
        &self,
        tool: Arc<dyn Tool>,
        name: &str,
        args: Value,
        access: Access,
        agent: Option<AgentId>,
    ) -> ToolResult {
        let non_browser = !name.starts_with("browser_");
        if non_browser {
            let detail = summarize_tool_args(&tool.def().input_schema, &args);
            let pretty = name.replace('_', " ");
            // Renderer activity log + an on-page "analyzing…" HUD so backend/static
            // analysis (scripts, crypto, wasm, probes) isn't invisible.
            self.page.activity_started(&pretty, detail.as_deref());
        }
        // Handing off and waiting touch no page, and tell nothing of what happened in it.
        let hand_off = matches!(name, "browser_hand_off" | "browser_wait_for_user");
        // An open dialog blocks the page, so any page command would hang until the user answers.
        if let Some(open) = self.page.open_dialog().filter(|_| !hand_off) {
            // What a page says in a tab the user holds is theirs alone.
            if open.user_held && access == Access::ReadOnly {
                return err(format!(
                    "A page {}() is open on screen and waits for the user. Ask the user to answer it, then retry.",
                    open.kind
                ));
            }
            return err(format!(
                "A page {}() is open on screen and waits for the user: \"{}\". Ask the user to answer it, then retry.",
                open.kind, open.message
            ));
        }
        let since = now_ms();
        let context = self.context.clone();
        let page = self.page.clone();
        let caller = agent.clone();
        // A drive tool acts on the page even where it only runs a script, so the app
        // refuses it in another agent's tab; reading that tab stays open.
        let reads = READ_TOOLS.contains(&name);
        // Its own task, so a tool that panics fails one call, not the session.
        let call = self.runtime.spawn(async move {
            let _busy = AgentBusy::enter(page);
            let call = as_tool_call(tool.call(&context, args));
            if reads {
                as_caller(access, caller, call).await
            } else {
                as_caller(access, caller, as_action(call)).await
            }
        });
        match call.await {
            Ok(res) => {
                // The SDK refused bad arguments before the wrapped handler ran,
                // so that refusal never carried notes: nothing "ran".
                let res = if refused_arguments(&res, name) || hand_off {
                    res
                } else {
                    let outside = access == Access::ReadOnly;
                    with_page_notes(res, since, name, self.page.as_ref(), outside)
                };
                let res = if agent.is_some() && !hand_off {
                    let browser = self.context.browser.as_ref();
                    as_caller(access, agent, async {
                        let res = match access {
                            Access::ReadOnly => with_dialog_notes(res, since, browser).await,
                            Access::Full => res,
                        };
                        with_popup_notes(res, browser).await
                    })
                    .await
                } else {
                    res
                };
                if non_browser {
                    self.page.activity_finished(false);
                }
                res
            }
            Err(failure) => {
                if non_browser {
                    self.page.activity_finished(true);
                }
                err(panic_message(failure))
            }
        }
    }
}

/// The addresses an outside caller gave: `cookie_list`'s `urls` and the override
/// address of `replay_request` and `repeater_send`.
fn given_urls(tool: &str, args: &Value) -> Vec<String> {
    let text = |value: &Value| value.as_str().map(str::to_owned);
    match tool {
        "cookie_list" => args["urls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(text)
            .collect(),
        "replay_request" => text(&args["overrides"]["url"]).into_iter().collect(),
        "repeater_send" => text(&args["modifications"]["url"]).into_iter().collect(),
        _ => Vec::new(),
    }
}

/// The addresses an outside call of `tool` reads cookies or storage of or sends
/// to: the ones it gave, else the captured address of its `requestId`
/// (`captured`), else the selected tab's address (`active`) for the reads.
fn aimed_urls(
    tool: &str,
    args: &Value,
    captured: impl Fn(&str) -> Option<String>,
    active: Option<&str>,
) -> Vec<String> {
    let given = given_urls(tool, args);
    if !given.is_empty() {
        return given;
    }
    match tool {
        "replay_request" | "repeater_send" => args["requestId"]
            .as_str()
            .and_then(captured)
            .into_iter()
            .collect(),
        "cookie_list" | "local_storage_get" | "session_storage_get" => {
            active.map(str::to_owned).into_iter().collect()
        }
        _ => Vec::new(),
    }
}

/// Whether `url` is an absolute http or https address with a host. A page fetch
/// resolves `//host/path` or `/path` against the selected tab, so the site gate
/// could not see where it goes.
fn absolute_web_url(url: &str) -> bool {
    let starts = |prefix: &str| {
        url.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    (starts("http://") || starts("https://")) && site_of(url).is_some()
}

/// Why an outside call aimed at `urls` must not run: the user holds a tab on the
/// same site (handed off, taken over or stopped), active or not.
fn held_site_refusal(urls: &[String], tabs: &[TabInfo]) -> Option<String> {
    tabs.iter().find_map(|tab| {
        let state = tab.control.as_ref().filter(|state| state.user_has_it())?;
        let site = site_of(&tab.url)?;
        if !urls
            .iter()
            .any(|url| site_of(url).as_deref() == Some(site.as_str()))
        {
            return None;
        }
        let number = tab.number;
        Some(if *state == ControlState::Stopped {
            format!(
                "The user stopped the agent on {site} (t{number}). Its cookies and requests \
                 to it are closed to you. Tell the user and end your turn."
            )
        } else {
            format!(
                "The user has a tab on {site} (t{number}), so its cookies and requests to it \
                 are closed to you until they give it back. Call browser_wait_for_user \
                 {{ tab: \"t{number}\" }} and retry when it returns done."
            )
        })
    })
}

/// Whether `res` is a tool's refusal of its arguments. Validating is the tool's
/// job here, and every tool crate words the refusal as the SDK did.
fn refused_arguments(res: &ToolResult, tool_name: &str) -> bool {
    let prefix = format!("Input validation error: Invalid arguments for tool {tool_name}: ");
    res.is_error
        && matches!(res.content.first(), Some(Content::Text { text }) if text.starts_with(&prefix))
}

/// The text of a thrown error, as the SDK put it in the tool result.
fn panic_message(failure: tokio::task::JoinError) -> String {
    let Ok(payload) = failure.try_into_panic() else {
        return "tool call was cancelled".to_owned();
    };
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "tool call panicked".to_owned()
    }
}

// ── The control socket ──────────────────────────────────────────────────────

/// Hands one socket call to the `Shared` dispatch.
fn socket_handler(shared: Arc<Shared>) -> rever_control::socket::Handler {
    Arc::new(move |call: rever_control::socket::Call, access: Access| {
        let name = call.tool;
        let args = call.args;
        // Not a tool: the CLI's catalog, so `revb list` and `revb describe`
        // need no second protocol.
        if name == "__catalog" {
            let tools: Vec<Value> = shared
                .defs()
                .into_iter()
                .map(|def| {
                    serde_json::json!({
                        "name": def.name,
                        "description": def.description,
                        "inputSchema": def.input_schema,
                    })
                })
                .collect();
            return rever_control::socket::Reply::result(
                serde_json::json!({ "version": shared.version, "tools": tools }),
            );
        }
        let Some(tool) = shared.find(&name) else {
            return rever_control::socket::Reply::error(format!("tool not found: {name}"));
        };
        // Here and not in the CLI, so `revb call`, `revb run` steps and raw
        // socket clients all meet the same rule.
        if access == Access::ReadOnly && !external_may_call(&name) {
            return rever_control::socket::Reply::refused(
                APPROVAL_REQUIRED,
                refusal_message(&name),
            );
        }
        let runtime = shared.runtime.clone();
        // Cookies of a site the user holds a tab on, and requests sent to it, stay
        // the user's whichever tab is active: the jar is shared by every tab.
        let site_tools = [
            "cookie_list",
            "local_storage_get",
            "session_storage_get",
            "replay_request",
            "repeater_send",
        ];
        if access == Access::ReadOnly && site_tools.contains(&name.as_str()) {
            if let Some(url) = given_urls(&name, &args)
                .into_iter()
                .find(|url| !absolute_web_url(url))
            {
                return rever_control::socket::Reply::error(format!(
                    "{url} is not an absolute http or https address. Outside agents must \
                     give a full address such as https://example.com/path."
                ));
            }
            let captured = |id: &str| {
                let store = shared
                    .context
                    .traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                store.get(id).map(|entry| entry.url.clone())
            };
            let tabs = runtime
                .block_on(shared.context.browser.tabs())
                .unwrap_or_default();
            let active = tabs
                .iter()
                .find(|tab| tab.active)
                .map(|tab| tab.url.as_str());
            let urls = aimed_urls(&name, &args, captured, active);
            if let Some(refusal) = held_site_refusal(&urls, &tabs) {
                return rever_control::socket::Reply::refused(APPROVAL_REQUIRED, refusal);
            }
        }
        let inner = shared.clone();
        let agent = match access {
            Access::ReadOnly => Some(AgentId::from_wire(call.agent.as_deref())),
            Access::Full => call.agent.as_deref().map(AgentId::own),
        };
        // A socket thread is not a runtime thread, so blocking here is safe.
        let result = runtime.block_on(async move {
            // A request captured while the user held its tab: only the tools that
            // hide its contents may take it. Closed by default for any other tool.
            if access == Access::ReadOnly && !HIDING_TOOLS.contains(&name.as_str()) {
                let held: Vec<String> = inner
                    .context
                    .traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .live_snapshot()
                    .into_iter()
                    .filter(|entry| entry.user_held)
                    .map(|entry| entry.request_id.clone())
                    .collect();
                if names_held_request(&args, &held) {
                    return err(HELD_REQUEST_REFUSAL.to_owned());
                }
            }
            // The user holds the tab this call drives or reads: only their button on
            // the pill gives it back. Listing tabs and waiting stay open.
            let gated = DRIVE_TOOLS.contains(&name.as_str()) || PAGE_READS.contains(&name.as_str());
            if access == Access::ReadOnly && gated {
                let takes_tab = tool.def().input_schema["properties"].get("tab").is_some();
                let tabs = inner.context.browser.tabs().await.unwrap_or_default();
                if let Some(refusal) = held_refusal(&name, &args, takes_tab, &tabs) {
                    return err(refusal);
                }
            }
            inner
                .call_with_activity(tool, &name, args, access, agent)
                .await
        });
        match serde_json::to_value(result) {
            Ok(value) => rever_control::socket::Reply::result(value),
            Err(e) => rever_control::socket::Reply::error(e.to_string()),
        }
    })
}

// ── Start and stop ──────────────────────────────────────────────────────────

/// What the app can supply beyond the tools and their context.
pub struct ServerOptions {
    /// Reported as the server version (the app's version).
    pub version: String,
    pub page: Arc<dyn PageEvents>,
    /// Clients in this process tree get every tool; others get the read and drive tools. The
    /// default is this process, so the app's own agents and in-process clients
    /// keep full access. `None` trusts nobody.
    pub trusted_root: Option<u32>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            trusted_root: Some(std::process::id()),
            page: Arc::new(NoPageEvents),
        }
    }
}

/// A running server. Dropping it closes the socket and removes the endpoint file.
pub struct ToolServer {
    /// The socket's path. Named `url` because the app passes it around as one.
    pub url: String,
    /// Published in `control-endpoint.json`. What a caller may run depends on
    /// its process, not on this token.
    pub token: String,
    endpoint_file: PathBuf,
    profile: Arc<ToolProfileState>,
    /// Kept alive, not read: dropping it stops the accept loop.
    #[allow(dead_code)]
    control: rever_control::socket::ControlServer,
    /// Kept alive, not read: dropping it kills the tool tasks.
    #[allow(dead_code)]
    runtime: tokio::runtime::Runtime,
}

impl ToolServer {
    /// The tool profile this server tracks.
    pub fn tool_profile(&self) -> &Arc<ToolProfileState> {
        &self.profile
    }

    pub fn close(self) {
        let _ = std::fs::remove_file(&self.endpoint_file);
    }
}

impl Drop for ToolServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.endpoint_file);
    }
}

pub fn start(registry: Arc<ToolRegistry>, context: Arc<ToolContext>) -> Result<ToolServer, String> {
    start_with(registry, context, ServerOptions::default())
}

pub fn start_with(
    registry: Arc<ToolRegistry>,
    context: Arc<ToolContext>,
    options: ServerOptions,
) -> Result<ToolServer, String> {
    let token = random_token()?;
    let profile = ToolProfileState::of(&context);
    let endpoint_file = endpoint_file_path(&context.data_dir);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("rever-tools")
        .enable_all()
        .build()
        .map_err(|e| format!("failed to start the tool runtime: {e}"))?;

    let shared = Arc::new(Shared {
        registry,
        context: context.clone(),
        page: options.page,
        version: options.version,
        runtime: runtime.handle().clone(),
    });

    let socket_path = context.data_dir.join("control.sock");
    let version = shared.version.clone();
    let control = rever_control::socket::serve(
        &socket_path,
        &token,
        options.trusted_root,
        socket_handler(shared),
    )
    .map_err(|e| format!("failed to open the control socket: {e}"))?;

    let url = socket_path.to_string_lossy().into_owned();
    eprintln!("[control] listening on {url}");
    write_endpoint_file(&endpoint_file, &url, Some(&socket_path), &token, &version);

    Ok(ToolServer {
        url,
        token,
        endpoint_file,
        profile,
        control,
        runtime,
    })
}

pub fn endpoint_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ENDPOINT_FILE)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Endpoint<'a> {
    url: &'a str,
    /// The app's version, so the CLI can warn about a stale guide.
    version: &'a str,
    /// The CLI's way in. Absent on a platform without Unix sockets.
    #[serde(skip_serializing_if = "Option::is_none")]
    socket: Option<String>,
    token: &'a str,
    pid: u32,
    started_at: String,
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// `new Date(ms).toISOString()` for the four-digit years a clock reports.
fn to_iso_string(ms: i64) -> String {
    let (year, month, day) = civil_from_days(ms.div_euclid(86_400_000));
    let ms_of_day = ms.rem_euclid(86_400_000);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        ms_of_day / 3_600_000,
        ms_of_day / 60_000 % 60,
        ms_of_day / 1_000 % 60,
        ms_of_day % 1_000
    )
}

fn write_endpoint_file(file: &Path, url: &str, socket: Option<&Path>, token: &str, version: &str) {
    let endpoint = Endpoint {
        url,
        version,
        socket: socket.map(|p| p.to_string_lossy().into_owned()),
        token,
        pid: std::process::id(),
        started_at: to_iso_string(now_ms()),
    };
    let written = serde_json::to_string_pretty(&endpoint)
        .map_err(std::io::Error::other)
        .and_then(|text| write_private_file(file, &text));
    if let Err(e) = written {
        eprintln!("[control] could not publish endpoint file: {e}");
    }
}

/// `randomBytes(24).toString('hex')`.
fn random_token() -> Result<String, String> {
    let mut bytes = [0_u8; 24];
    getrandom::fill(&mut bytes)
        .map_err(|e| format!("no random bytes for the control token: {e}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn tab(number: u32, url: &str, control: Option<ControlState>) -> TabInfo {
        TabInfo {
            number,
            url: url.to_owned(),
            control,
            ..TabInfo::default()
        }
    }

    #[test]
    fn aimed_urls_reads_cookie_urls_the_send_target_and_else_the_selected_tab() {
        let captured = |id: &str| (id == "1.1").then(|| "https://a.test/login".to_owned());
        let active = Some("https://www.bank.test/home");
        let urls = json!({ "urls": ["https://a.test/", "https://b.test/"] });
        assert_eq!(
            aimed_urls("cookie_list", &urls, captured, active),
            ["https://a.test/", "https://b.test/"]
        );
        for tool in ["cookie_list", "local_storage_get", "session_storage_get"] {
            assert_eq!(
                aimed_urls(tool, &json!({}), captured, active),
                ["https://www.bank.test/home"],
                "{tool}"
            );
        }
        let replay = json!({ "requestId": "1.1" });
        assert_eq!(
            aimed_urls("replay_request", &replay, captured, active),
            ["https://a.test/login"]
        );
        let moved = json!({ "requestId": "1.1", "overrides": { "url": "https://c.test/" } });
        assert_eq!(
            aimed_urls("replay_request", &moved, captured, active),
            ["https://c.test/"]
        );
        let fresh = json!({ "modifications": { "url": "https://d.test/" } });
        assert_eq!(
            aimed_urls("repeater_send", &fresh, captured, active),
            ["https://d.test/"]
        );
        assert!(aimed_urls("repeater_send", &json!({}), captured, active).is_empty());
        assert!(aimed_urls("list_requests", &urls, captured, active).is_empty());
    }

    #[test]
    fn only_absolute_http_addresses_are_accepted_from_outside() {
        for good in [
            "https://bank.test/x",
            "HTTP://127.0.0.1:9/",
            "http://localhost/",
        ] {
            assert!(absolute_web_url(good), "{good}");
        }
        for bad in [
            "//bank.test/api/x",
            "/api/x",
            "api/x",
            "bank.test",
            "https:bank.test",
            "https:\\\\bank.test",
            " https://bank.test/",
            "javascript:fetch('/')",
            "ftp://bank.test/",
            "https://",
        ] {
            assert!(!absolute_web_url(bad), "{bad}");
        }
    }

    #[test]
    fn a_held_tab_closes_its_whole_site_and_nothing_else() {
        let handed = ControlState::HandedOff {
            reason: "Sign in".to_owned(),
        };
        let tabs = [
            tab(1, "https://mail.other.test/", None),
            tab(2, "https://shop.test/", Some(ControlState::Agent)),
            tab(3, "https://login.bank.test/signin?next=1", Some(handed)),
        ];
        let urls = |list: &[&str]| list.iter().map(|u| (*u).to_owned()).collect::<Vec<_>>();
        let refusal = held_site_refusal(&urls(&["https://api.bank.test/me"]), &tabs)
            .expect("bank.test is held");
        assert!(refusal.contains("bank.test (t3)"), "{refusal}");
        assert!(refusal.contains("browser_wait_for_user"), "{refusal}");
        assert!(!refusal.contains("next=1"), "{refusal}");
        for free in [
            "https://shop.test/",
            "https://mail.other.test/",
            "http://127.0.0.1:9/",
        ] {
            assert_eq!(held_site_refusal(&urls(&[free]), &tabs), None, "{free}");
        }
        let stopped = [tab(
            4,
            "http://127.0.0.1:8080/",
            Some(ControlState::Stopped),
        )];
        let refusal = held_site_refusal(&urls(&["http://localhost:9/x"]), &stopped)
            .expect("loopback is one site");
        assert!(refusal.contains("stopped"), "{refusal}");
    }
}
