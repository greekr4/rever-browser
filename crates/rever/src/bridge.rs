//! How tools reach the page: [`AppBrowser`] implements the tools' `Browser`
//! trait on any thread by queueing a [`Command`] for the main thread, where the
//! engine lives, and waiting for the answer.

use std::str::FromStr;

use futures::channel::mpsc::UnboundedSender;
use futures::channel::oneshot;
use rever_tools_api::caller::AgentId;
use rever_tools_api::handoff::{Approval, ApprovalDetail, UserOutcome};
use rever_tools_api::tool::{
    BoxFuture, Browser, Cookie, DialogRecord, Input, OriginStorage, PageInfo, PopupReceipt, TabInfo,
};
use serde_json::Value;
use servo::{
    Code, InputEvent, JSValue, Key, KeyState, KeyboardEvent, Location, Modifiers, MouseButton,
    MouseButtonAction, MouseButtonEvent, MouseMoveEvent, WebViewPoint, WheelDelta, WheelEvent,
    WheelMode,
};
use servo_base::id::BrowsingContextId;

type Answer<T> = oneshot::Sender<Result<T, String>>;

/// What [`Command::NavigateTab`] answers when its tab is closed.
pub const TAB_GONE: &str = "the tab is closed";

/// The tab a page command acts on: by index (`for_tab`), or by the tab's stable
/// number (`for_tab_number`), which never falls onto another tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Index(usize),
    Number(u32),
}

/// One request from a tool, answered on the main thread.
pub enum Command {
    // The leading `Option<Target>` is the tab (None = the active tab); `for_tab`
    // and `for_tab_number` set it so a tool can act on a background tab.
    Page(Option<Target>, Answer<PageInfo>),
    Navigate(Option<Target>, String, Answer<()>),
    /// Load a URL in the tab with this id, and only there: a tab that closed
    /// answers [`TAB_GONE`].
    NavigateTab(crate::engine::TabId, String, Answer<()>),
    /// Evaluate in the tab with this id, and only there: a tab that closed answers
    /// [`TAB_GONE`].
    EvaluateTab(crate::engine::TabId, String, Answer<Value>),
    Back(Answer<()>),
    Forward(Answer<()>),
    Reload(Answer<()>),
    Evaluate(Option<Target>, String, Answer<Value>),
    Screenshot(Option<Target>, Answer<Vec<u8>>),
    Input(Input, Answer<()>),
    Viewport(Answer<(u32, u32)>),
    AddInitScript(String, Answer<String>),
    RemoveInitScript(String, Answer<()>),
    /// The agent's decision for a request a modify rule holds.
    Decide(String, crate::intercept::Decision, Answer<()>),
    WriteClipboard(String, Answer<()>),
    /// Mobile mode on or off.
    SetViewport(bool, Answer<()>),
    Tabs(Answer<Vec<TabInfo>>),
    SelectTab(usize, Answer<()>),
    /// Open a URL in a tab without selecting it; answers the new tab's index and id.
    /// `true` marks the scan's own tab: it is enrolled before it sends a request.
    OpenTab(String, bool, Answer<(usize, crate::engine::TabId)>),
    /// Close the tab with this `TabInfo::number`.
    CloseTab(u32, Answer<()>),
    /// Give the tab with this number to the user, with the agent's reason.
    HandOff(u32, String, Answer<()>),
    /// Answered when the user gives the tab with this number back, stops or closes it.
    WaitForUser(u32, Answer<UserOutcome>),
    /// An approval on the pill of the tab with this number, for at most the duration.
    AskApproval(u32, ApprovalDetail, std::time::Duration, Answer<Approval>),
    /// The popups of this outside agent's actions not reported yet; each is handed out
    /// once. `None` takes every agent's.
    TakePopups(Option<AgentId>, Answer<Vec<PopupReceipt>>),
    ArmDialog(bool, Option<String>, Answer<()>),
    /// The last dialogs; an outside agent's id leaves out those of other agents' tabs.
    DialogHistory(usize, Option<AgentId>, Answer<(bool, Vec<DialogRecord>)>),
    ClearDialogs(Answer<()>),
    SetDialogAutoDismiss(bool, Answer<()>),
    /// A RendererBridge request (op + payload), e.g. "scan:launch" from
    /// redteam_start; answered with the interface's reply value.
    InterfaceAsk(String, Value, Answer<Value>),
    Cookies(String, Answer<Vec<Cookie>>),
    /// A cookie to store for a URL; an expired one deletes.
    SetCookie(String, Cookie, Answer<()>),
    /// Clear the web storage of one origin; answers the kinds that held data.
    ClearOriginStorage(String, OriginStorage, Answer<OriginStorage>),
    /// Files for the next file picker, and the tab number and origin it must have.
    ArmFiles(Vec<String>, Option<(u32, String)>, Answer<()>),
    /// Evaluate in a frame's document (`None`: the tab's own), whatever its origin.
    EvaluateIn(
        Option<Target>,
        Option<BrowsingContextId>,
        String,
        Answer<JSValue>,
    ),
    /// The frame an `<iframe>` element holds: the element as `EvaluateIn` answered it.
    FrameOf(
        Option<Target>,
        Option<BrowsingContextId>,
        String,
        Answer<BrowsingContextId>,
    ),
    /// A notice for the window's corner; nothing waits for it.
    Toast(rever_ui_menus::page_event_toast::PageEvent),
    /// A command a control client's tool call sent: the agent's, not the app's own.
    /// The id is set when the caller is outside the app (see `caller::agent`). `true`:
    /// the call acts on the page (see `caller::acting`), so even a script drives its tab.
    ByAgent(Box<Command>, Option<AgentId>, bool),
}

/// Which tab a command acts on, for a public exploration's rule on agents' commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The tab at this index, or the active tab when `None`.
    Index(Option<usize>),
    /// The active tab, which no argument can change.
    Active,
    /// It selects another tab, so the owner's view changes.
    Switch,
    /// No page in particular.
    Free,
}

impl Command {
    /// The tab this command acts on. `index_of` says where a target is in the tab
    /// list now.
    pub fn reach(&self, index_of: impl Fn(Target) -> usize) -> Reach {
        match self {
            Command::Page(target, _)
            | Command::Navigate(target, ..)
            | Command::Evaluate(target, ..)
            | Command::Screenshot(target, _)
            | Command::EvaluateIn(target, ..)
            | Command::FrameOf(target, ..) => Reach::Index(target.map(index_of)),
            Command::Back(_) | Command::Forward(_) | Command::Reload(_) | Command::Input(..) => {
                Reach::Active
            }
            // Closing can move the owner's view as selecting does.
            Command::SelectTab(..) | Command::CloseTab(..) => Reach::Switch,
            _ => Reach::Free,
        }
    }

    /// Answer the command with `error` instead of running it. A toast has no answer.
    pub fn refuse(self, error: String) {
        // Exhaustive on purpose: a refused command that drops its answer reaches the
        // caller as "the browser window is closed" instead of the refusal.
        match self {
            Command::Page(_, answer) => drop(answer.send(Err(error))),
            Command::Evaluate(_, _, answer) | Command::EvaluateTab(_, _, answer) => {
                drop(answer.send(Err(error)))
            }
            Command::InterfaceAsk(_, _, answer) => drop(answer.send(Err(error))),
            Command::Screenshot(_, answer) => drop(answer.send(Err(error))),
            Command::EvaluateIn(_, _, _, answer) => drop(answer.send(Err(error))),
            Command::FrameOf(_, _, _, answer) => drop(answer.send(Err(error))),
            Command::OpenTab(_, _, answer) => drop(answer.send(Err(error))),
            Command::Navigate(_, _, answer)
            | Command::NavigateTab(_, _, answer)
            | Command::SetViewport(_, answer)
            | Command::ArmDialog(_, _, answer)
            | Command::Back(answer)
            | Command::Forward(answer)
            | Command::Reload(answer)
            | Command::Input(_, answer)
            | Command::SelectTab(_, answer)
            | Command::CloseTab(_, answer)
            | Command::HandOff(_, _, answer)
            | Command::ArmFiles(_, _, answer)
            | Command::RemoveInitScript(_, answer)
            | Command::Decide(_, _, answer)
            | Command::WriteClipboard(_, answer)
            | Command::ClearDialogs(answer)
            | Command::SetDialogAutoDismiss(_, answer)
            | Command::SetCookie(_, _, answer) => drop(answer.send(Err(error))),
            Command::WaitForUser(_, answer) => drop(answer.send(Err(error))),
            Command::AskApproval(_, _, _, answer) => drop(answer.send(Err(error))),
            Command::ClearOriginStorage(_, _, answer) => drop(answer.send(Err(error))),
            Command::TakePopups(_, answer) => drop(answer.send(Err(error))),
            Command::DialogHistory(_, _, answer) => drop(answer.send(Err(error))),
            Command::Viewport(answer) => drop(answer.send(Err(error))),
            Command::AddInitScript(_, answer) => drop(answer.send(Err(error))),
            Command::Tabs(answer) => drop(answer.send(Err(error))),
            Command::Cookies(_, answer) => drop(answer.send(Err(error))),
            Command::ByAgent(command, ..) => command.refuse(error),
            Command::Toast(_) => {}
        }
    }
}

pub struct AppBrowser {
    commands: UnboundedSender<Command>,
    wake: UnboundedSender<()>,
    /// The tab a `for_tab` or `for_tab_number` handle acts on; None drives the
    /// active tab.
    target: Option<Target>,
}

impl AppBrowser {
    pub fn new(commands: UnboundedSender<Command>, wake: UnboundedSender<()>) -> Self {
        Self {
            commands,
            wake,
            target: None,
        }
    }

    /// The raw channel pair, for callers that queue commands without an
    /// AppBrowser target (the RendererBridge subscription in start_control).
    pub fn channels(&self) -> (UnboundedSender<Command>, UnboundedSender<()>) {
        (self.commands.clone(), self.wake.clone())
    }

    /// Show `event` in the window's corner.
    pub(crate) fn toast(&self, event: rever_ui_menus::page_event_toast::PageEvent) {
        let _ = self.commands.unbounded_send(Command::Toast(event));
        let _ = self.wake.unbounded_send(());
    }

    pub(crate) fn ask<T: Send + 'static>(
        &self,
        make: impl FnOnce(Answer<T>) -> Command,
    ) -> BoxFuture<'static, Result<T, String>> {
        let (answer, answered) = oneshot::channel();
        let command = make(answer);
        let command = if rever_control_server::in_tool_call() {
            Command::ByAgent(
                Box::new(command),
                rever_tools_api::caller::agent(),
                rever_tools_api::caller::acting(),
            )
        } else {
            command
        };
        let sent = self.commands.unbounded_send(command).is_ok();
        let _ = self.wake.unbounded_send(());
        Box::pin(async move {
            if !sent {
                return Err("the browser window is closed".to_owned());
            }
            answered
                .await
                .unwrap_or_else(|_| Err("the browser window is closed".to_owned()))
        })
    }
}

impl Browser for AppBrowser {
    fn page(&self) -> BoxFuture<'_, Result<PageInfo, String>> {
        let target = self.target;
        self.ask(move |answer| Command::Page(target, answer))
    }

    fn navigate<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<(), String>> {
        let target = self.target;
        self.ask(move |answer| Command::Navigate(target, url.to_owned(), answer))
    }

    fn for_tab(&self, index: usize) -> Option<std::sync::Arc<dyn Browser>> {
        Some(std::sync::Arc::new(AppBrowser {
            commands: self.commands.clone(),
            wake: self.wake.clone(),
            target: Some(Target::Index(index)),
        }))
    }

    fn for_tab_number(&self, number: u32) -> Option<std::sync::Arc<dyn Browser>> {
        Some(std::sync::Arc::new(AppBrowser {
            commands: self.commands.clone(),
            wake: self.wake.clone(),
            target: Some(Target::Number(number)),
        }))
    }

    fn back(&self) -> BoxFuture<'_, Result<(), String>> {
        self.ask(Command::Back)
    }

    fn forward(&self) -> BoxFuture<'_, Result<(), String>> {
        self.ask(Command::Forward)
    }

    fn reload(&self) -> BoxFuture<'_, Result<(), String>> {
        self.ask(Command::Reload)
    }

    fn evaluate_in_frame<'a>(
        &'a self,
        frames: &'a [String],
        expression: &'a str,
    ) -> BoxFuture<'a, Result<Value, String>> {
        let target = self.target;
        Box::pin(async move {
            let mut frame = None;
            for element in frames {
                let found = self
                    .ask(|answer| Command::EvaluateIn(target, frame, element.clone(), answer))
                    .await?;
                let JSValue::Element(element) = found else {
                    return Err(
                        "the frame is no longer on the page — call browser_snapshot again"
                            .to_owned(),
                    );
                };
                frame = Some(
                    self.ask(|answer| Command::FrameOf(target, frame, element, answer))
                        .await?,
                );
            }
            let value = self
                .ask(|answer| Command::EvaluateIn(target, frame, expression.to_owned(), answer))
                .await?;
            Ok(js_to_json(&value))
        })
    }

    fn evaluate<'a>(&'a self, expression: &'a str) -> BoxFuture<'a, Result<Value, String>> {
        let poller = AppBrowser {
            commands: self.commands.clone(),
            wake: self.wake.clone(),
            target: self.target,
        };
        let expression = expression.to_owned();
        Box::pin(evaluate_awaiting(poller, expression))
    }

    fn screenshot(&self) -> BoxFuture<'_, Result<Vec<u8>, String>> {
        let target = self.target;
        self.ask(move |answer| Command::Screenshot(target, answer))
    }

    fn input(&self, input: Input) -> BoxFuture<'_, Result<(), String>> {
        self.ask(|answer| Command::Input(input, answer))
    }

    fn viewport(&self) -> BoxFuture<'_, Result<(u32, u32), String>> {
        self.ask(Command::Viewport)
    }

    fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
        self.ask(Command::Tabs)
    }

    fn select_tab(&self, index: usize) -> BoxFuture<'_, Result<(), String>> {
        self.ask(|answer| Command::SelectTab(index, answer))
    }

    fn open_tab<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<usize, String>> {
        let opened = self.ask(|answer| Command::OpenTab(url.to_owned(), false, answer));
        Box::pin(async move { opened.await.map(|(index, _)| index) })
    }

    fn close_tab(&self, number: u32) -> BoxFuture<'_, Result<(), String>> {
        self.ask(|answer| Command::CloseTab(number, answer))
    }

    fn hand_off(&self, number: u32, reason: String) -> BoxFuture<'_, Result<(), String>> {
        self.ask(|answer| Command::HandOff(number, reason, answer))
    }

    fn wait_for_user(&self, number: u32) -> BoxFuture<'_, Result<UserOutcome, String>> {
        self.ask(|answer| Command::WaitForUser(number, answer))
    }

    fn request_user_approval(
        &self,
        number: u32,
        detail: ApprovalDetail,
        timeout: std::time::Duration,
    ) -> BoxFuture<'_, Result<Approval, String>> {
        self.ask(|answer| Command::AskApproval(number, detail, timeout, answer))
    }

    fn take_popups(&self) -> BoxFuture<'_, Result<Vec<PopupReceipt>, String>> {
        let agent = rever_tools_api::caller::agent();
        self.ask(|answer| Command::TakePopups(agent, answer))
    }

    fn cookies<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Vec<Cookie>, String>> {
        self.ask(|answer| Command::Cookies(url.to_owned(), answer))
    }

    fn set_cookie<'a>(&'a self, url: &'a str, cookie: Cookie) -> BoxFuture<'a, Result<(), String>> {
        self.ask(|answer| Command::SetCookie(url.to_owned(), cookie, answer))
    }

    fn delete_cookie<'a>(
        &'a self,
        url: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        // A cookie that has already expired replaces the stored one and is dropped.
        let expired = Cookie {
            name: name.to_owned(),
            expires: Some(0.0),
            ..Cookie::default()
        };
        self.ask(|answer| Command::SetCookie(url.to_owned(), expired, answer))
    }

    fn clear_origin_storage<'a>(
        &'a self,
        origin: &'a str,
        which: OriginStorage,
    ) -> BoxFuture<'a, Result<OriginStorage, String>> {
        self.ask(|answer| Command::ClearOriginStorage(origin.to_owned(), which, answer))
    }

    fn arm_dialog_answer(
        &self,
        accept: bool,
        prompt_text: Option<String>,
    ) -> BoxFuture<'_, Result<(), String>> {
        self.ask(|answer| Command::ArmDialog(accept, prompt_text, answer))
    }

    fn dialog_history(
        &self,
        limit: usize,
    ) -> BoxFuture<'_, Result<(bool, Vec<DialogRecord>), String>> {
        let agent = rever_tools_api::caller::agent();
        self.ask(|answer| Command::DialogHistory(limit, agent, answer))
    }

    fn clear_dialog_history(&self) -> BoxFuture<'_, Result<(), String>> {
        self.ask(Command::ClearDialogs)
    }

    fn set_dialog_auto_dismiss(&self, enabled: bool) -> BoxFuture<'_, Result<(), String>> {
        self.ask(|answer| Command::SetDialogAutoDismiss(enabled, answer))
    }

    fn arm_file_paths(
        &self,
        paths: Vec<String>,
        target: Option<(u32, String)>,
    ) -> BoxFuture<'_, Result<(), String>> {
        self.ask(|answer| Command::ArmFiles(paths, target, answer))
    }

    fn add_init_script<'a>(&'a self, source: &'a str) -> BoxFuture<'a, Result<String, String>> {
        self.ask(|answer| Command::AddInitScript(source.to_owned(), answer))
    }

    fn remove_init_script<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), String>> {
        self.ask(|answer| Command::RemoveInitScript(id.to_owned(), answer))
    }

    fn set_viewport_mode(&self, mobile: bool) -> BoxFuture<'_, Result<(), String>> {
        self.ask(|answer| Command::SetViewport(mobile, answer))
    }

    /// `intercept::on_load` answers fenced requests before they are sent.
    fn holds_fenced_requests(&self) -> bool {
        true
    }

    fn write_clipboard<'a>(&'a self, text: &'a str) -> BoxFuture<'a, Result<(), String>> {
        self.ask(|answer| Command::WriteClipboard(text.to_owned(), answer))
    }
}

/// The tools' cookie as the engine's.
pub fn to_engine_cookie(cookie: &Cookie) -> cookie::Cookie<'static> {
    let mut out = cookie::Cookie::new(cookie.name.clone(), cookie.value.clone());
    if !cookie.domain.is_empty() {
        out.set_domain(cookie.domain.clone());
    }
    out.set_path(if cookie.path.is_empty() {
        "/".to_owned()
    } else {
        cookie.path.clone()
    });
    out.set_http_only(cookie.http_only);
    out.set_secure(cookie.secure);
    out.set_same_site(match cookie.same_site.as_deref() {
        Some("Strict") => Some(cookie::SameSite::Strict),
        Some("Lax") => Some(cookie::SameSite::Lax),
        Some("None") => Some(cookie::SameSite::None),
        _ => None,
    });
    if let Some(seconds) = cookie.expires {
        // Out of range reads as "already expired", which is what such a date means.
        let at = cookie::time::OffsetDateTime::from_unix_timestamp(seconds as i64)
            .unwrap_or(cookie::time::OffsetDateTime::UNIX_EPOCH);
        out.set_expires(at);
    }
    out
}

/// The engine's cookie as the tools'.
pub fn from_engine_cookie(cookie: &cookie::Cookie<'_>) -> Cookie {
    Cookie {
        name: cookie.name().to_owned(),
        value: cookie.value().to_owned(),
        domain: cookie.domain().unwrap_or_default().to_owned(),
        path: cookie.path().unwrap_or("/").to_owned(),
        expires: cookie
            .expires_datetime()
            .map(|at| at.unix_timestamp() as f64),
        http_only: cookie.http_only().unwrap_or(false),
        secure: cookie.secure().unwrap_or(false),
        same_site: cookie.same_site().map(|same_site| same_site.to_string()),
    }
}

/// Servo's script result as plain JSON. Element and window handles become their id strings.
/// `evaluate_javascript` answers with the first frame of the result, so a
/// Promise serialises to `{}` — async IIFEs (repeater_send, awaited
/// browser_evaluate) came back empty. The wrapper runs the script via indirect
/// eval: sync values and throws ride the first answer, a Promise parks its
/// resolution in a page-global slot that we poll until it is set.
const EVAL_PROMISE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const EVAL_POLL_MS: std::time::Duration = std::time::Duration::from_millis(60);

async fn evaluate_awaiting(browser: AppBrowser, expression: String) -> Result<Value, String> {
    static NEXT_SLOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let slot = format!(
        "__reverAwait{}",
        NEXT_SLOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let js_string = |s: &str| serde_json::Value::from(s).to_string();
    let target = browser.target;
    let wrap = format!(
        "(()=>{{try{{const v=(0,eval)({expr});\
if(v&&typeof v.then===\"function\"){{const k={slot};window[k]=undefined;\
Promise.resolve(v).then(r=>{{try{{window[k]={{ok:JSON.stringify(r===undefined?null:r)}}}}\
catch(e){{window[k]={{ok:\"null\"}}}}}},e=>{{window[k]={{err:String(e&&e.message||e)}}}});\
return{{__pending:true}}}}return{{__sync:v===undefined?null:v}}}}\
catch(e){{return{{__throw:String(e&&e.message||e)}}}}}})()",
        expr = js_string(&expression),
        slot = js_string(&slot),
    );
    let first = browser
        .ask(|answer| Command::Evaluate(target, wrap, answer))
        .await?;
    let object = first
        .as_object()
        .ok_or_else(|| format!("evaluate: unexpected result {first}"))?;
    if object.get("__pending").and_then(Value::as_bool) == Some(true) {
        let read = format!("window[{}]", js_string(&slot));
        let cleanup = format!("delete window[{}]", js_string(&slot));
        let deadline = std::time::Instant::now() + EVAL_PROMISE_TIMEOUT;
        loop {
            if std::time::Instant::now() >= deadline {
                let _ = browser
                    .ask(|answer| Command::Evaluate(target, cleanup, answer))
                    .await;
                return Err("evaluate: the promise did not settle within 30s".to_owned());
            }
            tokio::time::sleep(EVAL_POLL_MS).await;
            let parked = browser
                .ask(|answer| Command::Evaluate(target, read.clone(), answer))
                .await?;
            // Undefined (not resolved yet) and a resolved `null` both read back
            // as JSON null — tell them apart by wrapping the value in {ok}.
            if parked.is_null() {
                continue;
            }
            let _ = browser
                .ask(|answer| Command::Evaluate(target, cleanup, answer))
                .await;
            if let Some(error) = parked.get("err").and_then(Value::as_str) {
                return Err(error.to_owned());
            }
            let json = parked.get("ok").and_then(Value::as_str).unwrap_or("null");
            return serde_json::from_str(json)
                .map_err(|error| format!("evaluate: the promise result was not JSON: {error}"));
        }
    }
    if let Some(thrown) = object.get("__throw").and_then(Value::as_str) {
        return Err(thrown.to_owned());
    }
    Ok(object.get("__sync").cloned().unwrap_or(Value::Null))
}

pub fn js_to_json(value: &JSValue) -> Value {
    match value {
        JSValue::Undefined | JSValue::Null => Value::Null,
        JSValue::Boolean(b) => Value::Bool(*b),
        JSValue::Number(n) => serde_json::Number::from_f64(*n).map_or(Value::Null, |number| {
            // Whole numbers print as integers, as JSON.stringify does.
            if n.fract() == 0.0 && n.abs() < 9e15 {
                Value::from(*n as i64)
            } else {
                Value::Number(number)
            }
        }),
        JSValue::String(s)
        | JSValue::Element(s)
        | JSValue::ShadowRoot(s)
        | JSValue::Frame(s)
        | JSValue::Window(s) => Value::String(s.clone()),
        JSValue::Array(items) => Value::Array(items.iter().map(js_to_json).collect()),
        JSValue::Object(map) => {
            // Servo hands the object over as a hash map: key order is already lost.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|key| (key.clone(), js_to_json(&map[key])))
                    .collect(),
            )
        }
    }
}

/// A tool's input → the engine events that perform it. Coordinates are CSS pixels.
pub fn input_events(input: &Input, scale: f64) -> Vec<InputEvent> {
    let at = |x: f64, y: f64| WebViewPoint::Page(euclid::Point2D::new(x as f32, y as f32));
    let key = |state, key: Key| InputEvent::Keyboard(KeyboardEvent::from_state_and_key(state, key));
    match input {
        Input::MouseMove { x, y } => vec![InputEvent::MouseMove(MouseMoveEvent::new(at(*x, *y)))],
        // Move first so the press lands on the element under the new position.
        Input::MouseDown { x, y } => vec![
            InputEvent::MouseMove(MouseMoveEvent::new(at(*x, *y))),
            InputEvent::MouseButton(MouseButtonEvent::new(
                MouseButtonAction::Down,
                MouseButton::Primary,
                at(*x, *y),
            )),
        ],
        Input::MouseUp { x, y } => vec![InputEvent::MouseButton(MouseButtonEvent::new(
            MouseButtonAction::Up,
            MouseButton::Primary,
            at(*x, *y),
        ))],
        Input::MouseButton { x, y, down, button } => {
            let button = match button {
                1 => MouseButton::Auxiliary,
                2 => MouseButton::Secondary,
                _ => MouseButton::Primary,
            };
            let (action, moved) = match down {
                // Move first, as for the plain press.
                true => (
                    MouseButtonAction::Down,
                    Some(InputEvent::MouseMove(MouseMoveEvent::new(at(*x, *y)))),
                ),
                false => (MouseButtonAction::Up, None),
            };
            let press = InputEvent::MouseButton(MouseButtonEvent::new(action, button, at(*x, *y)));
            moved.into_iter().chain([press]).collect()
        }
        // Tools use "positive scrolls down"; Servo uses "positive scrolls up", in device pixels.
        Input::Wheel { x, y, dx, dy } => vec![InputEvent::Wheel(WheelEvent::new(
            WheelDelta {
                x: -dx * scale,
                y: -dy * scale,
                z: 0.0,
                mode: WheelMode::DeltaPixel,
            },
            at(*x, *y),
            // No held key: a tool names both axes itself, so Shift must not swap them.
            Modifiers::empty(),
        ))],
        Input::Key { key: name } => match Key::from_str(name) {
            Ok(parsed) => vec![
                key(KeyState::Down, parsed.clone()),
                key(KeyState::Up, parsed),
            ],
            Err(_) => vec![],
        },
        Input::KeyChord {
            key: name,
            modifiers,
        } => {
            let Ok(parsed) = Key::from_str(name) else {
                return vec![];
            };
            // The tools' bits: Alt 1, Control 2, Meta 4, Shift 8.
            let mut held = Modifiers::empty();
            held.set(Modifiers::ALT, modifiers & 1 != 0);
            held.set(Modifiers::CONTROL, modifiers & 2 != 0);
            held.set(Modifiers::META, modifiers & 4 != 0);
            held.set(Modifiers::SHIFT, modifiers & 8 != 0);
            [KeyState::Down, KeyState::Up]
                .map(|state| {
                    InputEvent::Keyboard(KeyboardEvent::new_without_event(
                        state,
                        parsed.clone(),
                        Code::Unidentified,
                        Location::Standard,
                        held,
                        false,
                        false,
                    ))
                })
                .to_vec()
        }
        Input::Text { text } => text
            .chars()
            .flat_map(|ch| {
                let character = Key::Character(ch.to_string());
                [
                    key(KeyState::Down, character.clone()),
                    key(KeyState::Up, character),
                ]
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use futures::StreamExt;
    use serde_json::json;

    use super::*;

    #[test]
    fn a_refused_hand_off_wait_approval_arm_or_clear_answers_with_the_refusal() {
        use futures::channel::oneshot::{Receiver, channel};
        fn refused<T: std::fmt::Debug>(make: impl FnOnce(Answer<T>) -> Command) -> String {
            let (answer, mut receiver): (_, Receiver<Result<T, String>>) = channel();
            make(answer).refuse("no".to_owned());
            match receiver.try_recv() {
                Ok(Some(Err(error))) => error,
                other => format!("{other:?}"),
            }
        }
        assert_eq!(refused(|a| Command::HandOff(3, "Sign in".into(), a)), "no");
        assert_eq!(refused(|a| Command::WaitForUser(3, a)), "no");
        assert_eq!(
            refused(|a| Command::AskApproval(
                3,
                ApprovalDetail::UploadFile {
                    name: "f".into(),
                    bytes: 1,
                    folder: "~".into(),
                    site: "https://a.test".into(),
                },
                std::time::Duration::from_secs(1),
                a
            )),
            "no"
        );
        assert_eq!(refused(|a| Command::ArmFiles(Vec::new(), None, a)), "no");
        assert_eq!(
            refused(|a| Command::ClearOriginStorage(
                "https://a.test".into(),
                OriginStorage::default(),
                a
            )),
            "no"
        );
        assert_eq!(
            refused(|a| Command::ByAgent(Box::new(Command::WaitForUser(3, a)), None, true)),
            "no"
        );
    }

    /// A pump that answers each Evaluate with the next scripted result, standing
    /// in for the main thread's command loop.
    async fn scripted_pump(scripted: Vec<Result<Value, String>>) -> AppBrowser {
        let (commands, mut receiver) = futures::channel::mpsc::unbounded::<Command>();
        let (wake, _keep_open) = futures::channel::mpsc::unbounded::<()>();
        tokio::spawn(async move {
            let mut answers = scripted.into_iter();
            while let Some(command) = receiver.next().await {
                if let Command::Evaluate(_, _, answer) = command {
                    let _ = answer.send(answers.next().expect("pump ran out of scripted answers"));
                }
            }
        });
        AppBrowser {
            commands,
            wake,
            target: None,
        }
    }

    /// A browser handle, and the queue the main thread reads its commands from.
    fn handle() -> (
        AppBrowser,
        futures::channel::mpsc::UnboundedReceiver<Command>,
    ) {
        let (commands, queue) = futures::channel::mpsc::unbounded::<Command>();
        let (wake, _) = futures::channel::mpsc::unbounded::<()>();
        (AppBrowser::new(commands, wake), queue)
    }

    #[test]
    fn app_own_calls_arrive_without_agent_mark() {
        let (browser, mut queue) = handle();
        drop(browser.reload());
        assert!(matches!(queue.try_recv(), Ok(Command::Reload(_))));
    }

    #[tokio::test]
    async fn commands_sent_inside_tool_call_carry_agent_mark() {
        let (browser, mut queue) = handle();
        rever_control_server::as_tool_call(async { drop(browser.reload()) }).await;
        let Ok(Command::ByAgent(inner, agent, acting)) = queue.try_recv() else {
            panic!("the command carries no agent mark");
        };
        assert!(matches!(*inner, Command::Reload(_)));
        assert_eq!((agent, acting), (None, false));
    }

    #[tokio::test]
    async fn an_outside_callers_commands_say_so() {
        let (browser, mut queue) = handle();
        let call = async { drop(browser.reload()) };
        rever_control_server::as_tool_call(rever_tools_api::caller::as_external(call)).await;
        let Ok(Command::ByAgent(_, agent, _)) = queue.try_recv() else {
            panic!("the command carries no agent mark");
        };
        assert_eq!(agent, Some(rever_tools_api::caller::AgentId::legacy()));
        // A caller that sent an id: its commands and its popup claim carry it.
        let id = rever_tools_api::caller::AgentId::from_wire(Some("pid:42:7"));
        let call = async {
            drop(browser.reload());
            drop(browser.take_popups());
        };
        rever_control_server::as_tool_call(rever_tools_api::caller::as_external_agent(
            id.clone(),
            call,
        ))
        .await;
        assert!(
            matches!(queue.try_recv(), Ok(Command::ByAgent(_, Some(agent), false)) if agent == id)
        );
        let Ok(Command::ByAgent(popups, ..)) = queue.try_recv() else {
            panic!("the popup claim carries no agent mark");
        };
        assert!(matches!(&*popups, Command::TakePopups(Some(agent), _) if *agent == id));
        // A drive tool's page command says it acts, so the app treats a script or a
        // look at the page as driving its tab.
        let click = async { drop(browser.screenshot()) };
        let click = rever_tools_api::caller::as_external_agent(
            id.clone(),
            rever_tools_api::caller::as_action(click),
        );
        rever_control_server::as_tool_call(click).await;
        assert!(matches!(
            queue.try_recv(),
            Ok(Command::ByAgent(inner, Some(_), true)) if matches!(*inner, Command::Screenshot(..))
        ));
    }

    #[tokio::test]
    async fn sync_expression_returns_first_reply_as_is_and_throw_becomes_err() {
        let sync = scripted_pump(vec![Ok(json!({ "__sync": { "n": 7 } }))]).await;
        assert_eq!(
            evaluate_awaiting(sync, "1+1".to_owned()).await,
            Ok(json!({ "n": 7 }))
        );
        let throwing = scripted_pump(vec![Ok(json!({ "__throw": "boom" }))]).await;
        assert_eq!(
            evaluate_awaiting(throwing, "nope()".to_owned()).await,
            Err("boom".to_owned())
        );
    }

    #[tokio::test]
    async fn promise_is_awaited_by_slot_polling_then_returns_json() {
        let browser = scripted_pump(vec![
            Ok(json!({ "__pending": true })),
            Ok(Value::Null), // first poll: the slot is still undefined
            Ok(json!({ "ok": "{\"a\":1,\"b\":\"x\"}" })),
            Ok(Value::Null), // cleanup after reading the slot
        ])
        .await;
        assert_eq!(
            evaluate_awaiting(browser, "(async()=>({a:1,b:'x'}))()".to_owned()).await,
            Ok(json!({ "a": 1, "b": "x" }))
        );
    }

    #[tokio::test]
    async fn returns_err_text_when_promise_rejects() {
        let browser = scripted_pump(vec![
            Ok(json!({ "__pending": true })),
            Ok(json!({ "err": "TypeError: x is not a function" })),
            Ok(Value::Null),
        ])
        .await;
        assert_eq!(
            evaluate_awaiting(browser, "(async()=>{throw 1})()".to_owned()).await,
            Err("TypeError: x is not a function".to_owned())
        );
    }

    #[test]
    fn converts_script_result_to_json() {
        let object = JSValue::Object(HashMap::from([
            (
                "b".to_owned(),
                JSValue::Array(vec![JSValue::Boolean(true), JSValue::Null]),
            ),
            ("a".to_owned(), JSValue::Number(1.0)),
            ("c".to_owned(), JSValue::Number(1.5)),
        ]));
        assert_eq!(
            js_to_json(&object),
            json!({ "a": 1, "b": [true, null], "c": 1.5 })
        );
        assert_eq!(js_to_json(&JSValue::Undefined), Value::Null);
        assert_eq!(js_to_json(&JSValue::Number(f64::NAN)), Value::Null);
    }

    #[test]
    fn text_input_makes_press_and_release_per_character() {
        assert_eq!(
            input_events(
                &Input::Text {
                    text: "한a".into()
                },
                2.0
            )
            .len(),
            4
        );
        assert_eq!(
            input_events(
                &Input::Key {
                    key: "Enter".into()
                },
                2.0
            )
            .len(),
            2
        );
        assert!(
            input_events(
                &Input::Key {
                    key: "NotAKey".into()
                },
                2.0
            )
            .is_empty()
        );
        assert_eq!(
            input_events(&Input::MouseDown { x: 1.0, y: 2.0 }, 2.0).len(),
            2
        );
    }

    #[test]
    fn wheel_flips_direction_and_converts_to_device_pixels() {
        let events = input_events(
            &Input::Wheel {
                x: 0.0,
                y: 0.0,
                dx: 0.0,
                dy: 100.0,
            },
            2.0,
        );
        let [InputEvent::Wheel(wheel)] = &events[..] else {
            panic!("expected one wheel event")
        };
        assert_eq!(wheel.delta.y, -200.0);
    }

    #[test]
    fn cookie_round_trips_through_engine_format() {
        let cookie = Cookie {
            name: "sid".to_owned(),
            value: "abc".to_owned(),
            domain: "a.test".to_owned(),
            path: "/app".to_owned(),
            expires: Some(1_900_000_000.0),
            http_only: true,
            secure: true,
            same_site: Some("Lax".to_owned()),
        };
        assert_eq!(from_engine_cookie(&to_engine_cookie(&cookie)), cookie);
        // A session cookie with nothing else set: the path defaults to the root.
        let bare = Cookie {
            name: "k".to_owned(),
            value: "v".to_owned(),
            ..Cookie::default()
        };
        let back = from_engine_cookie(&to_engine_cookie(&bare));
        assert_eq!(
            (back.path.as_str(), back.expires, back.same_site),
            ("/", None, None)
        );
        // The deletion marker is a cookie that expired at the epoch.
        let expired = to_engine_cookie(&Cookie {
            expires: Some(0.0),
            ..bare
        });
        assert_eq!(
            expired.expires_datetime().map(|at| at.unix_timestamp()),
            Some(0)
        );
    }
}
