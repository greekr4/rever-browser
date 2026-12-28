//! The contract between tools, the control server and the browser.
//!
//! A tool crate implements [`Tool`] for each tool and registers them in a
//! [`ToolRegistry`]; the server lists and calls them; the app implements
//! [`Browser`] over its page engine. Tool crates depend on this crate only, never
//! on the app or on each other.
//!
//! Naming a tool with `ToolDef::new("name", …)` is also how the port scoreboard
//! counts ported tools, so the name is always a string literal at that call.

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use rever_core::traffic::TrafficStore;
use serde_json::Value;

use crate::handoff::{Approval, ApprovalDetail, ControlState, UserOutcome};
use crate::utils::ToolResult;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The tool definition returned by the control socket.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    /// JSON Schema of the arguments object.
    pub input_schema: Value,
}

impl ToolDef {
    pub fn new(name: &str, description: &str, input_schema: Value) -> Self {
        Self {
            name: name.to_owned(),
            description: description.to_owned(),
            input_schema,
        }
    }

    /// `name({ required: type, optional?: type })` on one line: the call as text.
    /// For an agent that reaches the tools through a CLI, so has no schema in its
    /// context and would spend a turn looking each one up.
    pub fn signature(&self) -> String {
        let no_properties = serde_json::Map::new();
        let properties = self
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
            .unwrap_or(&no_properties);
        let required: Vec<&str> = self
            .input_schema
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let mut arguments: Vec<(bool, String)> = properties
            .iter()
            .map(|(name, schema)| {
                let is_required = required.contains(&name.as_str());
                let optional = if is_required { "" } else { "?" };
                (
                    is_required,
                    format!(
                        "{name}{optional}: {}{}",
                        argument_type(schema),
                        bounds(schema)
                    ),
                )
            })
            .collect();
        // A stable sort: the required arguments come first and keep their order.
        arguments.sort_by_key(|(is_required, _)| !*is_required);
        let arguments: Vec<String> = arguments
            .into_iter()
            .map(|(_, argument)| argument)
            .collect();
        match arguments.is_empty() {
            true => format!("{}({{}})", self.name),
            false => format!("{}({{ {} }})", self.name, arguments.join(", ")),
        }
    }
}

/// Where a number has to lie, as `1..200`, `1..` or `..5`; empty when the schema
/// states no bound. An exclusive bound is shown as the first or last number it lets
/// through.
fn bounds(schema: &Value) -> String {
    let number = |key: &str| schema.get(key).and_then(Value::as_f64);
    let shown = |n: f64| {
        if n.fract() == 0.0 {
            (n as i64).to_string()
        } else {
            n.to_string()
        }
    };
    let low = number("minimum").or_else(|| number("exclusiveMinimum").map(|n| n + 1.0));
    let high = number("maximum").or_else(|| number("exclusiveMaximum").map(|n| n - 1.0));
    match (low, high) {
        (None, None) => String::new(),
        (low, high) => format!(
            " {}..{}",
            low.map_or_else(String::new, shown),
            high.map_or_else(String::new, shown)
        ),
    }
}

/// The type of one argument as the schema states it: its allowed values when it has
/// an enum, `item[]` for an array.
fn argument_type(schema: &Value) -> String {
    let choices = schema
        .get("enum")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|choice| format!("\"{choice}\""))
        .collect::<Vec<_>>()
        .join("|");
    if !choices.is_empty() {
        return choices;
    }
    if let Some(items) = schema.get("items") {
        return format!("{}[]", argument_type(items));
    }
    schema
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("any")
        .to_owned()
}

pub trait Tool: Send + Sync {
    fn def(&self) -> ToolDef;

    /// `args` is the arguments object as the client sent it; validating it is the
    /// tool's job. Failures are reported in the result (`utils::err`), not by panicking.
    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult>;
}

/// The error text every unsupported [`Browser`] operation returns, so tools and
/// tests can recognise it.
pub fn unsupported(operation: &str) -> String {
    format!("{operation} is not supported by this browser engine yet")
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PageInfo {
    pub url: String,
    pub title: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    /// Epoch seconds; `None` for a session cookie.
    pub expires: Option<f64>,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: Option<String>,
}

/// The web storage kinds of one origin, for [`Browser::clear_origin_storage`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OriginStorage {
    pub local: bool,
    pub session: bool,
}

/// One synthetic input, in CSS pixels of the page viewport.
#[derive(Clone, Debug, PartialEq)]
pub enum Input {
    MouseMove {
        x: f64,
        y: f64,
    },
    MouseDown {
        x: f64,
        y: f64,
    },
    MouseUp {
        x: f64,
        y: f64,
    },
    /// Positive `dy` scrolls the page down.
    Wheel {
        x: f64,
        y: f64,
        dx: f64,
        dy: f64,
    },
    /// A press or release of one button at a point: `button` is the DOM's number
    /// (0 left, 1 middle, 2 right). The engine counts clicks itself, so a double
    /// click is two press/release pairs in quick succession.
    MouseButton {
        x: f64,
        y: f64,
        down: bool,
        button: u8,
    },
    /// A W3C key value ("a", "Enter", "ArrowLeft"), pressed then released.
    Key {
        key: String,
    },
    /// A key pressed and released while modifiers are held: `Alt` 1, `Control` 2,
    /// `Meta` 4, `Shift` 8.
    KeyChord {
        key: String,
        modifiers: u8,
    },
    /// Text typed as key presses.
    Text {
        text: String,
    },
}

/// One open tab, as `Browser::tabs` lists them: the position in the list is its index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TabInfo {
    pub url: String,
    pub title: String,
    /// The tab the tools act on.
    pub active: bool,
    /// Stable per-tab id (the engine's WebView id as u64), matching the
    /// `tab_id` stamped on captured requests — the key `list_requests?tab=` /
    /// `list_endpoints?tab=` resolve a tab index to. 0 when unknown.
    pub id: u64,
    /// The app's own number for the tab, shown as `t<number>`. Unlike the index it
    /// does not move when another tab closes, and unlike `id` it survives sleep.
    pub number: u32,
    pub opened_by: TabOwner,
    /// Epoch milliseconds when a page opened this tab as a popup while an outside
    /// agent acted; 0 for any other tab.
    pub popup_at: u64,
    /// Who holds the tab now, for a tab an agent works in; `None` for the user's own.
    pub control: Option<ControlState>,
    /// Which outside agent an agent tab belongs to; none for a user tab.
    pub agent: Option<TabAgent>,
    /// The tab the calling scan worker works in. The app opened it, so `agent` does not
    /// name the worker. Never set for any other caller.
    pub held: bool,
    /// A tab of a scan, which closes with it. The app opened it, so `opened_by` says user.
    pub in_scan: bool,
    /// When the user last clicked, typed or went to another page in it.
    pub user_did: Option<std::time::Instant>,
}

/// The outside agent that owns an agent tab, as the app saw it for the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabAgent {
    /// Short and chosen by the app, like `claude 2`.
    pub label: String,
    /// Its process ended: any agent may close the tab.
    pub gone: bool,
    /// It is the calling agent. The app decides, so the tools and the app agree.
    pub mine: bool,
}

impl TabInfo {
    /// The calling outside agent's own tab.
    pub fn mine(&self) -> bool {
        self.opened_by == TabOwner::Agent && self.agent.as_ref().is_some_and(|tag| tag.mine)
    }

    /// The label of another agent that still works in this tab. The caller may read
    /// the tab but not drive it.
    pub fn other_agent(&self) -> Option<&str> {
        let tag = self
            .agent
            .as_ref()
            .filter(|_| self.opened_by == TabOwner::Agent)?;
        (!tag.mine && !tag.gone).then_some(tag.label.as_str())
    }

    /// Who owns the tab, as `browser_tabs` tells an `outside` caller: `user`, `agent`
    /// for the caller's own tab, `other agent (codex)` for another agent's, and
    /// `agent (gone)` once its agent process ended. The app's own agents see `agent`.
    pub fn owner_text(&self, outside: bool) -> String {
        if self.opened_by != TabOwner::Agent {
            return TabOwner::User.as_str().to_owned();
        }
        match &self.agent {
            Some(tag) if tag.gone => "agent (gone)".to_owned(),
            Some(tag) if outside && !tag.mine => format!("other agent ({})", one_line(&tag.label)),
            _ => TabOwner::Agent.as_str().to_owned(),
        }
    }
}

/// Why an outside agent may not drive tab `t<number>`: another agent (`label`) still
/// works in it, and two agents in one tab undo each other's work.
pub fn other_agent_tab_refusal(number: u32, label: &str) -> String {
    format!(
        "Tab t{number} belongs to another agent ({}) that is still working in it. \
         Two agents in one tab undo each other's work. You may read it, but drive \
         only your own tabs: open one with browser_tabs open.",
        one_line(label)
    )
}

/// Who opened a tab. An outside agent may close only the tabs it opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TabOwner {
    #[default]
    User,
    /// An outside agent (a revb or MCP caller), or a popup one of its actions opened.
    Agent,
}

impl TabOwner {
    pub fn as_str(self) -> &'static str {
        match self {
            TabOwner::User => "user",
            TabOwner::Agent => "agent",
        }
    }

    /// Why a caller may not close a tab this owner opened. Only outside callers close
    /// tabs through tools, and only agent tabs; the app's own agents and scan workers
    /// never close a tab.
    pub fn close_refusal(self, external: bool) -> Option<&'static str> {
        if !external {
            return Some(CLOSE_IS_FOR_OUTSIDE_AGENTS);
        }
        (self != TabOwner::Agent)
            .then_some("This is the user's tab. You may close only tabs an agent opened.")
    }
}

/// What an outside caller is told when it asks for an address it may not open.
pub const OUTSIDE_URL_REFUSAL: &str = "Outside agents may open only http and https addresses \
     and about:blank. Other schemes (file, data, javascript and the like) can read local \
     files or run script of your choosing. Use an http or https address.";

/// Whether an outside caller may load `address`: http, https or `about:blank`, read
/// as a browser reads it (tabs and line breaks anywhere and leading spaces or control
/// characters do not count). Both what the app loads (a bare host gets its scheme
/// first) and a scheme the address names itself must pass: `javascript:x` would
/// otherwise read as the host `javascript`.
pub fn outside_may_load(address: &str) -> bool {
    let compact: String = address
        .trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let allowed = |scheme: &str, rest: &str| match scheme.to_ascii_lowercase().as_str() {
        "http" | "https" => true,
        "about" => rest.eq_ignore_ascii_case("blank"),
        _ => false,
    };
    // A scheme as URLs spell it, unless a port follows (`localhost:8080`).
    let named = compact.split_once(':').filter(|(scheme, rest)| {
        let mut chars = scheme.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            && !rest.starts_with(|c: char| c.is_ascii_digit())
    });
    if named.is_some_and(|(scheme, rest)| !allowed(scheme, rest)) {
        return false;
    }
    let full = rever_core::address::normalize_address(&compact);
    full.split_once(':')
        .is_some_and(|(scheme, rest)| allowed(scheme, rest))
}

/// What the app's own agents are told when they try to close a tab.
pub const CLOSE_IS_FOR_OUTSIDE_AGENTS: &str =
    "Closing tabs is only for outside agents. Leave the tab open.";

/// A window a page opened while an outside agent acted, for the next result of an
/// outside call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PopupReceipt {
    /// The tab it became; 0 when it was closed at once.
    pub number: u32,
    /// Empty while the page has not told its address yet.
    pub url: String,
    /// The number of the tab whose page opened it; 0 when that is not known.
    pub opener: u32,
    /// How many windows were closed at once instead, because agents already had the most
    /// tabs allowed open. Such a receipt names no tab.
    pub closed: usize,
}

/// Page text (a title, a URL) as one short line: control characters and line
/// separators become spaces, direction overrides and zero-width characters go, and it
/// is cut to 200 characters.
pub fn one_line(text: &str) -> String {
    const MAX: usize = 200;
    let hidden = |c: &char| {
        matches!(
            c,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
        )
    };
    let clean = |c: char| {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            ' '
        } else {
            c
        }
    };
    let text: Vec<char> = text.chars().filter(|c| !hidden(c)).collect();
    if text.len() <= MAX {
        return text.into_iter().map(clean).collect();
    }
    let mut line: String = text.into_iter().take(MAX - 1).map(clean).collect();
    line.push('…');
    line
}

/// Plain ASCII digits as a number: no sign, no spaces.
fn digits(text: &str) -> Option<u32> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// A `tab` argument: an index from `browser_tabs`, or a stable `t<number>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabRef {
    Index(usize),
    Number(u32),
}

impl TabRef {
    /// `None` when the argument is absent. Takes `3`, `"3"` or `"t12"`.
    pub fn parse(arg: Option<&Value>) -> Result<Option<Self>, String> {
        let bad = || "tab must be an index from browser_tabs or an id like t12".to_owned();
        match arg {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Number(n)) => n
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .map(|n| Some(TabRef::Index(n)))
                .ok_or_else(bad),
            Some(Value::String(text)) => {
                let text = text.trim();
                match text.strip_prefix('t') {
                    Some(number) => digits(number).map(|n| Some(TabRef::Number(n))),
                    None => digits(text).map(|n| Some(TabRef::Index(n as usize))),
                }
                .ok_or_else(bad)
            }
            Some(_) => Err(bad()),
        }
    }

    /// A stable id and nothing else (`t12`): what `close` and `keep` take, so an
    /// index that moved can never name another tab.
    pub fn parse_id(arg: &Value) -> Result<u32, String> {
        arg.as_str()
            .and_then(|text| text.trim().strip_prefix('t'))
            .and_then(digits)
            .ok_or_else(|| {
                format!(
                    "{arg} is not a tab id. Use the id from browser_tabs, like t3, not an index."
                )
            })
    }

    /// The tab's position in `tabs` now.
    pub fn index_in(self, tabs: &[TabInfo]) -> Result<usize, String> {
        match self {
            TabRef::Index(index) if index < tabs.len() => Ok(index),
            TabRef::Index(index) => Err(format!(
                "no tab at index {index} (there are {} tabs)",
                tabs.len()
            )),
            TabRef::Number(number) => {
                tabs.iter()
                    .position(|tab| tab.number == number)
                    .ok_or_else(|| {
                        format!("no open tab t{number}. Call browser_tabs to see the open tabs.")
                    })
            }
        }
    }
}

/// A native `alert`/`confirm`/`prompt` the page opened, as `dialog_history` prints it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DialogRecord {
    /// Epoch milliseconds.
    pub ts: u64,
    /// "alert", "confirm" or "prompt".
    #[serde(rename = "type")]
    pub kind: String,
    pub message: String,
    pub url: String,
    /// Who closed it and how; none while it is still open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<DialogAnswer>,
    /// The number of the tab it opened in (`t<number>`); 0 when unknown.
    #[serde(skip)]
    pub tab: u32,
    /// Opened while the user held its tab: a caller outside the app never sees it.
    #[serde(skip)]
    pub user_held: bool,
    /// Answered for the agent that asks now: its call opened it, or it armed the answer.
    #[serde(skip)]
    pub for_caller: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DialogAnswer {
    /// "agent" or "user".
    pub by: String,
    pub accept: bool,
    /// Epoch milliseconds.
    pub at: u64,
}

/// A script, style, frame or `fetch` request a page sent, noted when it goes out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentRequest {
    /// Its place among all the page sent, from 1.
    pub number: u64,
    pub url: String,
    /// When it went out (epoch ms).
    pub at_ms: u64,
    /// `fetch` or `XMLHttpRequest`. The load event waits for any other one.
    pub call: bool,
}

/// What the engine knows of one page's loads and input. A tool compares two of them to
/// see what its action set off.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadState {
    /// Navigations of the page since it opened, its first load included: by a link, a
    /// script, a tool or the history, never those of its frames. One may count twice.
    pub navigations: u64,
    /// The last navigation's document is not shown yet: scripts still run in the page
    /// before it.
    pub pending: bool,
    /// The last navigation has not ended: no load event yet, and not stopped either.
    pub loading: bool,
    /// The address the pending navigation asked for and when (epoch ms).
    pub awaited: Option<(String, u64)>,
    /// How often the page asked for a document. A step in its history may need none.
    pub asked: u64,
    /// How often the page came to show another document or another address.
    pub shown: u64,
    /// Frames the page painted.
    pub frames: u64,
    /// The page has not handled every input event the tools sent.
    pub input_waits: bool,
    /// Button presses of the tools the engine dropped, because the page had nothing
    /// painted where they went.
    pub input_lost: u64,
    /// The same for the tools' pointer moves and releases.
    pub moves_lost: u64,
    /// The page's last requests, oldest first.
    pub sent: std::collections::VecDeque<SentRequest>,
    pub sent_count: u64,
    /// When a navigation started or ended, or a request went out, last.
    pub changed_at: Option<std::time::Instant>,
}

/// What tools may ask of the page they are driving. It addresses the tab the agent
/// is working in. Every method has a default that reports the operation as
/// unsupported, so an engine implements what it can and tools degrade with a clear
/// message instead of failing to build.
pub trait Browser: Send + Sync {
    fn page(&self) -> BoxFuture<'_, Result<PageInfo, String>> {
        Box::pin(async { Err(unsupported("page info")) })
    }

    /// Start loading `url`; resolves once the navigation has been handed to the engine.
    fn navigate<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err(unsupported("navigate")) })
    }

    fn back(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("history back")) })
    }

    fn forward(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("history forward")) })
    }

    fn reload(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("reload")) })
    }

    /// Evaluate JavaScript in the page and return its value as JSON. A thrown
    /// exception is an `Err` carrying its message.
    fn evaluate<'a>(&'a self, _expression: &'a str) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async { Err(unsupported("evaluate")) })
    }

    /// Evaluate in the document of a nested frame, whatever its origin. `frames` leads
    /// to it from the page: each entry is an expression that gives, in the document
    /// reached so far, the `<iframe>` element to go into.
    fn evaluate_in_frame<'a>(
        &'a self,
        _frames: &'a [String],
        _expression: &'a str,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async { Err(unsupported("evaluate in a frame")) })
    }

    /// The loads and input of the page with this [`TabInfo::id`], read at once. `None`
    /// when the engine does not report them.
    fn load_state(&self, _page: u64) -> Option<LoadState> {
        None
    }

    /// The navigation that was pending at `navigations` leads to no page: the page shown
    /// is not being left.
    fn leads_nowhere(&self, _page: u64, _navigations: u64) {}

    /// The visible page as PNG bytes.
    fn screenshot(&self) -> BoxFuture<'_, Result<Vec<u8>, String>> {
        Box::pin(async { Err(unsupported("screenshot")) })
    }

    fn input(&self, _input: Input) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("input")) })
    }

    /// Viewport size in CSS pixels.
    fn viewport(&self) -> BoxFuture<'_, Result<(u32, u32), String>> {
        Box::pin(async { Err(unsupported("viewport size")) })
    }

    /// Cookies that would be sent to `url`.
    fn cookies<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<Vec<Cookie>, String>> {
        Box::pin(async { Err(unsupported("reading cookies")) })
    }

    fn set_cookie<'a>(
        &'a self,
        _url: &'a str,
        _cookie: Cookie,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err(unsupported("setting cookies")) })
    }

    /// Delete this cookie: the one of its name, its domain and its path, and no other.
    fn delete_cookie<'a>(&'a self, _cookie: &'a Cookie) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err(unsupported("deleting cookies")) })
    }

    /// Clear the web storage of one origin (`https://a.test`) in every tab, and of no
    /// other origin, not even one of the same site. `which` names the kinds to clear;
    /// the answer names the kinds that held data.
    fn clear_origin_storage<'a>(
        &'a self,
        _origin: &'a str,
        _which: OriginStorage,
    ) -> BoxFuture<'a, Result<OriginStorage, String>> {
        Box::pin(async { Err(unsupported("clearing the storage of one origin")) })
    }

    /// Every open tab, in tab-strip order.
    fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
        Box::pin(async { Err(unsupported("listing tabs")) })
    }

    /// Bring the window to the front and open `url` in a tab of the user there: the app was
    /// started once more. No tool may do this.
    fn show_window<'a>(&'a self, _url: Option<&'a str>) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err(unsupported("showing the window")) })
    }

    /// Point the tools (and the window) at the tab with this index of [`Browser::tabs`].
    fn select_tab(&self, _index: usize) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("selecting a tab")) })
    }

    /// A handle whose page actions (navigate / evaluate / screenshot / page)
    /// target the tab at `index` instead of the active one, without switching
    /// the user's tab. `None` when the backend can't address tabs by index.
    fn for_tab(&self, _index: usize) -> Option<Arc<dyn Browser>> {
        None
    }

    /// As [`Browser::for_tab`], for the tab with this [`TabInfo::number`]: it keeps
    /// to that tab when the list shrinks, and fails once the tab is closed.
    fn for_tab_number(&self, _number: u32) -> Option<Arc<dyn Browser>> {
        None
    }

    /// Load `url` in a new tab without selecting it; resolves to the new tab's
    /// [`TabInfo::number`]. Its index could be another tab's by the time it is read.
    fn open_tab<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<u32, String>> {
        Box::pin(async { Err(unsupported("opening a background tab")) })
    }

    /// Close the tab with this [`TabInfo::number`]. An outside caller may close only
    /// a tab an agent opened.
    fn close_tab(&self, _number: u32) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("closing a tab")) })
    }

    /// Give the tab with this [`TabInfo::number`] to the user: the pill on it shows
    /// `reason` and waits for Continue. Nothing comes to the front.
    fn hand_off(&self, _number: u32, _reason: String) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("handing a tab to the user")) })
    }

    /// Resolves when the user gives the tab back (`Done`), presses Stop or closes the
    /// tab; at once when the user does not hold it. Never `Timeout`: the caller
    /// bounds the wait.
    fn wait_for_user(&self, _number: u32) -> BoxFuture<'_, Result<UserOutcome, String>> {
        Box::pin(async { Err(unsupported("waiting for the user")) })
    }

    /// Show an approval on the pill of this tab and wait for the user's answer, at
    /// most `timeout`. The pill words `detail` in the app's language.
    fn request_user_approval(
        &self,
        _number: u32,
        _detail: ApprovalDetail,
        _timeout: std::time::Duration,
    ) -> BoxFuture<'_, Result<Approval, String>> {
        Box::pin(async { Err(unsupported("asking the user for an approval")) })
    }

    /// The popups opened by outside agents' actions that no result reported yet, for the
    /// result of a call that named `tab`. Each is handed out once. One that a tab of the
    /// agent's opened waits for a call in that tab: an agent can run more calls at once,
    /// and another one could do nothing with it.
    fn take_popups(
        &self,
        _tab: Option<TabRef>,
    ) -> BoxFuture<'_, Result<Vec<PopupReceipt>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Choose the answer of the next `alert`/`confirm`/`prompt` the page opens:
    /// OK or Cancel, and for an accepted prompt the text it returns. One-shot.
    fn arm_dialog_answer(
        &self,
        _accept: bool,
        _prompt_text: Option<String>,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("answering native dialogs")) })
    }

    /// Whether this engine enforces the capture-not-send fence: while the fence is
    /// held, a request that would change server state is answered here and never
    /// sent. A crawl that clicks everything must not run without it.
    fn holds_fenced_requests(&self) -> bool {
        false
    }

    /// Show the page as a phone would (a phone's user agent and width) or as a
    /// desktop again, and reload it.
    fn set_viewport_mode(&self, _mobile: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("switching between desktop and mobile mode")) })
    }

    /// Replace the system clipboard's text.
    fn write_clipboard<'a>(&'a self, _text: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err(unsupported("writing the clipboard")) })
    }

    /// Whether dialogs that open while the agent acts are answered for it, and
    /// the last `limit` native dialogs, oldest first.
    fn dialog_history(
        &self,
        _limit: usize,
    ) -> BoxFuture<'_, Result<(bool, Vec<DialogRecord>), String>> {
        Box::pin(async { Err(unsupported("native dialog handling")) })
    }

    fn clear_dialog_history(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("native dialog handling")) })
    }

    /// With `false`, every dialog waits for the user, also while the agent acts.
    fn set_dialog_auto_dismiss(&self, _enabled: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("native dialog handling")) })
    }

    /// Hand these files to the next file picker of one tab; an empty list takes back
    /// files that no picker asked for. `target` is the tab's number and, when only a
    /// document of one origin may have them, that origin.
    /// The app drops files no picker took within a few seconds. `upload` is a number of
    /// the caller's own for the files and for taking them back; the answer to the
    /// latter is whether a picker took the files of that upload.
    fn arm_file_paths(
        &self,
        _upload: u64,
        _paths: Vec<String>,
        _target: (u32, Option<String>),
    ) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async { Err(unsupported("attaching files to a file input")) })
    }

    /// Run `source` in every new document before its own scripts. Returns an id for
    /// [`Browser::remove_init_script`].
    fn add_init_script<'a>(&'a self, _source: &'a str) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async { Err(unsupported("init scripts")) })
    }

    fn remove_init_script<'a>(&'a self, _id: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err(unsupported("init scripts")) })
    }

    /// Run `sources` in every new document of every tab, open now or later, before its own
    /// scripts. They take the place of the ones of the last call.
    fn set_page_scripts(&self, _sources: Vec<String>) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err(unsupported("init scripts")) })
    }
}

/// A browser that supports nothing: for tools that never touch the page, and tests.
pub struct NoBrowser;

impl Browser for NoBrowser {}

/// Everything a tool call can reach.
pub struct ToolContext {
    pub traffic: Arc<Mutex<TrafficStore>>,
    pub browser: Arc<dyn Browser>,
    /// The app's data folder (settings, saved commands, findings).
    pub data_dir: PathBuf,
    state: Mutex<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

impl ToolContext {
    pub fn new(
        traffic: Arc<Mutex<TrafficStore>>,
        browser: Arc<dyn Browser>,
        data_dir: PathBuf,
    ) -> Self {
        Self {
            traffic,
            browser,
            data_dir,
            state: Mutex::default(),
        }
    }

    /// A context with an empty traffic store and no browser, for tests.
    pub fn for_tests() -> Self {
        Self::new(Arc::default(), Arc::new(NoBrowser), std::env::temp_dir())
    }

    /// The address of the tab the calling scan worker holds ([`TabInfo::held`]). `None`
    /// for every other caller.
    pub async fn held_page(&self) -> Option<String> {
        crate::caller::sender()?;
        let tabs = self.browser.tabs().await.unwrap_or_default();
        tabs.into_iter().find(|tab| tab.held).map(|tab| tab.url)
    }

    /// The address of the page a call works on when it names none: of the tab in front,
    /// but for a scan's worker of the tab it holds. During a scan the tab in front is the
    /// owner's or the Scan tab, never the worker's.
    pub async fn page_url(&self) -> Option<String> {
        match self.held_page().await {
            Some(held) => Some(held),
            None => self.browser.page().await.ok().map(|page| page.url),
        }
    }

    /// State shared by every call, one value per type, created on first use. A tool
    /// crate keeps what the TypeScript kept in module-level variables here (its own
    /// struct with interior mutability), without this crate knowing about it.
    pub fn state<T: Default + Send + Sync + 'static>(&self) -> Arc<T> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = state
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Arc::new(T::default()));
        // The map is keyed by the type, so the downcast cannot fail.
        entry
            .clone()
            .downcast::<T>()
            .unwrap_or_else(|_| Arc::new(T::default()))
    }
}

#[derive(Default)]
pub struct ToolRegistry {
    tools: Vec<Arc<dyn Tool>>,
}

impl ToolRegistry {
    /// Add a tool. A later tool with the same name replaces the earlier one.
    pub fn register(&mut self, tool: impl Tool + 'static) {
        let name = tool.def().name;
        self.tools.retain(|existing| existing.def().name != name);
        self.tools.push(Arc::new(tool));
    }

    pub fn find(&self, name: &str) -> Option<Arc<dyn Tool>> {
        self.tools
            .iter()
            .find(|tool| tool.def().name == name)
            .cloned()
    }

    /// Definitions in registration order.
    pub fn defs(&self) -> Vec<ToolDef> {
        self.tools.iter().map(|tool| tool.def()).collect()
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    use serde_json::json;

    use super::*;
    use crate::utils::ok;

    /// Run a future that never waits on anything, without an async runtime.
    fn now<T>(mut future: BoxFuture<'_, T>) -> T {
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("the future waited on something"),
        }
    }

    struct Echo(&'static str);

    impl Tool for Echo {
        fn def(&self) -> ToolDef {
            ToolDef::new(self.0, "echoes its arguments", json!({ "type": "object" }))
        }

        fn call<'a>(&'a self, _: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
            Box::pin(async move { ok(format!("{}:{args}", self.0)) })
        }
    }

    #[test]
    fn finds_registered_tool_by_name_and_calls_it() {
        let mut registry = ToolRegistry::default();
        registry.register(Echo("first"));
        registry.register(Echo("second"));
        let names: Vec<String> = registry.defs().into_iter().map(|def| def.name).collect();
        assert_eq!(names, ["first", "second"]);

        let context = ToolContext::for_tests();
        let tool = registry.find("second").unwrap();
        assert_eq!(
            now(tool.call(&context, json!({ "a": 1 }))),
            ok("second:{\"a\":1}")
        );
        assert!(registry.find("missing").is_none());
    }

    #[test]
    fn re_registering_same_name_keeps_the_later_one() {
        let mut registry = ToolRegistry::default();
        registry.register(Echo("same"));
        registry.register(Echo("same"));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn state_is_one_per_type_and_persists_across_calls() {
        #[derive(Default)]
        struct Counter(AtomicUsize);
        #[derive(Default)]
        struct Other(AtomicUsize);

        let context = ToolContext::for_tests();
        context.state::<Counter>().0.fetch_add(2, Ordering::SeqCst);
        context.state::<Counter>().0.fetch_add(3, Ordering::SeqCst);
        assert_eq!(context.state::<Counter>().0.load(Ordering::SeqCst), 5);
        assert_eq!(context.state::<Other>().0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn reports_unsupported_for_actions_engine_does_not_implement() {
        let error = now(NoBrowser.evaluate("1 + 1")).unwrap_err();
        assert_eq!(error, unsupported("evaluate"));
        assert!(now(NoBrowser.cookies("https://a.test/")).is_err());
    }

    #[test]
    fn signature_lists_the_required_arguments_first_with_their_types() {
        let def = ToolDef::new(
            "finding_add",
            "Save a finding",
            json!({
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "status": { "type": "string", "enum": ["candidate", "validated"] },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "limit": { "type": "integer" }
                },
                "required": ["title"]
            }),
        );
        assert_eq!(
            def.signature(),
            "finding_add({ title: string, status?: \"candidate\"|\"validated\", tags?: string[], limit?: integer })"
        );
    }

    #[test]
    fn signature_states_the_bounds_of_a_numbered_argument() {
        let def = ToolDef::new(
            "list_requests",
            "List",
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                    "size": { "type": "integer", "exclusiveMinimum": 0, "maximum": 60000 },
                    "page": { "type": "integer", "minimum": 1 },
                    "depth": { "type": "integer", "maximum": 5 },
                    "ratio": { "type": "number", "minimum": 0.5, "maximum": 2 }
                }
            }),
        );
        assert_eq!(
            def.signature(),
            "list_requests({ limit?: integer 1..200, size?: integer 1..60000, page?: integer 1.., \
             depth?: integer ..5, ratio?: number 0.5..2 })"
        );
    }

    #[test]
    fn signature_of_a_tool_without_arguments_is_a_bare_call() {
        let def = ToolDef::new("list", "List tools", json!({ "type": "object" }));
        assert_eq!(def.signature(), "list({})");
    }

    #[test]
    fn tab_ref_takes_an_index_or_a_stable_number() {
        assert_eq!(TabRef::parse(None), Ok(None));
        assert_eq!(TabRef::parse(Some(&json!(2))), Ok(Some(TabRef::Index(2))));
        assert_eq!(TabRef::parse(Some(&json!("2"))), Ok(Some(TabRef::Index(2))));
        assert_eq!(
            TabRef::parse(Some(&json!("t12"))),
            Ok(Some(TabRef::Number(12)))
        );
        assert!(TabRef::parse(Some(&json!(-1))).is_err());
        assert!(TabRef::parse(Some(&json!("tab"))).is_err());
        assert!(TabRef::parse(Some(&json!(true))).is_err());
        assert!(TabRef::parse(Some(&json!("t+5"))).is_err());
        assert!(TabRef::parse(Some(&json!("T5"))).is_err());
        assert_eq!(TabRef::parse_id(&json!("t3")), Ok(3));
        for not_an_id in [json!("3"), json!(3), json!("t"), json!("t-1"), json!(null)] {
            assert!(TabRef::parse_id(&not_an_id).is_err(), "{not_an_id}");
        }
    }

    #[test]
    fn tab_number_finds_its_tab_after_an_earlier_tab_closed() {
        let tab = |number| TabInfo {
            number,
            ..TabInfo::default()
        };
        let mut tabs = vec![tab(1), tab(4), tab(7)];
        assert_eq!(TabRef::Number(7).index_in(&tabs), Ok(2));
        tabs.remove(0);
        assert_eq!(TabRef::Number(7).index_in(&tabs), Ok(1));
        assert!(TabRef::Number(1).index_in(&tabs).is_err());
        assert!(TabRef::Index(2).index_in(&tabs).is_err());
    }

    #[test]
    fn one_line_turns_breaks_into_spaces_and_cuts_long_text() {
        assert_eq!(one_line("a\nb\u{2028}c\u{85}d\te"), "a b c d e");
        let long = "x".repeat(5_000);
        let cut = one_line(&long);
        assert_eq!(cut.chars().count(), 200);
        assert!(cut.ends_with('…'));
        assert_eq!(one_line(&"y".repeat(200)), "y".repeat(200));
        // A title cannot turn its text around or hide characters in it.
        assert_eq!(
            one_line("a\u{202E}b\u{200B}c\u{2066}d\u{FEFF}e\u{200D}f"),
            "abcdef"
        );
    }

    #[test]
    fn a_tab_row_names_its_owner_as_the_caller_sees_it() {
        let tab = |owner, agent: Option<(&str, bool, bool)>| TabInfo {
            opened_by: owner,
            agent: agent.map(|(label, gone, mine)| TabAgent {
                label: label.to_owned(),
                gone,
                mine,
            }),
            ..TabInfo::default()
        };
        let mine = tab(TabOwner::Agent, Some(("claude", false, true)));
        let theirs = tab(TabOwner::Agent, Some(("codex", false, false)));
        let gone = tab(TabOwner::Agent, Some(("codex", true, false)));
        let user = tab(TabOwner::User, None);
        assert_eq!(mine.owner_text(true), "agent");
        assert_eq!(theirs.owner_text(true), "other agent (codex)");
        assert_eq!(gone.owner_text(true), "agent (gone)");
        assert_eq!(user.owner_text(true), "user");
        // The app's own agents see every agent tab as an agent tab.
        assert_eq!(theirs.owner_text(false), "agent");
        // Only a live other agent's tab is closed to driving.
        assert_eq!(theirs.other_agent(), Some("codex"));
        for open in [&mine, &gone, &user] {
            assert_eq!(open.other_agent(), None);
        }
        assert!(mine.mine() && !theirs.mine() && !user.mine());
    }

    #[test]
    fn only_an_outside_caller_closes_and_only_agent_tabs() {
        assert_eq!(TabOwner::Agent.close_refusal(true), None);
        assert!(TabOwner::User.close_refusal(true).is_some());
        assert_eq!(
            TabOwner::Agent.close_refusal(false),
            Some(CLOSE_IS_FOR_OUTSIDE_AGENTS)
        );
    }

    #[test]
    fn an_outside_caller_loads_only_http_https_and_about_blank() {
        for url in [
            "https://a.test/",
            "HTTP://a.test/",
            "  http://localhost:3000/",
            "a.test/path",
            "localhost:8080",
            "about:blank",
            "About:Blank",
        ] {
            assert!(outside_may_load(url), "{url:?}");
        }
        for url in [
            "file:///Users/me/.ssh/id_rsa",
            "FILE:///etc/passwd",
            " \u{1}file:///etc/passwd",
            "fi\tle:///etc/passwd",
            "data:text/html,<script>1</script>",
            "blob:https://a.test/1",
            "javascript:alert(1)",
            "  JavaScript:x",
            "java\tscript:x",
            "\u{1}javas\ncript:x",
            "view-source:https://a.test/",
            "about:config",
            "about:blank#x",
            "chrome://settings",
            "ftp://a.test/",
            "",
        ] {
            assert!(!outside_may_load(url), "{url:?}");
        }
    }

    /// The scan's tab in front and the page its worker holds behind it.
    struct ScanTabs;

    impl Browser for ScanTabs {
        fn page(&self) -> BoxFuture<'_, Result<PageInfo, String>> {
            Box::pin(async { Ok(PageInfo::default()) })
        }

        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            let held = TabInfo {
                url: "https://shop.test/".to_owned(),
                held: true,
                ..TabInfo::default()
            };
            Box::pin(async move { Ok(vec![TabInfo::default(), held]) })
        }
    }

    #[test]
    fn a_scan_worker_works_on_the_page_it_holds_and_the_app_on_the_one_in_front() {
        use crate::caller::{AgentId, as_own_agent};
        let ctx = ToolContext::new(Arc::default(), Arc::new(ScanTabs), PathBuf::new());
        let worker = as_own_agent(AgentId::own("pid:42:7"), ctx.page_url());
        assert_eq!(now(Box::pin(worker)).as_deref(), Some("https://shop.test/"));
        assert_eq!(now(Box::pin(ctx.page_url())).as_deref(), Some(""));
    }
}
