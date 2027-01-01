//! The window's state: tabs, the page engine, the agent session, and what the panels share.
//! Everything here runs on the main thread; drawing lives in `shell`.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use dpi::PhysicalSize;
use futures::StreamExt;
use futures::channel::mpsc::{UnboundedReceiver, UnboundedSender};
use futures::channel::oneshot;
use gpui::{
    App, AppContext, Bounds, ClipboardItem, Context, Entity, FocusHandle, Focusable,
    PathPromptOptions, Pixels, PromptButton, PromptLevel, RenderImage, SharedString, WeakEntity,
    Window,
};
use image::{Frame, RgbaImage};
use net::tap::NetworkTapEvent;
use rever_agent::claude_cli::ClaudeCliFinder;
use rever_agent::model_catalog::ModelCatalog;
use rever_chat_core::acp_permission::PermissionStore;
use rever_control_server::ToolServer;
use rever_control_server::server::OPEN_TO_OTHERS;
use rever_core::address::normalize_address;
use rever_core::paths::user_data_dir;
use rever_core::traffic::{
    self, ConsoleEntry, Headers, ListFilter, RequestPatch, TrafficStore, WsDirection, WsFrame,
};
use rever_tools_api::tool::{
    DialogAnswer, DialogRecord, OriginStorage, PageInfo, TabInfo, TabOwner, ToolContext,
    ToolRegistry,
};
use rever_tools_debug::debugger::DebugState;
use rever_tools_debug::intercept::InterceptState;
use rever_tools_page::downloads::{DownloadRecord, DownloadState, Incoming};
use rever_tools_redteam::scan::RendererBridge;
use rever_ui_chat::chat_history_menu::{ChatHistoryEvent, ChatHistoryMenu};
use rever_ui_chat::model_catalog::ModelCatalogStore;
use rever_ui_chat::model_picker::{ModelPicker, ModelPickerEvent};
use rever_ui_chat::permission_prompt::{
    PermissionPrompt, PermissionPromptEvent, PermissionPromptProps,
};
use rever_ui_chrome::find_in_page::FindBar;
use rever_ui_history::history::NewHistoryEntry;
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::text_input::{Submitted, TextInput};
use rever_ui_kit::theme::ThemeMode;
use rever_ui_menus::app_menu::{AppMenu, AppMenuItem, AppMenuProps};
use rever_ui_menus::page_event_toast::{Download, PageEvent, PageEventToast};
use rever_ui_menus::ui::{Look, LookFn};
use rever_ui_setup::browser_import_modal::BrowserImportModal;
use rever_ui_setup::host::SetupHost;
use rever_ui_setup::onboarding_modal::OnboardingModal;
use rever_ui_setup::profile_menu::ProfileMenu;
use rever_ui_setup::profiles::ProfilesStore;
use rever_ui_setup::proxy_button::ProxyButton;
use rever_ui_state::app_theme::{self, AppThemeStore};
use rever_ui_state::chat_collapsed::ChatCollapsedStore;
use rever_ui_state::chat_history::ChatHistory;
use rever_ui_state::constants::AcpAgentId;

use crate::permissions::ChatRules;
use rever_ui_state::spaces::{self as space_rules, SavedSpaces};
use rever_ui_state::tabs::{
    NEW_TAB_URL, STORE_KEY as TABS_KEY, SavedTabs, Tab as SessionTab, address_text,
    parse_saved_tabs, serialize_tabs,
};
use servo::{
    ColorPicker, ContextMenu, ContextMenuAction, EmbedderControl, JSValue, RgbColor, SelectElement,
    SimpleDialog,
};
use url::Url;

use crate::agent::ChatAgent;
use crate::arriving::{self, Arriving, is_attachment};
use crate::bridge;
use crate::chat_agents::{self, PickerHost};
use crate::engine::{Engine, EngineEvent, TabId};
use crate::memory::Pressure;
use crate::panels::{self, Stores, Views};

use address_bar::AddressBar;
pub(crate) use chat::{
    AGENT_STORAGE_KEY, ChatLine, Reveal, hold_end, link_target, reveal_frame, shows_end,
    stick_after_scroll,
};
use chat::{
    LIVE_MODEL_AGENTS, MODEL_NAME_STORAGE_KEY, MODEL_STORAGE_KEY, QueuedMessage,
    fresh_conversation_id, history_props, messages_to_lines, picker_props,
};
use redteam::scan_picker_props;
pub(crate) use space::SPACES_ZOOM;
use space::{SCAN_SPACE, Space, SpaceId};

mod address_bar;
mod agent;
mod chat;
pub(crate) mod discoveries;
mod handoff;
pub(crate) mod redteam;
mod space;
pub(crate) mod tab_control;
mod tools;
mod upload_arm;

/// The bottom panels, in display order, split into the groups the chip bar draws
/// a thin rule between. All of them show as tabs; the rest fold into the "»"
/// overflow menu only when the window is too narrow to hold them.
pub(crate) const PANEL_GROUPS: &[&[&str]] = &[
    &["traffic", "apimap", "websocket", "wasm"],
    &["console", "exceptions"],
    &["repeater", "wsrepeater", "storage"],
    &["history", "workflows"],
];

/// Every panel name, in group order.
pub(crate) fn all_panels() -> impl Iterator<Item = &'static str> {
    PANEL_GROUPS
        .iter()
        .flat_map(|panels| panels.iter().copied())
}

pub(crate) fn panel_title_key(panel: &str) -> &'static str {
    match panel {
        "traffic" => "panel.traffic",
        "apimap" => "panel.apimap",
        "websocket" => "panel.websocket",
        "wasm" => "panel.wasm",
        "console" => "panel.console",
        "exceptions" => "panel.exceptions",
        "repeater" => "panel.repeater",
        "wsrepeater" => "panel.wsrepeater",
        "storage" => "panel.storage",
        "history" => "panel.history",
        _ => "panel.workflows",
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// The folder the Electron app keeps its data in; both apps share it.
pub(crate) fn data_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    user_data_dir(|name| std::env::var(name).ok(), std::env::consts::OS, &home)
}

/// Every ported tool over this window's capture store and page, served over the control socket.
/// Every tool domain the app serves, in registration order.
fn tool_registry() -> ToolRegistry {
    let mut registry = ToolRegistry::default();
    rever_tools_traffic::register(&mut registry);
    rever_tools_inspect::register(&mut registry);
    rever_tools_scripts::register(&mut registry);
    rever_tools_browser::register(&mut registry);
    rever_tools_page::register(&mut registry);
    rever_tools_debug::register(&mut registry);
    rever_tools_redteam::register(&mut registry);
    rever_tools_automation::register(&mut registry);
    rever_tools_automation::register_extras(&mut registry);
    rever_tools_http::register(&mut registry);
    rever_tools_probe::register(&mut registry);
    registry.register(crate::cookie_import_tool::ImportBrowserCookies);
    registry
}

/// A failure costs the agent its tools, not the browser: the window says so and goes on.
fn start_control(
    traffic: Arc<Mutex<TrafficStore>>,
    browser: Arc<bridge::AppBrowser>,
    debug_endpoint: crate::debug::Endpoint,
    arriving: Arriving,
) -> (
    Option<ToolServer>,
    Arc<InterceptState>,
    Arc<DownloadState>,
    Arc<rever_tools_api::tool::ToolContext>,
) {
    let registry = tool_registry();
    let data_dir = data_dir();
    // The server publishes its endpoint file here.
    let _ = std::fs::create_dir_all(&data_dir);
    crate::agent::remove_legacy_revb_shim(&data_dir);
    // Verified-owned hosts the user proved they control join the fence's trusted
    // set, so active probes run on them exactly as on a lab host.
    let hosts = rever_scope::owned::OwnedHostStore::new(&data_dir);
    let tell: crate::panels::Tell = {
        let browser = browser.clone();
        Rc::new(move |event| browser.toast(event))
    };
    crate::panels::tell_hosts(&tell, &hosts, hosts.load_into_fence());
    // Upload copies of an earlier run: no page of this run can read them.
    rever_tools_browser::upload::clear_copies(&data_dir);
    let context = Arc::new(ToolContext::new(traffic.clone(), browser.clone(), data_dir));
    {
        let browser = browser.clone();
        context
            .state::<crate::cookie_import_tool::Notices>()
            .connect(move |event| browser.toast(event));
    }
    let context_for_app = context.clone();
    // The intercept and override tools decide requests through the page engine.
    // The breakpoint tools debug pages through Servo's own debugging server.
    let debug = context.state::<DebugState>();
    debug.set_engine(crate::debug::ServoDebugger::new(
        debug_endpoint,
        Arc::downgrade(&debug),
    ));
    let downloads = context.state::<DownloadState>();
    announce_downloads(&downloads, browser.clone());
    let intercept = context.state::<InterceptState>();
    let edits = Arc::new(crate::intercept::NetEdits::default());
    crate::intercept::install_editors(intercept.clone(), edits.clone(), move |url, headers| {
        arriving.headers_came(&traffic, url, headers);
    });
    intercept.set_engine(Arc::new(crate::intercept::AppIntercept {
        browser: browser.clone(),
        edits,
        state: Arc::downgrade(&intercept),
    }));
    // redteam_start hands its request to the interface through the
    // RendererBridge; without this subscription every ask failed with
    // "no renderer window". The command answers on the main thread.
    {
        let (commands, wake) = browser.channels();
        context
            .state::<RendererBridge>()
            .subscribe(move |op, payload| {
                let (answer, answered) = oneshot::channel();
                let sent = commands
                    .unbounded_send(crate::bridge::Command::InterfaceAsk(
                        op.to_owned(),
                        payload,
                        answer,
                    ))
                    .is_ok();
                let _ = wake.unbounded_send(());
                Box::pin(async move {
                    if !sent {
                        return Err("the browser window is closed".to_owned());
                    }
                    answered
                        .await
                        .unwrap_or_else(|_| Err("the browser window is closed".to_owned()))
                })
            });
    }
    // Macros and workflow steps call the other tools by name through the registry;
    // without it saving or running one failed with "not connected to workflows yet".
    let registry = Arc::new(registry);
    context
        .state::<rever_tools_automation::bridge::ToolRegistryHandle>()
        .set(registry.clone());
    let server = rever_control_server::start(registry, context)
        .inspect_err(|error| {
            eprintln!("[control] {error}");
            let taken = error.contains(rever_control::socket::TAKEN);
            browser.toast(match error.strip_prefix(OPEN_TO_OTHERS) {
                Some(folder) => PageEvent::FolderOpen {
                    folder: folder.trim_start().to_owned(),
                },
                None => PageEvent::NoTools {
                    error: (!taken).then(|| error.clone()),
                },
            });
        })
        .ok();
    // A workflow's AI step runs one of the chat's agents, with the app's tools.
    let endpoint = server
        .as_ref()
        .map(|server| (server.url.clone(), server.token.clone()));
    let profile = server.as_ref().map(|server| server.tool_profile().clone());
    let (_, wake) = browser.channels();
    context_for_app
        .state::<rever_tools_automation::workflow_executor::AiAgentsSlot>()
        .set(Arc::new(crate::workflow_agents::WorkflowAgents::new(
            endpoint,
            profile,
            &context_for_app,
            move || drop(wake.unbounded_send(())),
        )));
    (server, intercept, downloads, context_for_app)
}

/// `/^https?:\/\//i`: the pages that can be bookmarked.
pub(crate) fn is_web_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// Servo names the console levels after its enum ("warn"); the store holds the names
/// CDP gives them ("warning"), which the panels and the tools filter by.
fn console_kind(level: &str) -> &str {
    match level {
        "warn" => "warning",
        other => other,
    }
}

/// The history store's tab id: "t1", "t2", … as in the Electron tabs store.
fn history_tab_id(tab: TabId) -> String {
    format!("t{}", tab.0)
}

/// System → Light → Dark → System, as `cycle` in app-theme.ts.
/// Where the tabs and the toolbar sit in the window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Layout {
    /// The tab strip across the top, the toolbar under it: Chrome's layout.
    #[default]
    TabsOnTop,
    /// The tabs as a list in a sidebar; the toolbar stays over the page.
    TabsOnSide,
    /// The tabs and the toolbar in the sidebar; the page takes the full height.
    Sidebar,
}

/// The storage key of the layout choice.
const LAYOUT_KEY: &str = "layout";

impl Layout {
    /// The next layout, in the order the menu item cycles through.
    fn next(self) -> Self {
        match self {
            Self::TabsOnTop => Self::TabsOnSide,
            Self::TabsOnSide => Self::Sidebar,
            Self::Sidebar => Self::TabsOnTop,
        }
    }

    /// The name the choice is stored under, and the suffix of its label key.
    pub fn name(self) -> &'static str {
        match self {
            Self::TabsOnTop => "top",
            Self::TabsOnSide => "side",
            Self::Sidebar => "sidebar",
        }
    }

    /// The layout of a stored name; an unknown or missing one is the default.
    fn from_name(name: Option<&str>) -> Self {
        [Self::TabsOnSide, Self::Sidebar]
            .into_iter()
            .find(|layout| name == Some(layout.name()))
            .unwrap_or_default()
    }

    /// Whether the tabs are a list in a sidebar.
    pub fn has_sidebar(self) -> bool {
        self != Self::TabsOnTop
    }
}

fn next_theme(mode: ThemeMode) -> ThemeMode {
    match mode {
        ThemeMode::System => ThemeMode::Light,
        ThemeMode::Light => ThemeMode::Dark,
        ThemeMode::Dark => ThemeMode::System,
    }
}

fn theme_from_stored(mode: app_theme::ThemeMode) -> ThemeMode {
    match mode {
        app_theme::ThemeMode::System => ThemeMode::System,
        app_theme::ThemeMode::Light => ThemeMode::Light,
        app_theme::ThemeMode::Dark => ThemeMode::Dark,
    }
}

fn theme_to_stored(mode: ThemeMode) -> app_theme::ThemeMode {
    match mode {
        ThemeMode::System => app_theme::ThemeMode::System,
        ThemeMode::Light => app_theme::ThemeMode::Light,
        ThemeMode::Dark => app_theme::ThemeMode::Dark,
    }
}

/// Whether `method` asks for something and changes nothing.
fn only_reads(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS")
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// The ids the hops of request `id` are stored under, first to last. The hops of a fetch
/// share the id of the first. A page load gets a new id for each hop.
fn hops(store: &TrafficStore, id: &str) -> Vec<String> {
    std::iter::once(id.to_owned())
        .chain((2..).map(|hop| format!("{id}.hop{hop}")))
        .take_while(|hop| store.get(hop).is_some())
        .collect()
}

/// The id to store a request event under. What a post leads to gets a row of its own: it
/// would take the place of the post, and nobody would know what was sent.
fn request_hop(store: &TrafficStore, id: &str, method: &str, url: &str) -> String {
    let hops = hops(store, id);
    let Some(last) = hops.last() else {
        return id.to_owned();
    };
    let moved = store
        .get(last)
        .is_some_and(|row| !only_reads(&row.method) && (row.method != method || row.url != url));
    if moved {
        format!("{id}.hop{}", hops.len() + 1)
    } else {
        last.clone()
    }
}

/// The id to store an answer under. Every hop's answer comes with the address of the first,
/// so the status tells them apart: a redirect belongs to the first hop without an answer,
/// anything else to the last hop.
fn answer_hop(store: &TrafficStore, id: &str, status: u16) -> String {
    let mut hops = hops(store, id);
    let unanswered = |hop: &String| store.get(hop).is_some_and(|row| row.status.is_none());
    match hops.iter().position(unanswered) {
        Some(at) if is_redirect(status) => hops.swap_remove(at),
        _ => hops.pop().unwrap_or_else(|| id.to_owned()),
    }
}

/// The address the row `id` keeps when its answer comes with `first`, the address its
/// chain of redirects began at: its own, when that chain began with a post. The row would
/// read as an answer of the post otherwise. A file behind a link stays at its link.
fn own_address(store: &TrafficStore, id: &str, first: &str) -> Option<String> {
    let row = store.get(id).filter(|row| row.url != first)?;
    // The hops of a page load share no id: the newest row at `first` began the chain.
    let began = || {
        let rows = store.live_snapshot();
        let mut before = rows.iter().filter(|sent| sent.request_id != id);
        before
            .find(|sent| sent.url == first && sent.tab_id == row.tab_id)
            .is_some_and(|sent| !only_reads(&sent.method) && sent.status.is_none_or(is_redirect))
    };
    let follows_post = id.contains(".hop") || (row.resource_type == "Document" && began());
    follows_post.then(|| row.url.clone())
}

/// Runs on Servo's network threads: record what the tap saw.
pub(crate) fn record(
    store: &Mutex<TrafficStore>,
    held: &handoff::HeldTabs,
    downloads: &DownloadState,
    event: NetworkTapEvent,
) {
    fn headers<'a>(pairs: impl Iterator<Item = (&'a str, &'a [u8])>) -> Headers {
        let text = |value| String::from_utf8_lossy(value).into_owned();
        traffic::joined_headers(pairs.map(|(name, value)| (name.to_owned(), text(value))))
    }
    // The inline scripts of a page, as Script entries of their own.
    let mut inline = Vec::new();
    let patch = match event {
        // The WebSocket variants are routed to record_ws by the tap callback.
        NetworkTapEvent::WebSocketOpened { .. } | NetworkTapEvent::WebSocketFrame { .. } => return,
        NetworkTapEvent::Request {
            id,
            url,
            method,
            headers: h,
            body,
            body_truncated,
            destination,
            webview_id,
        } => {
            let id = {
                let mut store = store.lock().unwrap();
                let sent = (method.as_str(), url.as_str(), webview_id);
                store.find_let_go(&id, sent, now_ms());
                store.row_of(&id).to_owned()
            };
            let resource_type = traffic::resource_type_of(&destination);
            // A WS handshake fetch reports its URL with the http scheme; the
            // websocket tools (and the agent) expect ws/wss.
            let mut url = url;
            if resource_type == "WebSocket" {
                let scheme = match url.scheme() {
                    "https" => "wss",
                    _ => "ws",
                };
                url.as_mut_url().set_scheme(scheme).ok();
            }
            let (id, user_held, let_go) = {
                let store = store.lock().unwrap();
                let first = store.get(&id);
                let held = first.is_some_and(|sent| sent.user_held);
                let let_go = first.map(|sent| sent.let_go);
                let id = request_hop(&store, &id, method.as_str(), url.as_str());
                (id, held.then_some(true), let_go)
            };
            let mut body = body;
            // The engine cut a text inside a character: what is there of it is text.
            if body_truncated
                && let Err(error) = std::str::from_utf8(&body)
                && error.error_len().is_none()
            {
                body.truncate(error.valid_up_to());
            }
            let sent = (!body.is_empty()).then(|| traffic::encode_request_body(body));
            let cut = body_truncated || sent.as_ref().is_some_and(|sent| sent.cut);
            RequestPatch {
                request_id: id,
                user_held,
                let_go,
                went_to: Some(url.to_string()),
                url: Some(url.to_string()),
                method: Some(method.to_string()),
                resource_type: Some(resource_type.to_owned()),
                request_headers: Some(headers(h.iter().map(|(n, v)| (n.as_str(), v.as_bytes())))),
                request_post_data_base64: sent
                    .as_ref()
                    .and_then(|sent| sent.base64.then_some(true)),
                request_post_data: sent.map(|sent| sent.text),
                request_post_data_truncated: cut.then_some(true),
                // The tab that sent it (its WebView id as u64); None for a request
                // with no target webview.
                tab_id: webview_id,
                ..RequestPatch::default()
            }
        }
        NetworkTapEvent::Response {
            id,
            mut url,
            status,
            headers: h,
            body,
        } => {
            let response_headers = headers(h.iter().map(|(n, v)| (n.as_str(), v.as_bytes())));
            let mime = traffic::mime_of(&response_headers);
            let (id, own) = {
                let store = store.lock().unwrap();
                let id = answer_hop(&store, store.row_of(&id), status);
                let own = own_address(&store, &id, url.as_str());
                (id, own)
            };
            if let Some(own) = own.and_then(|own| own.parse().ok()) {
                url = own;
            }
            // What this id was classified as decides two things below.
            let (entry_type, tab, request_held, sent_at) = store
                .lock()
                .unwrap()
                .get(&id)
                .map(|request| {
                    let kind = Some(request.resource_type.clone());
                    let sent_at = Some(request.started_at);
                    (kind, request.tab_id, request.user_held, sent_at)
                })
                .unwrap_or_default();
            let is_navigation = entry_type.as_deref() == Some("Document");
            // A WS handshake answers with the http form of the socket URL.
            if entry_type.as_deref() == Some("WebSocket") {
                let scheme = match url.scheme() {
                    "https" => "wss",
                    _ => "ws",
                };
                url.as_mut_url().set_scheme(scheme).ok();
            }
            // A top-level navigation answered as an attachment is a download, not a
            // page: record it and save the file (a fetch of one is XHR, not a download).
            // A redirect and a 304 bring no file, whatever their headers say.
            if (200..300).contains(&status) {
                let disposition = response_headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-disposition"))
                    .map(|(_, value)| value.clone());
                if disposition.as_deref().is_some_and(is_attachment) && is_navigation {
                    let url = url.to_string();
                    let name = rever_tools_page::downloads::download_filename(
                        &disposition.unwrap_or_default(),
                        &url,
                    );
                    // Sent while held and answered after Continue: still the user's.
                    let user_held = request_held || handoff::held_now(held, tab);
                    let file = Incoming {
                        url: &url,
                        filename: &name,
                        mime: &mime,
                        user_held,
                        tab,
                        sent_at: sent_at.unwrap_or_else(now_ms),
                        row: &id,
                    };
                    downloads.record(&file, &body, now_ms());
                }
            }
            let length = body.len() as u64;
            let stored = (!traffic::skips_body(&mime)).then(|| traffic::encode_body(body, &mime));
            if is_navigation
                && mime.contains("html")
                && let Some(html) = stored.as_ref().filter(|stored| !stored.base64)
            {
                inline = inline_script_patches(&id, url.as_str(), status, &html.text);
            }
            RequestPatch {
                request_id: id,
                url: Some(url.to_string()),
                status: Some(status),
                completed_at: Some(now_ms()),
                encoded_data_length: Some(length),
                mime_type: Some(mime),
                response_headers: Some(response_headers),
                response_body_base64: stored.as_ref().map(|stored| stored.base64),
                response_body_truncated: stored
                    .as_ref()
                    .and_then(|stored| stored.cut.then_some(true)),
                response_body: stored.map(|stored| stored.text),
                ..RequestPatch::default()
            }
        }
    };
    let (id, tab) = (patch.request_id.clone(), patch.tab_id);
    let mut store = store.lock().unwrap();
    // The answer to a request that was cleared or left the full ring while it was on its
    // way: a row of the answer alone would have no method, no tab and no headers.
    if patch.method.is_none() && store.get(&id).is_none() {
        return;
    }
    let tab_id = store.get(&patch.request_id).and_then(|entry| entry.tab_id);
    store.upsert(patch, now_ms());
    for mut script in inline {
        script.tab_id = tab_id;
        store.upsert(script, now_ms());
    }
    handoff::mark_held(&mut store, held, &id, tab);
}

/// A dialog as `dialog_history` keeps it. Its address is that of the tab that opened
/// it, never the shown tab's: that one may be a tab the user holds.
fn dialog_record(tabs: &[Tab], tab: TabId, kind: &str, message: &str, held: bool) -> DialogRecord {
    let url = tabs.iter().find(|t| t.id == tab).map(|t| t.url.clone());
    DialogRecord {
        ts: now_ms(),
        kind: kind.to_owned(),
        message: message.to_owned(),
        url: url.unwrap_or_default(),
        answer: None,
        tab: tab.0,
        user_held: held,
        for_caller: false,
    }
}

/// Have the window hear when the file of a download came, saved or not.
fn announce_downloads(downloads: &DownloadState, browser: Arc<bridge::AppBrowser>) {
    downloads.connect(move |download| browser.download_ended(download.clone()));
}

/// What the window's corner says of a download that ended.
fn download_notice(download: DownloadRecord) -> PageEvent {
    PageEvent::Download {
        download: Download {
            id: download.id as i64,
            filename: download.filename,
            state: download.state,
            save_path: download.save_path,
        },
    }
}

/// Whether the user hears how a download in `tab` ended: not of what a scan or an agent
/// downloads for itself, unless the user holds the tab. In a tab of the user's it is the
/// agent's when the agent was the last one to do something there: a tool that only reads
/// starts none. `list_downloads` has all of them.
fn tells_of_downloads(tab: &Tab) -> bool {
    held_by_user(tab)
        || (tab.space != SCAN_SPACE
            && tab.control.opened_by != TabOwner::Agent
            && tab.agent_did <= tab.user_did)
}

/// Records a request an intercept rule or the scan fence answered, which the tap
/// never sees: marked as [`record`] marks the tap's.
fn note_answered(store: &Mutex<TrafficStore>, held: &handoff::HeldTabs, patch: RequestPatch) {
    let (id, tab) = (patch.request_id.clone(), patch.tab_id);
    let mut store = store.lock().unwrap();
    store.upsert(patch, now_ms());
    handoff::mark_held(&mut store, held, &id, tab);
}

/// Inline scripts of one page kept as entries: each takes a slot of the store's ring.
const MAX_INLINE_SCRIPTS: usize = 32;

/// Each inline `<script>` of a page as a Script entry, so the script tools and the
/// API scan's static pass read it like a fetched bundle. Its URL is the page's with
/// `#inline-script-<n>-L<line>`, the line of the page its text starts on. Only the
/// first [`MAX_INLINE_SCRIPTS`] are kept.
fn inline_script_patches(id: &str, page: &str, status: u16, html: &str) -> Vec<RequestPatch> {
    let page = page.split('#').next().unwrap_or(page);
    rever_analysis::source_scan::inline_scripts(html)
        .into_iter()
        .take(MAX_INLINE_SCRIPTS)
        .enumerate()
        .map(|(n, (line, body))| RequestPatch {
            request_id: format!("{id}.inline-{}", n + 1),
            url: Some(format!("{page}#inline-script-{}-L{line}", n + 1)),
            method: Some("GET".to_owned()),
            resource_type: Some("Script".to_owned()),
            status: Some(status),
            completed_at: Some(now_ms()),
            encoded_data_length: Some(body.len() as u64),
            mime_type: Some("text/javascript".to_owned()),
            response_body: Some(body.to_owned()),
            response_body_base64: Some(false),
            ..RequestPatch::default()
        })
        .collect()
}

/// The WebSocket events the tap emits: a connection becomes a store entry the
/// websocket tools filter on (resource type "WebSocket", status 101); frames
/// append to that entry so get_ws_frames can read them back.
fn record_ws(store: &Mutex<TrafficStore>, held: &handoff::HeldTabs, event: NetworkTapEvent) {
    let (id, frame) = match event {
        NetworkTapEvent::WebSocketOpened {
            id,
            url,
            webview_id,
        } => {
            // Same scheme rewrite as the handshake Request: ws/wss, not http(s).
            let mut url = url;
            let scheme = match url.scheme() {
                "https" => "wss",
                _ => "ws",
            };
            url.as_mut_url().set_scheme(scheme).ok();
            let id = store.lock().unwrap().row_of(&id).to_owned();
            let patch = RequestPatch {
                request_id: id.clone(),
                url: Some(url.to_string()),
                method: Some("GET".to_owned()),
                resource_type: Some("WebSocket".to_owned()),
                status: Some(101),
                // A websocket stays open: no completed_at, like CDP's 101 handshake.
                tab_id: webview_id,
                ..RequestPatch::default()
            };
            let mut store = store.lock().unwrap();
            store.upsert(patch, now_ms());
            handoff::mark_held(&mut store, held, &id, webview_id);
            return;
        }
        NetworkTapEvent::WebSocketFrame {
            id,
            outgoing,
            binary,
            payload,
        } => (
            id,
            WsFrame {
                direction: if outgoing {
                    WsDirection::Sent
                } else {
                    WsDirection::Received
                },
                // 1 = text, 2 = binary, the WebSocket opcodes CDP reports.
                opcode: if binary { 2 } else { 1 },
                // Bytes are no text: CDP gives them as base64, and every reader expects it.
                payload_data: if binary {
                    BASE64.encode(&payload)
                } else {
                    String::from_utf8_lossy(&payload).into_owned()
                },
                timestamp: now_ms(),
                mask: Some(outgoing),
            },
        ),
        // Only the WebSocket variants belong here.
        _ => return,
    };
    let mut store = store.lock().unwrap();
    let id = store.row_of(&id).to_owned();
    store.append_ws_frame(&id, frame);
    handoff::mark_held(&mut store, held, &id, None);
}

/// A tab nobody showed or drove for this long is put to sleep, as Chrome's Memory
/// Saver does: its page is closed and opens again from its address when the tab is used.
const TAB_SLEEP_AFTER: Duration = Duration::from_secs(10 * 60);

/// In the sidebar the proxy and profile buttons sit at the window's left edge: their
/// popups open to the right there, and to the left under the toolbar.
fn place_popups(
    layout: Layout,
    proxy: &Entity<ProxyButton>,
    profiles: Option<&Entity<ProfileMenu>>,
    cx: &mut App,
) {
    let right = layout == Layout::Sidebar;
    proxy.update(cx, |button, cx| button.set_opens_right(right, cx));
    if let Some(menu) = profiles {
        menu.update(cx, |menu, cx| menu.set_opens_right(right, cx));
    }
}

/// Whether a tab left alone for `idle` goes to sleep.
/// Whether a tab left alone for `idle` goes to sleep. The shown tab never does, and
/// none does while the agent or a scan works: they drive tabs behind the shown one.
/// Nor does a tab the user holds: its page would send its unload beacons after it
/// leaves the hold set, unmarked. Nor one with `typed` text: waking loads the address,
/// and a half written comment would be gone.
fn sleeps(
    shown: bool,
    asleep: bool,
    idle: Duration,
    working: bool,
    after: Duration,
    held: bool,
    typed: bool,
) -> bool {
    !shown && !asleep && !working && !held && !typed && idle >= after
}

/// Whether the user holds `tab`: an agent handed it over, or was stopped in it.
fn held_by_user(tab: &Tab) -> bool {
    let state = tab.control.state.as_ref();
    state.is_some_and(rever_tools_api::handoff::ControlState::user_has_it)
}

/// How long the pages have to say whether their typed text is still there, when memory is
/// so short that the tabs go at once.
const TEXT_ANSWER: Duration = Duration::from_secs(1);

/// How long after a tool drove a tab it still counts as the agent's.
const AGENT_RECENT: Duration = Duration::from_secs(5);

/// Whether a scan worker owns `tab`: one at work on its page, or driving its slot. A
/// page worker is matched by address, so only a scan tab counts: a user's tab at the
/// same address is not the worker's.
fn scan_worker_owns(tab: &Tab, worker_at_url: bool, drives_slot: bool) -> bool {
    (tab.space == SCAN_SPACE && worker_at_url) || drives_slot
}

/// How many closed tabs "reopen closed tab" goes back.
const CLOSED_TABS: usize = 50;

/// Keep the address of a closed tab, the newest last, and let the oldest go.
fn remember_closed(closed: &mut Vec<String>, url: String) {
    if closed.len() >= CLOSED_TABS {
        closed.remove(0);
    }
    closed.push(url);
}

/// Whether an agent is at work in a tab: a scan worker owns it, the chat turn that
/// began at `turn` has driven it, or some tool drove it a moment ago.
fn agent_on_tab(acted: Option<Instant>, turn: Option<Instant>, worker: bool, now: Instant) -> bool {
    worker
        || acted.is_some_and(|at| {
            turn.is_some_and(|turn| at >= turn) || now.saturating_duration_since(at) < AGENT_RECENT
        })
}

/// What the paint and sleep decisions look at in one tab.
#[derive(Clone, Copy, Debug)]
struct TabState {
    /// The tab on screen (the shown tab of the shown space).
    shown: bool,
    asleep: bool,
    /// An agent is at work in it ([`agent_on_tab`]).
    agent: bool,
    /// Since it was last shown or driven.
    idle: Duration,
    /// Its page holds typed text ([`Engine::typed`]).
    typed: bool,
    /// The user holds it after a hand-off, or stopped the agent in it.
    held: bool,
}

impl TabState {
    /// It may be put to sleep for memory, once it was left alone long enough.
    fn may_sleep(&self) -> bool {
        !self.shown && !self.asleep && !self.agent
    }

    /// What is lost with its page: nothing, typed text, or what the user does for an
    /// agent, whose late requests would also be read as the agent's.
    fn loss(&self) -> u8 {
        match (self.held, self.typed) {
            (true, _) => 2,
            (_, true) => 1,
            _ => 0,
        }
    }
}

/// Painted: the tab on screen, and a tab an agent is driving (a scan worker reads and
/// clicks behind the shown tab, and throttled timers would slow it down).
/// A tab on screen in a window nobody can see is not painted: Servo then stops its
/// animations, as other browsers do for a covered window.
fn paints(tab: &TabState, window_hidden: bool) -> bool {
    (tab.shown && !window_hidden) || tab.agent
}

/// The animations of a page on screen run slower while its window has no focus. They do
/// not stop: the window may be on a second screen, in sight of the user. A tab an agent
/// drives, nearly always in such a window, keeps the full rate. So does one whose input
/// waits for a frame (`waited`) or came a moment ago ([`Engine::set_slow_frames`]).
// shortcut: no rule for audio and video, since this build plays none (Servo's dummy media
// backend); with a real one, keep a playing page at the full rate
// (`notify_media_session_event`, which Web Audio does not send).
fn slows(tab: &TabState, window_focused: bool, waited: bool) -> bool {
    !window_focused && !tab.agent && !waited
}

/// A screenshot waiting for its tab's next frame: the tab, where the PNG goes, and when
/// it was asked for.
type WaitingShot = (TabId, oneshot::Sender<Result<Vec<u8>, String>>, Instant);

/// How long a screenshot of a tab that was not painting waits for its first frame.
const SHOT_WAIT: Duration = Duration::from_secs(2);

/// Input for a tab that was not painting, held until it paints a frame: the tab, the
/// events, the answer, and when it was asked for.
type WaitingInput = (
    TabId,
    Vec<servo::InputEvent>,
    oneshot::Sender<Result<(), String>>,
    Instant,
);

/// Whether `events` must wait for the tab to paint a frame first. Servo hit tests only
/// the webviews in its last scene, so a pointer or wheel event sent to a hidden one, or
/// to one shown again that has not painted since, is dropped without an error. A key goes to the focused element and needs no frame, unless
/// earlier input of the same tab still waits: then it waits too, to keep the order.
fn input_waits_for_frame(events: &[servo::InputEvent], hit_testable: bool, queued: bool) -> bool {
    queued
        || (!hit_testable
            && events
                .iter()
                .any(|event| !matches!(event, servo::InputEvent::Keyboard(_))))
}

/// A screenshot of a tab that just started painting is answered with the frame it
/// paints next: its last one predates the agent, or is blank when it never painted.
fn shot_ready(new_frame: bool, waited: Duration) -> bool {
    new_frame || waited >= SHOT_WAIT
}

/// The app's memory past which tabs left alone are put to sleep at once, oldest first,
/// instead of after [`TAB_SLEEP_AFTER`].
/// shortcut: one figure for every machine; read the system's memory pressure instead
/// when a small Mac still swaps under it.
/// Measured with 16 and 24 tabs: as many stay awake as with 1,536 MB before jemalloc,
/// when macOS counted part of the memory in use as free.
const DEFAULT_MEMORY_BUDGET: u64 = 2_000 * 1024 * 1024;

/// `REVER_MEMORY_BUDGET_MB` overrides the budget.
fn memory_budget(asked: Option<&str>) -> u64 {
    asked
        .and_then(|megabytes| megabytes.parse::<u64>().ok())
        .filter(|megabytes| *megabytes > 0)
        .map_or(DEFAULT_MEMORY_BUDGET, |megabytes| megabytes * 1024 * 1024)
}

/// Over the budget: the tab to put to sleep now, the one left alone longest that
/// nobody is looking at or driving. One a pass, so the memory it frees shows before
/// the next is chosen.
/// A tab left this recently is not put to sleep for memory: switching back and forth
/// would reload the page every time.
const OVER_BUDGET_MIN_IDLE: Duration = Duration::from_secs(60);

/// A tab with something to lose ([`TabState::loss`]) is only taken when no other tab is
/// left: one that was used less than a minute ago is waited for.
fn over_budget_victim(tabs: &[TabState], footprint: u64, budget: u64) -> Option<usize> {
    if footprint <= budget {
        return None;
    }
    let candidates = tabs.iter().filter(|tab| tab.may_sleep());
    let least = candidates.map(TabState::loss).min()?;
    tabs.iter()
        .enumerate()
        .filter(|(_, tab)| {
            tab.may_sleep() && tab.idle >= OVER_BUDGET_MIN_IDLE && tab.loss() == least
        })
        .max_by_key(|(_, tab)| tab.idle)
        .map(|(index, _)| index)
}

/// Under critical pressure: every tab [`over_budget_victim`] may take. One with something
/// to lose goes only when there is no other, and alone: the memory of the others may be
/// enough, and so may that of tabs that `went` a moment ago. One of those that were `asked`
/// for their text just now waits for the answer.
fn critical_victims(mut tabs: Vec<TabState>, asked: &[usize], went: bool) -> Vec<usize> {
    let mut victims = Vec::new();
    while let Some(index) = over_budget_victim(&tabs, 1, 0) {
        let enough = went || !victims.is_empty();
        if tabs[index].loss() > 0 && (enough || asked.contains(&index)) {
            break;
        }
        tabs[index].asleep = true;
        victims.push(index);
    }
    victims
}

/// `REVER_TAB_SLEEP_SECS` overrides the wait, to watch tabs fall asleep in a test.
fn tab_sleep_after() -> Duration {
    std::env::var("REVER_TAB_SLEEP_SECS")
        .ok()
        .and_then(|seconds| seconds.parse().ok())
        .map_or(TAB_SLEEP_AFTER, Duration::from_secs)
}

/// What the window shows of a page.
#[derive(Clone)]
pub(crate) enum PageFrame {
    /// Pixels read back from the GPU, in the BGRA layout GPUI paints.
    Image(Arc<RenderImage>),
    /// The GPU's own picture, drawn without a copy.
    #[cfg(target_os = "macos")]
    Surface(objc2_core_foundation::CFRetained<objc2_core_video::CVPixelBuffer>),
}

impl PageFrame {
    /// Let go of the frame: an image has to leave GPUI's atlas too.
    fn release(self, window: &mut Window) {
        match self {
            PageFrame::Image(image) => {
                let _ = window.drop_image(image);
            }
            #[cfg(target_os = "macos")]
            PageFrame::Surface(_) => {}
        }
    }
}

/// What a tab shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TabKind {
    /// A web page, drawn by the engine.
    Web,
    /// The Client shelf, drawn by the app. It has no page in the engine and no
    /// address, so the engine calls and the saved session pass it by.
    Client,
    /// The setup and results page of the single Scan tab.
    ScanSetup,
    /// The running or last scan, drawn by the app: the page of one of its agents and
    /// what the scan does. Its page tabs live in [`SCAN_SPACE`].
    Scan,
}

impl TabKind {
    fn for_scan(running: bool) -> Self {
        if running { Self::Scan } else { Self::ScanSetup }
    }

    pub(crate) fn is_scan(self) -> bool {
        matches!(self, Self::ScanSetup | Self::Scan)
    }
}

/// Setup, watch and results keep the same reserved tab id and space.
fn scan_tab(
    tabs: &mut Vec<Tab>,
    space: SpaceId,
    kind: TabKind,
    reserve: impl FnOnce() -> TabId,
) -> usize {
    debug_assert!(kind.is_scan());
    let index = tabs
        .iter()
        .position(|tab| tab.kind.is_scan())
        .unwrap_or_else(|| {
            tabs.push(Tab::scan(reserve(), space));
            tabs.len() - 1
        });
    tabs[index].kind = kind;
    index
}

pub(crate) struct Tab {
    pub id: TabId,
    pub kind: TabKind,
    /// The space whose tab strip holds this tab.
    pub space: SpaceId,
    pub title: SharedString,
    pub url: String,
    /// The latest page frame.
    pub frame: Option<PageFrame>,
    // The watched agent can change before its first frame has arrived.
    frame_source: Option<TabId>,
    /// The page's icon, in the same layout.
    pub favicon: Option<Arc<RenderImage>>,
    /// The address of the page that gave the icon.
    favicon_from: String,
    /// What the user typed into the address bar here and has not sent. Only while
    /// another tab is shown: the shown tab's is in the bar.
    typed_address: Option<String>,
    /// When the tab was last shown or driven by a tool.
    pub used: Instant,
    /// Asleep: the tab has no page in the engine until it is used again.
    pub asleep: bool,
    /// The zoom of the page that went to sleep, for the one that takes its place.
    zoom: f32,
    /// The page went to sleep, or it is a file that came and no page, and the tab has shown
    /// no other address since.
    no_visit: bool,
    /// The tab stays on a file that came ([`Engine::is_on_download`]).
    on_file: bool,
    /// The page shown is not in the user's history.
    unlisted: bool,
    /// The user asked for the next page: it is theirs, also in a tab an agent opened.
    asked: bool,
    /// When a tool last drove this tab.
    pub agent_acted: Option<Instant>,
    /// When a tool last did something in it (a click, a key, an address, a script), and
    /// when the user did. Reading is not counted.
    pub agent_did: Option<Instant>,
    pub user_did: Option<Instant>,
    /// The last call of an agent that reached this tab: a dialog its page opens right
    /// after is the agent's to answer. A new tab has the one that opened it.
    agent_call: Option<tab_control::AgentCall>,
    /// Who acted in this tab, for the downloads that come in it.
    actors: tab_control::Actors,
    /// Who opened the tab, and what an outside agent may do with it.
    pub control: tab_control::TabControl,
}

impl Tab {
    /// A tab whose page is loading: nothing painted yet.
    fn new(id: TabId, space: SpaceId, url: String, title: SharedString) -> Self {
        Self {
            id,
            kind: TabKind::Web,
            space,
            title,
            url,
            frame: None,
            frame_source: None,
            favicon: None,
            favicon_from: String::new(),
            typed_address: None,
            used: Instant::now(),
            asleep: false,
            zoom: 1.0,
            no_visit: false,
            on_file: false,
            unlisted: false,
            asked: false,
            agent_acted: None,
            agent_did: None,
            user_did: None,
            agent_call: None,
            actors: tab_control::Actors::default(),
            control: tab_control::TabControl::default(),
        }
    }

    /// The Client tab. `id` is a reserved one that never gets a page.
    fn client(id: TabId, space: SpaceId) -> Self {
        Self {
            kind: TabKind::Client,
            ..Self::new(id, space, String::new(), "Client".into())
        }
    }

    /// The Scan tab. `id` is a reserved one with no page.
    fn scan(id: TabId, space: SpaceId) -> Self {
        Self {
            kind: TabKind::Scan,
            ..Self::new(id, space, String::new(), "Scan".into())
        }
    }

    /// No page in the engine: asleep, or a tab the app draws itself. There is nothing
    /// to paint, measure or put to sleep.
    fn dormant(&self) -> bool {
        self.asleep || self.kind != TabKind::Web
    }

    /// Whether the icon is that of a site the tab has left, and its page has none
    /// (`page_has_icon`). The pages of one site keep it, so that it does not blink while
    /// the next one loads its own.
    fn icon_is_stale(&mut self, page_has_icon: bool) -> bool {
        // An address without an origin of its own (`about:blank`) equals no other.
        let site = |url: &str| Url::parse(url).ok().map(|url| url.origin());
        let left = self.favicon.is_some() && site(&self.favicon_from) != site(&self.url);
        if left && page_has_icon {
            // The old page's icon, or the new page's that came before its address: only
            // the next event tells, so it is no site's until then.
            self.favicon_from.clear();
        }
        left && !page_has_icon
    }

    /// An address was typed on a tab the app draws: it becomes a page tab that is
    /// asleep, so waking it opens `url`.
    fn become_page(&mut self, url: &Url) {
        self.kind = TabKind::Web;
        self.url = url.to_string();
        self.title = "".into();
        self.asleep = true;
    }

    /// The page of `opener` opened this window: whoever did something there did it here too.
    fn comes_from(&mut self, opener: &Tab) {
        self.control.popup_from = opener.id.0;
        self.agent_call = opener.agent_call;
        self.actors = opener.actors.clone();
        (self.agent_did, self.user_did) = (opener.agent_did, opener.user_did);
    }

    /// Look whether the tab stays on a file; true when that is new.
    fn finds_file(&mut self, engine: &Engine) -> bool {
        let on_file = engine.is_on_download(self.id);
        std::mem::replace(&mut self.on_file, on_file) != on_file
    }

    /// The address and the title the tab comes back with. A file is there already: its
    /// address would only save it once more, so the tab comes back blank.
    fn to_reopen(&self) -> (&str, &str) {
        if self.on_file {
            (NEW_TAB_URL, "")
        } else {
            (&self.url, &self.title)
        }
    }

    /// Close the page. The tab stays and loads it again when it is used.
    fn sleep(&mut self, engine: &mut Engine) {
        self.finds_file(engine);
        let (url, title) = self.to_reopen();
        (self.url, self.title) = (url.to_owned(), title.to_owned().into());
        self.on_file = false;
        self.zoom = engine.page_zoom(self.id);
        self.no_visit = true;
        engine.sleep(self.id);
        self.asleep = true;
    }

    /// Open the page of a sleeping tab again; false when its address does not open. The
    /// pages before and after it are gone: Servo takes no list of addresses for a new page.
    fn wake(&mut self, engine: &mut Engine, size: PhysicalSize<u32>) -> bool {
        self.asleep =
            !Url::parse(&self.url).is_ok_and(|url| engine.open_as(self.id, url, size).is_ok());
        engine.set_page_zoom(self.id, self.zoom);
        !self.asleep
    }

    /// The page shown has this address now. Servo says so again for a page that stays, when
    /// a frame in it loads for one: the page of a tab that woke is no new visit until the
    /// address is another one.
    fn shows(&mut self, url: String) {
        self.went_to(url);
        self.unlisted |= !self.no_visit;
    }

    /// Servo made a page of a file on its way. On the way back to a page that it has to load
    /// again it says the address of the file once more.
    fn shows_file(&mut self, url: String) {
        self.went_to(url);
        self.no_visit = true;
    }

    /// Whether the page shown belongs in the user's history and is not there yet; it is
    /// from now on. One that only a scan or an agent opened does not: a long scan would
    /// push out every page of the user's.
    fn takes_visit(&mut self) -> bool {
        let users = self.space != SCAN_SPACE
            && (self.control.opened_by != TabOwner::Agent || self.asked || held_by_user(self));
        let takes = users && std::mem::take(&mut self.unlisted);
        self.asked &= !takes;
        takes
    }
}

/// The page tab in front: the shown tab, or under a tab the app draws the page tab
/// that was used last.
/// A scan's page tab is never the page in front.
fn front_web_tab(tabs: &[Tab], active: usize) -> Option<usize> {
    let web = |index: &usize| tabs[*index].kind == TabKind::Web && tabs[*index].space != SCAN_SPACE;
    Some(active)
        .filter(|index| *index < tabs.len())
        .filter(web)
        .or_else(|| {
            (0..tabs.len())
                .filter(web)
                .max_by_key(|index| tabs[*index].used)
        })
}

/// The open page tabs as the next start reads them. A tab the app draws is left out:
/// it has no address to open again. A scan's page tabs are the scan's, not the user's.
fn session_json(tabs: &[Tab], active: usize) -> String {
    let saved: Vec<SessionTab> = tabs
        .iter()
        .filter(|tab| saved_tab(tab))
        .map(|tab| {
            let (url, title) = tab.to_reopen();
            SessionTab {
                id: tab.id.0.to_string(),
                url: url.to_owned(),
                title: title.to_owned(),
                web_contents_id: None,
                initial_url: String::new(),
                proxy: None,
                partition: None,
                profile_id: None,
            }
        })
        .collect();
    let shown =
        front_web_tab(tabs, active).map_or(String::new(), |index| tabs[index].id.0.to_string());
    serialize_tabs(&saved, &shown)
}

/// Whether the saved session keeps `tab`. An agent's tab would come back as the user's
/// after a restart.
fn saved_tab(tab: &Tab) -> bool {
    tab.kind == TabKind::Web && tab.space != SCAN_SPACE && tab.control.opened_by != TabOwner::Agent
}

/// The spaces of the tabs `session_json` saves, one per tab in the same order. A space
/// none of them is in (one with only agent tabs) is left out: the next start drops all
/// spaces when the counts differ or a space has no tab.
fn spaces_json(tabs: &[Tab], spaces: &[Space], current: SpaceId) -> String {
    let saved: Vec<&Tab> = tabs
        .iter()
        .filter(|tab| !tab.url.is_empty() && saved_tab(tab))
        .collect();
    let kept: Vec<&Space> = spaces
        .iter()
        .filter(|space| saved.iter().any(|tab| tab.space == space.id))
        .collect();
    let place = |space: SpaceId| kept.iter().position(|entry| entry.id == space).unwrap_or(0);
    space_rules::serialize_spaces(&SavedSpaces {
        names: kept.iter().map(|space| space.name.clone()).collect(),
        of: saved.iter().map(|tab| place(tab.space)).collect(),
        current: place(current),
    })
}

/// A rail picture: the GPU's own surface of a page, so a picture read back from the
/// GPU cannot be kept as one.
#[cfg(target_os = "macos")]
pub(crate) type Thumb = objc2_core_foundation::CFRetained<objc2_core_video::CVPixelBuffer>;
#[cfg(not(target_os = "macos"))]
pub(crate) type Thumb = std::convert::Infallible;

/// Take the pictures of the tabs `gone` names out of `thumbs`, and say whose they were.
fn drop_thumbs<T>(thumbs: &mut Vec<(TabId, T)>, gone: impl Fn(TabId) -> bool) -> Vec<TabId> {
    let ids = thumbs
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| gone(*id))
        .collect();
    thumbs.retain(|(id, _)| !gone(*id));
    ids
}

/// What a scan did to the chat panel, so the panel can be put back as it was.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ChatFold {
    /// The scan has not touched the panel.
    #[default]
    Untouched,
    /// The scan folded the open panel to give its view the width.
    Folded,
    /// The user opened the panel again during the scan: it is left open.
    KeptOpen,
}

impl ChatFold {
    /// The running scan's view is shown: an open panel is folded, once. Whether to
    /// fold it now.
    fn enter(&mut self, collapsed: bool) -> bool {
        let fold = *self == ChatFold::Untouched && !collapsed;
        if fold {
            *self = ChatFold::Folded;
        }
        fold
    }

    /// The scan view is left, or the scan `ended`: whether to open the panel again.
    /// A panel the user opened stays theirs until the scan ends.
    fn leave(&mut self, collapsed: bool, ended: bool) -> bool {
        let open = *self == ChatFold::Folded && collapsed;
        if *self == ChatFold::Folded || ended {
            *self = ChatFold::Untouched;
        }
        open
    }

    /// A chat question waits for the user: a panel the scan folded opens and stays
    /// open, so the question is not refused unseen. Whether to open it now.
    fn ask(&mut self, collapsed: bool) -> bool {
        let open = *self == ChatFold::Folded && collapsed;
        if open {
            *self = ChatFold::KeptOpen;
        }
        open
    }

    /// The user folded or opened the panel (`collapsed` is its state now).
    fn user_toggled(&mut self, collapsed: bool) {
        if *self == ChatFold::Folded && !collapsed {
            *self = ChatFold::KeptOpen;
        }
    }
}

/// Whether the rail pictures may be taken again: twice a second at most.
fn thumbs_due(last: Instant, now: Instant) -> bool {
    now.saturating_duration_since(last) >= Duration::from_millis(500)
}

/// How many due pumps in a row a painted page may give no rail picture before it is
/// no longer asked: about 1.5 s. A new frame of the page, or the Scan tab shown
/// again, asks again.
const THUMB_TRIES: u8 = 3;

/// A page waiting for its rail picture, and how many tries already gave none.
type WantedThumb = (TabId, u8);

/// The rail pictures to take in this pump. A page that painted joins `wanted` and
/// stays there until the pictures are due, whichever pump its frame came in: a page
/// that paints once and then keeps still still gets its picture. A new frame starts
/// its tries over.
fn thumbs_to_take(
    wanted: &mut Vec<WantedThumb>,
    painted: impl IntoIterator<Item = TabId>,
    due: bool,
) -> Vec<WantedThumb> {
    for tab in painted {
        match wanted.iter_mut().find(|(id, _)| *id == tab) {
            Some((_, tries)) => *tries = 0,
            None => wanted.push((tab, 0)),
        }
    }
    if due {
        std::mem::take(wanted)
    } else {
        Vec::new()
    }
}

/// Keep in `wanted` only the agents' pages the rail shows now: none while the Scan
/// tab is not shown, and not the page the view shows large.
fn keep_wanted(wanted: &mut Vec<WantedThumb>, scan_shown: bool, shown: TabId, slots: &[TabId]) {
    wanted.retain(|(id, _)| scan_shown && *id != shown && slots.contains(id));
}

/// Every agent's page, wanted from its first try: the Scan tab is shown again.
fn want_every_slot(
    wanted: &mut Vec<WantedThumb>,
    slot_ids: &std::collections::HashMap<usize, TabId>,
) {
    let mut slots: Vec<TabId> = slot_ids.values().copied().collect();
    slots.sort_by_key(|id| id.0);
    thumbs_to_take(wanted, slots, false);
}

/// When to pump again for the rail pictures: when they are next due, if a page waits
/// and no wake is on its way already.
fn thumbs_wake_in(waiting: bool, wake_due: bool, since_last: Duration) -> Option<Duration> {
    (waiting && !wake_due).then(|| Duration::from_millis(500).saturating_sub(since_last))
}

/// Take the pictures of `take` into `thumbs`, and say whether one arrived: the rail
/// is drawn again then. A page that is painted but gave none yet is wanted again, up
/// to [`THUMB_TRIES`] tries; one that is not painted sends a frame when it paints
/// again.
fn take_thumbs<T>(
    take: Vec<WantedThumb>,
    thumbs: &mut Vec<(TabId, T)>,
    wanted: &mut Vec<WantedThumb>,
    mut shoot: impl FnMut(TabId) -> Option<T>,
    painting: impl Fn(TabId) -> bool,
) -> bool {
    let mut taken = false;
    for (tab, tries) in take {
        match shoot(tab) {
            Some(frame) => {
                taken = true;
                match thumbs.iter_mut().find(|(id, _)| *id == tab) {
                    Some((_, old)) => *old = frame,
                    None => thumbs.push((tab, frame)),
                }
            }
            None if painting(tab) && tries + 1 < THUMB_TRIES => wanted.push((tab, tries + 1)),
            None => {}
        }
    }
    taken
}

/// Where a window a page opened goes, and whether it is shown: one a scan tab opened
/// stays with the scan tabs and is not shown, so a worker's click never takes the
/// user into the scan's tabs.
fn popup_place(opener: Option<SpaceId>, shown: SpaceId) -> (SpaceId, bool) {
    if opener == Some(SCAN_SPACE) {
        (SCAN_SPACE, false)
    } else {
        (shown, true)
    }
}

/// Whether `tab`, whose page closed itself, stays without a page until the scan closes
/// its tabs: a window of one of the scan's pages (`slots`). A scan names its tabs by
/// place, and a tab taken out would move every one behind it.
fn keeps_place(tab: &Tab, slots: &std::collections::HashMap<usize, TabId>) -> bool {
    tab.space == SCAN_SPACE && !slots.values().any(|slot| *slot == tab.id)
}

/// The tab to show when `index` is picked: a scan's page tab is shown through the
/// scan view tab, and is not shown at all without one.
fn shown_tab_for(tabs: &[Tab], index: usize) -> Option<usize> {
    if tabs.get(index)?.space != SCAN_SPACE {
        return Some(index);
    }
    tabs.iter().position(|tab| tab.kind == TabKind::Scan)
}

/// The positions of the scan tabs `ids` to close, last first, so each position still
/// holds when it is closed. One tab always stays open.
fn scan_tabs_to_drop(tabs: &[Tab], ids: &[TabId]) -> Vec<usize> {
    let mut drop: Vec<usize> = (0..tabs.len())
        .rev()
        .filter(|index| ids.contains(&tabs[*index].id))
        .collect();
    if drop.len() == tabs.len() {
        drop.pop();
    }
    drop
}

/// The tabs to close when the scan ends: the ones it enrolled, and every tab left in
/// [`SCAN_SPACE`], which no one could reach or close once the scan is gone.
fn scan_end_ids(tabs: &[Tab], enrolled: Vec<TabId>) -> Vec<TabId> {
    let mut ids = enrolled;
    for tab in tabs.iter().filter(|tab| tab.space == SCAN_SPACE) {
        if !ids.contains(&tab.id) {
            ids.push(tab.id);
        }
    }
    ids
}

/// The scan's tabs to close among those whose pages are `done`: not one the user took
/// over, which stays until the scan ends.
fn done_tabs_to_close(tabs: &[Tab], mut done: Vec<TabId>) -> Vec<TabId> {
    done.retain(|id| {
        let tab = tabs.iter().find(|tab| tab.id == *id);
        !tab.and_then(|tab| tab.control.state.as_ref())
            .is_some_and(rever_tools_api::handoff::ControlState::user_has_it)
    });
    done
}

/// Results switches the watch page back to setup without releasing its pictures.
/// Closing either kind, alone or with its space, releases them exactly once. The tabs
/// behind the closed one move down by one, in the scan's ledger (`share`) too.
fn take_tab(
    tabs: &mut Vec<Tab>,
    index: usize,
    share: &rever_tools_browser::explore_share::ExploreShare,
    discoveries: &mut discoveries::Discoveries,
    feed: &gpui::ListState,
    start: &Cell<(usize, Option<u32>)>,
    release: impl FnMut(Arc<RenderImage>),
) -> Tab {
    let tab = tabs.remove(index);
    share.tab_closed(index);
    if tab.kind.is_scan() {
        discoveries.clear(release);
        feed.reset(0);
        start.set((0, None));
    }
    tab
}

fn focus_internal_tab(
    kind: TabKind,
    root: &FocusHandle,
    ask: &FocusHandle,
    question: Option<&str>,
    window: &mut Window,
    cx: &mut App,
) {
    if kind == TabKind::ScanSetup && question.is_some() {
        window.focus(ask, cx);
    } else if kind != TabKind::Web {
        window.focus(root, cx);
    }
}

/// Stop `scan` and the `sessions` that run beside it. An API scan's `summary` step is
/// skipped, or ended with what it has.
fn stop_scan<const N: usize>(
    scan: &mut crate::scan::ScanRun,
    summary: &mut crate::scan_summary::Job,
    sessions: [&mut crate::scan_analysts::Step; N],
) {
    summary.stop(scan.since_ms);
    for step in sessions {
        step.stop();
    }
    scan.stop();
}

/// Where the tab that is `due` to be shown is now, asked once. By its id: a tab in front of
/// it can close before it is shown.
fn due_tab(due: &mut Option<TabId>, tabs: &[Tab]) -> Option<usize> {
    let id = due.take()?;
    tabs.iter().position(|tab| tab.id == id)
}

/// Tells the scan that `tab` closes now, whoever closed it: no session of the scan is told that
/// tab any more. And [`stop_scan`] when it is the scan view tab (closed alone or with its
/// space): a scan does not go on with no view. Whether it was that tab.
fn stop_scan_with<const N: usize>(
    tab: &Tab,
    scan: Option<&mut crate::scan::ScanRun>,
    summary: &mut crate::scan_summary::Job,
    sessions: [&mut crate::scan_analysts::Step; N],
) -> bool {
    let view = tab.kind == TabKind::Scan;
    if let Some(scan) = scan {
        scan.tab_closed(redteam::slot_of(tab.id));
        if view {
            stop_scan(scan, summary, sessions);
        }
    }
    view
}

/// Why an agent may not pick `tab`: a scan's page tab is not shown, so picking it
/// would move the user's view, and saying yes would send the agent's next click or
/// key to the page the user has in front.
fn agent_pick_refusal(tab: &Tab) -> Option<String> {
    (tab.space == SCAN_SPACE).then(|| {
        "This tab belongs to the scan and is never shown. Act on it by its index; \
         clicks and keys that go to the tab in front do not reach it."
            .to_owned()
    })
}

/// Where a saved list of tabs stays that this version cannot read, or not all of it: the
/// next save takes its place.
const UNREAD_TABS_KEY: &str = "rev:tabs-unread";

/// The tabs the last run left open, as they were saved.
fn saved_tabs(storage: &dyn rever_ui_state::Storage) -> Option<String> {
    let saved = storage.get(TABS_KEY).filter(|saved| !saved.is_empty())?;
    let opens = |list: SavedTabs| list.tabs.iter().all(|tab| Url::parse(&tab.url).is_ok());
    if !parse_saved_tabs(Some(&saved)).is_some_and(opens)
        && saved != serialize_tabs(&[], "")
        && let Err(error) = storage.set(UNREAD_TABS_KEY, &saved)
    {
        eprintln!("rever: the saved tabs cannot be read, nor kept: {error}");
    }
    Some(saved)
}

/// The pages to open at start, with the titles their tabs show until they load, and
/// which of them is shown: the tabs the last run left open (as Chrome continues where you
/// left off) and beside them the URL of the command line, which is shown then. With
/// neither a blank tab.
fn start_pages(asked: Option<Url>, saved: Option<&str>) -> (Vec<(Url, String)>, usize) {
    let (mut pages, mut active) = (Vec::new(), 0);
    if let Some(saved) = parse_saved_tabs(saved) {
        // The saved index is untrusted; the cast saturates.
        let wanted = saved.active_index.max(0.0) as usize;
        for (index, tab) in saved.tabs.into_iter().enumerate() {
            if let Ok(url) = Url::parse(&tab.url) {
                // A tab whose address no longer parses is skipped: the one before it is shown.
                if index <= wanted {
                    active = pages.len();
                }
                pages.push((url, tab.title.unwrap_or_default()));
            }
        }
    }
    if asked.is_some() || pages.is_empty() {
        let blank = || Url::parse(NEW_TAB_URL).expect("the new tab is a URL");
        active = pages.len();
        pages.push((asked.unwrap_or_else(blank), String::new()));
    }
    (pages, active)
}

/// The spaces of the `pages` that [`start_pages`] gives. The one that was `asked` for is
/// the last of them and in the space that was shown.
fn start_spaces(saved: Option<&str>, pages: usize, asked: bool) -> SavedSpaces {
    let mut spaces = space_rules::parse_saved_spaces(saved, pages - usize::from(asked));
    if asked {
        spaces.of.push(spaces.current);
    }
    spaces
}

/// What the command line asked for.
#[derive(Default)]
pub(crate) struct Launch {
    /// The page to open beside the tabs the last run left open.
    pub url: Option<Url>,
    pub open_panel: Option<&'static str>,
    pub self_check: Option<String>,
    /// Chat text to put in the composer shortly after start; a debug build
    /// sends it (port harness).
    pub say: Option<String>,
    /// Write preview PNGs of the new UI surfaces to this directory, then quit.
    pub ui_shot: Option<String>,
}

/// An open `prompt()` dialog awaiting the user: the message, a text input, and
/// the log entry's timestamp so the answer can be recorded on it.
pub(crate) struct PromptOverlay {
    pub dialog: SimpleDialog,
    pub input: Entity<TextInput>,
    pub message: String,
    ts: u64,
}

/// An open color picker: the picker and a `#rrggbb` text field.
pub(crate) struct ColorOverlay {
    pub picker: ColorPicker,
    pub input: Entity<TextInput>,
}

/// `RgbColor` → `#rrggbb`.
pub(crate) fn rgb_to_hex(c: RgbColor) -> String {
    format!("#{:02x}{:02x}{:02x}", c.red, c.green, c.blue)
}

/// `#rrggbb` / `rrggbb` → `RgbColor`; `None` if it isn't 6 hex digits.
pub(crate) fn hex_to_rgb(hex: &str) -> Option<RgbColor> {
    let hex = hex.trim().strip_prefix('#').unwrap_or(hex.trim());
    if hex.len() != 6 {
        return None;
    }
    let byte = |range: std::ops::Range<usize>| u8::from_str_radix(&hex[range], 16).ok();
    Some(RgbColor {
        red: byte(0..2)?,
        green: byte(2..4)?,
        blue: byte(4..6)?,
    })
}

/// Capture the current window to `dir/name` and print the path (or the error),
/// for the `--ui-shot` preview run.
fn report_shot(dir: &str, name: &str) {
    let path = std::path::Path::new(dir).join(name);
    match crate::shot::capture_main_window(&path) {
        Ok(()) => println!("[ui-shot] {}", path.display()),
        Err(error) => eprintln!("[ui-shot] {name}: {error}"),
    }
}

/// Two captured requests the `--ui-shot` Comparer diffs: same endpoint, a
/// different language, token, body flag and an extra field, so every kind of
/// change shows.
fn ui_shot_requests() -> Vec<rever_core::traffic::StoredRequest> {
    use rever_core::traffic::StoredRequest;
    let headers = |token: &str| {
        Some(
            [
                ("Accept".to_owned(), "*/*".to_owned()),
                ("X-Token".to_owned(), token.to_owned()),
            ]
            .into_iter()
            .collect(),
        )
    };
    vec![
        StoredRequest {
            request_id: "cmp-a".to_owned(),
            method: "POST".to_owned(),
            url: "https://api.example.com/v1/login?lang=en".to_owned(),
            status: Some(200),
            request_headers: headers("aaa111"),
            request_post_data: Some(r#"{"user":"kim","remember":false}"#.to_owned()),
            ..StoredRequest::default()
        },
        StoredRequest {
            request_id: "cmp-b".to_owned(),
            method: "POST".to_owned(),
            url: "https://api.example.com/v1/login?lang=ko&ref=ad".to_owned(),
            status: Some(200),
            request_headers: headers("bbb222"),
            request_post_data: Some(r#"{"user":"kim","remember":true,"otp":"9"}"#.to_owned()),
            ..StoredRequest::default()
        },
    ]
}

/// Live XHR/Fetch traffic for the `--ui-shot` API Map: real endpoints plus the
/// `_next/data/*.json` data noise the "정적 숨기기" toggle hides.
fn ui_shot_apimap_requests() -> Vec<RequestPatch> {
    let fetch = |id: &str, method: &str, url: &str| RequestPatch {
        request_id: id.to_owned(),
        url: Some(url.to_owned()),
        method: Some(method.to_owned()),
        resource_type: Some("Fetch".to_owned()),
        status: Some(200),
        ..RequestPatch::default()
    };
    // Three value siblings of one answer shape: the map folds them into one row.
    let tool = |id: &str, name: &str| RequestPatch {
        mime_type: Some("application/json".to_owned()),
        response_body: Some(r#"{"tool":"a","result":{"ok":true}}"#.to_owned()),
        ..fetch(
            id,
            "GET",
            &format!("https://api.shop.test/v1/tools/{name}/run"),
        )
    };
    vec![
        tool("amt1", "tool01"),
        tool("amt2", "tool02"),
        tool("amt3", "tool15"),
        fetch("am1", "GET", "https://api.shop.test/v1/products"),
        fetch("am2", "GET", "https://api.shop.test/v1/products/42"),
        fetch("am3", "POST", "https://api.shop.test/v1/cart"),
        fetch("am4", "GET", "https://api.shop.test/v1/user/profile"),
        // The framework data-json noise that floods a real site's map.
        fetch("am5", "GET", "https://shop.test/_next/data/B1/index.json"),
        fetch(
            "am6",
            "GET",
            "https://shop.test/_next/data/B1/products.json",
        ),
        fetch("am7", "GET", "https://shop.test/_next/data/B1/cart.json"),
        // More hosts, so the Tree view fans its root out to a column of them.
        fetch("am8", "GET", "https://accounts.shop.test/v2/session"),
        fetch("am9", "POST", "https://pay.shop.test/v1/charge"),
        fetch("am10", "GET", "https://cdn.shop.test/img/7"),
        fetch("am11", "GET", "https://search.shop.test/v1/query"),
        fetch("am12", "GET", "https://reviews.shop.test/v1/list"),
        // Enough hosts for a host column taller than the panel.
        fetch("amh1", "GET", "https://h1.shop.test/v1/items"),
        fetch("amh2", "GET", "https://h2.shop.test/v1/items"),
        fetch("amh3", "GET", "https://h3.shop.test/v1/items"),
        fetch("amh4", "GET", "https://h4.shop.test/v1/items"),
        fetch("amh5", "GET", "https://h5.shop.test/v1/items"),
        fetch("amh6", "GET", "https://h6.shop.test/v1/items"),
        fetch("amh7", "GET", "https://h7.shop.test/v1/items"),
        fetch("amh8", "GET", "https://h8.shop.test/v1/items"),
        fetch("amh9", "GET", "https://h9.shop.test/v1/items"),
        fetch("amh10", "GET", "https://h10.shop.test/v1/items"),
        fetch("amh11", "GET", "https://h11.shop.test/v1/items"),
        fetch("amh12", "GET", "https://h12.shop.test/v1/items"),
        fetch("amh13", "GET", "https://h13.shop.test/v1/items"),
        fetch("amh14", "GET", "https://h14.shop.test/v1/items"),
        fetch("amh15", "GET", "https://h15.shop.test/v1/items"),
        fetch("amh16", "GET", "https://h16.shop.test/v1/items"),
        fetch("amh17", "GET", "https://h17.shop.test/v1/items"),
        fetch("amh18", "GET", "https://h18.shop.test/v1/items"),
        fetch("amh19", "GET", "https://h19.shop.test/v1/items"),
        fetch("amh20", "GET", "https://h20.shop.test/v1/items"),
    ]
}

/// API calls of one site for the `--ui-shot` Client tab. Some paths are longer than a
/// narrow endpoint column.
fn ui_shot_client_requests() -> Vec<RequestPatch> {
    let fetch = |id: &str, method: &str, path: &str| RequestPatch {
        request_id: id.to_owned(),
        url: Some(format!("https://api.careers.test{path}")),
        method: Some(method.to_owned()),
        resource_type: Some("Fetch".to_owned()),
        status: Some(200),
        ..RequestPatch::default()
    };
    vec![
        fetch("cl1", "GET", "/v1/organizations/acme/members"),
        fetch(
            "cl2",
            "GET",
            "/v1/organizations/acme/portfolios/2026/sections/experience/attachments",
        ),
        fetch("cl3", "POST", "/v1/organizations/acme/invitations"),
        fetch("cl4", "GET", "/v1/users/me/notification-settings"),
        fetch("cl5", "POST", "/v1/auth/session/refresh"),
        fetch("cl6", "GET", "/v1/resumes"),
    ]
}

/// The request the `--ui-shot` Client tab loads. `long` gives it more headers and a
/// longer body than its pane is high.
fn ui_shot_client_request(long: bool) -> rever_ui_repeater::RepeaterRequestSpec {
    let mut headers = rever_ui_repeater::Headers::new();
    headers.set("accept", "application/json");
    headers.set("content-type", "application/json");
    let mut body = String::from("{\"email\": \"new.member@careers.test\", \"role\": \"editor\"}");
    if long {
        for at in 1..=14 {
            headers.set(
                format!("x-trace-part-{at}"),
                format!("0af7651916cd43dd8448eb211c80319c-{at}"),
            );
        }
        let fields: Vec<String> = (1..=38)
            .map(|at| format!("  \"field_{at}\": \"value {at}\""))
            .collect();
        body = format!("{{\n{}\n}}", fields.join(",\n"));
    }
    rever_ui_repeater::RepeaterRequestSpec {
        url: "https://api.careers.test/v1/organizations/acme/invitations".into(),
        method: "POST".into(),
        headers,
        body: Some(body),
        body_base64: false,
    }
}

/// An answer for the `--ui-shot` Client tab.
fn ui_shot_client_response(
    status: u32,
    status_text: &str,
    content_type: &str,
    body: String,
) -> rever_ui_repeater::RepeaterResponse {
    let mut headers = rever_ui_repeater::Headers::new();
    headers.set("content-type", content_type);
    rever_ui_repeater::RepeaterResponse {
        status,
        status_text: status_text.into(),
        headers,
        body_byte_length: body.len() as u64,
        body,
        time_ms: 61,
        ..Default::default()
    }
}

/// Drags over a read only field of the response in the preview run: from one
/// (column and line) to another. The window gets native mouse events (down then
/// drags then up) with a frame between them. What ends up selected is printed.
async fn ui_shot_drag(
    this: &WeakEntity<Browser>,
    cx: &mut gpui::AsyncApp,
    headers: bool,
    from: (f32, f32),
    to: (f32, f32),
) {
    use crate::shot::MouseStep;
    let field = |this: &Browser, cx: &App| {
        let editor = this.views.client.read(cx).editor().read(cx);
        if headers {
            editor.response_headers().clone()
        } else {
            editor.response_text().clone()
        }
    };
    let middle = ((from.0 + to.0) / 2.0, to.1);
    let steps = [
        (MouseStep::Down, from),
        (MouseStep::Drag, middle),
        (MouseStep::Drag, to),
        (MouseStep::Up, to),
    ];
    for (step, (column, line)) in steps {
        let bounds = this.update(cx, |this, cx| field(this, cx).read(cx).bounds());
        let Ok(Some(bounds)) = bounds else {
            return;
        };
        // The glyphs of the 11px monospace font are 6.6px wide on 13px lines.
        let x = f32::from(bounds.left()) + 6.6 * column;
        let y = f32::from(bounds.top()) + 13.0 * (line + 0.5);
        // Sent between two updates: the window calls back into the app.
        crate::shot::send_mouse(step, f64::from(x), f64::from(y));
        cx.background_executor()
            .timer(Duration::from_millis(150))
            .await;
    }
    let _ = this.update(cx, |this, cx| {
        let selected = field(this, cx).read(cx).selected_text();
        println!("[ui-shot] selected by a drag: {selected:?}");
    });
}

/// A JSON body longer and wider than the box of its tree.
fn ui_shot_client_json() -> String {
    let members: Vec<String> = (1..=60)
        .map(|at| format!("{{\"id\":{at},\"name\":\"Member {at}\"}}"))
        .collect();
    format!(
        "{{\"next\":\"https://api.careers.test/v1/organizations/acme/members?cursor=0af7651916cd43dd8448eb211c80319c&limit=60\",\"total\":60,\"members\":[{}]}}",
        members.join(",")
    )
}

/// An HTML error page longer and wider than the box of a raw body.
fn ui_shot_client_html() -> String {
    let rows: Vec<String> = (1..=40)
        .map(|at| format!("<li>upstream {at} did not answer in time: gateway.careers.test:{} (attempt {at} of 40, last error connection reset by peer)</li>", 8000 + at))
        .collect();
    format!(
        "<html>\n<head><title>400 Bad Request</title></head>\n<body>\n<center><h1>400 Bad Request</h1></center>\n<ul>\n{}\n</ul>\n<hr><center>openresty</center>\n</body>\n</html>",
        rows.join("\n")
    )
}

/// A sample rule set for the `--ui-shot` Match & Replace editor.
fn ui_shot_match_replace_rules() -> Vec<rever_scope::match_replace::MatchReplaceRule> {
    use rever_scope::match_replace::{MatchKind, MatchReplaceRule};
    vec![
        MatchReplaceRule {
            enabled: true,
            kind: MatchKind::Header,
            pattern: "X-Debug".to_owned(),
            replacement: "1".to_owned(),
            url_filter: "api.example.com".to_owned(),
        },
        MatchReplaceRule {
            enabled: false,
            kind: MatchKind::Url,
            pattern: "//stage.example.com".to_owned(),
            replacement: "//prod.example.com".to_owned(),
            url_filter: String::new(),
        },
    ]
}

/// Sample Intruder results for the `--ui-shot` preview: a run where one payload
/// ("' OR 1=1--") lands on a different status and length than the rest — the
/// outlier the table highlights.
fn ui_shot_intruder_rows() -> Vec<crate::shell::intruder::IntruderRow> {
    use crate::shell::intruder::IntruderRow;
    let row = |payload: &str, status: u16, length: usize, ms: u64| IntruderRow {
        payload: payload.to_owned(),
        status,
        length,
        ms,
        error: None,
        applied: String::new(),
    };
    vec![
        row("admin", 401, 134, 41),
        row("root", 401, 134, 38),
        row("test", 401, 134, 45),
        row("' OR 1=1--", 200, 1875, 52),
        row("guest", 401, 134, 39),
        row("administrator", 401, 134, 43),
    ]
}

fn new_scan_feed() -> gpui::ListState {
    // After a resize or filter reset the rows above the viewport have zero
    // measured height. Keep one picture row ahead of the wheel.
    gpui::ListState::new(0, gpui::ListAlignment::Top, gpui::px(140.))
}

pub(crate) struct Browser {
    pub engine: Engine,
    pub tabs: Vec<Tab>,
    pub active: usize,
    pub chat: Vec<ChatLine>,
    /// Messages typed while a turn was running, oldest first. Flushed in order as each
    /// turn ends; "지금 보내기" sends one immediately.
    pub(crate) chat_queue: Vec<QueuedMessage>,
    /// The next queue id to hand out.
    chat_queue_seq: u64,
    /// The queued row being edited in place, if any.
    pub(crate) queue_edit: Option<chat::QueueEdit>,
    pub open_panel: Option<&'static str>,
    /// Where the page was laid out last, in window coordinates. Written during paint.
    pub page_bounds: Rc<Cell<Bounds<Pixels>>>,
    /// The capture store, the stores of the history views and the settings storage.
    pub stores: Stores,
    /// The engine bridge, kept so the storage panel's host can reach it (and so
    /// `rebuild_views` can hand it to a fresh `Views`).
    storage_browser: Arc<bridge::AppBrowser>,
    /// The text fields and panels; made again when the language or the theme changes.
    pub views: Views,
    pub menu: Entity<AppMenu>,
    /// Set by the network tap's threads when the capture store changed.
    traffic_changed: Arc<AtomicBool>,
    /// When the workflows file last changed, as far as the Workflows panel has seen.
    workflows_modified: Option<std::time::SystemTime>,
    /// Answers to what the console panel ran in the page, collected until the next pump.
    eval_results: Rc<RefCell<Vec<Result<JSValue, String>>>>,
    /// The Claude Code CLI, started with the first chat message.
    agent: Option<Box<dyn ChatAgent>>,
    pub agent_busy: bool,
    /// How many init scripts tools have added; the count is the next script's id.
    /// Wakes `pump` from other threads.
    wake: UnboundedSender<()>,
    /// Requests from tools, answered in `pump`.
    tool_commands: UnboundedReceiver<bridge::Command>,
    /// The sending end, for the app's own commands (the scan's tab opens).
    tool_tx: UnboundedSender<bridge::Command>,
    /// The scan asked for its tabs to be closed; the wake loop does it.
    close_scan_tabs: bool,
    /// WebSocket endpoints this scan has already opened, so each handshake is
    /// captured once; cleared when a scan starts.
    ws_probed: std::collections::HashSet<String>,
    /// The API scan's endpoint summaries, written by the model before the report.
    scan_summary: crate::scan_summary::Job,
    /// The API scan's reading of the site's scripts while it runs.
    scan_source: crate::scan_analysts::Step,
    /// The readers of its report that begin beside its last agents.
    scan_ahead: crate::scan_ahead::Ahead,
    /// The API scan's analysts of endpoints and answers, before its report.
    scan_analysts: crate::scan_analysts::Step,
    /// Serves the tools to the agent CLI and to outside clients (control-endpoint.json);
    /// `None` when it could not start. Dropping it stops the server.
    control: Option<ToolServer>,
    /// The tools' shared context — the scan clears this site's findings through it.
    tool_context: Arc<ToolContext>,
    pub page_focus: FocusHandle,
    /// Focused as a fallback when nothing else is, so the window shortcuts (which hang
    /// off the root) still reach their handlers when no page or input holds focus.
    pub root_focus: FocusHandle,
    /// The find bar over the page (Cmd+F).
    pub find: Entity<FindBar>,
    /// Esc closed the find bar: the page got no key down for it and gets no key up.
    pub find_escaped: bool,
    /// A dead key was typed and its accent waits for the next key (Windows).
    pub accent_waits: bool,
    /// Whose address the address bar shows, and what the user did in it.
    pub(crate) address_bar: AddressBar,
    pub lang: Lang,
    pub theme_mode: ThemeMode,
    pub layout: Layout,
    app_theme: AppThemeStore,
    /// The active tab's frame as RGBA, kept only for --self-check.
    last_rgba: Option<RgbaImage>,
    self_check: Option<String>,
    /// The answer each agent armed for its next page dialog.
    dialog_answers: tab_control::ArmedAnswers,
    /// The native dialogs the pages opened, oldest first, for dialog_history.
    dialog_log: Vec<tab_control::LoggedDialog>,
    /// Off: dialogs wait for the user even while the agent acts.
    dialog_auto_dismiss: bool,
    /// Files the agent hands to the next file picker.
    upload_arms: Vec<upload_arm::UploadArm>,
    /// The uploads whose files a picker took, until their tool asks.
    upload_taken: Vec<u64>,
    /// The once-a-second repaint for the agent's marks is running.
    agent_marks_watched: bool,
    /// A wake after a wheel event is already on its way.
    wheel_wake_due: bool,
    /// No part of the window is on screen (covered, minimized, on another Space).
    window_hidden: bool,
    /// The window is the one the user types in.
    window_focused: bool,
    /// Screenshots of tabs that were not painting, waiting for a fresh frame.
    waiting_shots: Vec<WaitingShot>,
    /// Pointer and wheel input for tabs that were not painting, waiting for a frame.
    waiting_inputs: Vec<WaitingInput>,
    /// Height of the open bottom chip panel; the user drags its top edge.
    pub panel_height: f32,
    /// Docked (takes height from the page, the old split) or, by default, floating over
    /// the page's lower edge so opening it never resizes the webview.
    pub panel_docked: bool,
    /// While the panel's top edge is dragged: (pointer y at start, height at start).
    pub panel_drag: Option<(f32, f32)>,
    scan_target: redteam::ScanTarget,
    /// Only a newly opened setup tab types its banner.
    pub scan_banner_started: Option<Instant>,
    /// Chosen scan intensity: "readonly" | "probe" | "redteam".
    pub redteam_intensity: &'static str,
    /// Max same-site pages the scan opens.
    pub redteam_pages: Option<u32>,
    /// A run is in progress on the Scan tab.
    pub redteam_running: bool,
    /// The activity log section of the Scan tab is expanded.
    pub redteam_log_open: bool,
    /// The activity log's scroll position, kept at the newest line while running.
    pub redteam_log_scroll: gpui::ScrollHandle,
    /// Auto-follow the newest log line. Latched off the moment the user scrolls
    /// up, back on when they scroll to the bottom, so a fast scan's re-pinning
    /// cannot swallow a small scroll-up.
    pub redteam_log_stick: bool,
    /// The scan report's own window, when one is open.
    pub redteam_report_win: Option<gpui::WindowHandle<crate::shell::report::ReportWindow>>,
    /// Show setup or watch on the next pump with a window.
    scan_view_due: Option<TabKind>,
    /// The tab a menu opened, to show on the next pump with a window.
    menu_tab_due: Option<TabId>,
    /// The agent the scan view shows large, as the user picked it.
    pub scan_view_agent: Option<u32>,
    /// The scan view's activity log: its scroll, whether it follows the newest line,
    /// its share of the centre's height, whether it takes the whole centre, and the
    /// agent it shows alone.
    pub scan_feed: gpui::ListState,
    pub feed_start: Cell<(usize, Option<u32>)>,
    pub discoveries: discoveries::Discoveries,
    pub scan_activity_scroll: gpui::UniformListScrollHandle,
    pub scan_activity_stick: bool,
    pub scan_log_share: f32,
    pub scan_log_full: bool,
    pub scan_log_agent: Option<u32>,
    /// Where the scan's workers acted lately, for the marks over the live view.
    pub scan_marks: Vec<crate::shell::ScanMark>,
    pub watch_areas: Rc<crate::shell::WatchAreas>,
    /// What the running scan did to the chat panel.
    pub chat_fold: ChatFold,
    /// The scan's agents as of the last pump, read by the view and the paint rules.
    pub scan_agents: Vec<crate::scan::ScanAgent>,
    /// The rail cards' pictures of the agents' pages: the GPU's own, never read back.
    pub scan_thumbs: Vec<(TabId, Thumb)>,
    /// When the rail pictures were last taken.
    scan_thumbs_at: Instant,
    /// The agents' pages that painted since their last rail picture, or have none.
    scan_thumbs_wanted: Vec<WantedThumb>,
    /// A wake for the rail pictures is on its way.
    thumbs_wake_due: bool,
    /// The model the scan's CLI sessions run on (None = the CLI's own default).
    pub redteam_model: Option<(String, String)>,
    /// Whose model `redteam_model` is: Claude Code, or GLM run through the same CLI.
    pub redteam_agent: AcpAgentId,
    /// The extra env the running scan's CLI sessions start with (GLM's backend).
    pub redteam_cli_env: Vec<(&'static str, String)>,
    /// A one-line reason the last Start did not start (a locale key).
    pub redteam_notice: Option<&'static str>,
    /// What the next scan is for: the setup page's Purpose row.
    pub redteam_purpose: crate::scan::ScanPurpose,
    /// What a scan holds while it runs. Given back at its end.
    pub scan_fence: Option<crate::app::redteam::ScanHold>,
    /// Until when agents' page commands still keep to scan tabs after a public
    /// exploration gave back its hold ([`redteam::PUBLIC_GRACE`]).
    pub public_grace_until: Option<Instant>,
    /// The next API scan explores its pages with model workers. Always on: only an
    /// agent's `explore: false` turns it off, for one scan.
    pub scan_explore: bool,
    /// The open ownership-verification challenge, when the user is proving they own
    /// the current external target. `None` when the verify card is closed.
    pub trust_verify: Option<crate::app::redteam::TrustVerify>,
    /// The finding that is checked again: the question about it, or the running check.
    pub(crate) check_again: Option<redteam::check_again::CheckAgain>,
    pub(crate) last_list: RefCell<redteam::check_again::LastList>,
    pub(crate) copied_finding: redteam::check_again::CopiedFinding,
    /// The list of the findings, and the setup page it stands on.
    pub(crate) findings_scroll: gpui::ScrollHandle,
    pub(crate) scan_page_scroll: gpui::ScrollHandle,
    /// Takes y, n and Enter while the setup page asks.
    pub scan_ask_focus: FocusHandle,
    /// The API scan's export carries the user's sign-in (`secrets.json`).
    pub scan_sign_in: bool,
    /// What the last export of the API scan did, shown under its buttons.
    pub scan_export_notice: Option<String>,
    /// The language the report of the finished scan was written in. A switch of the window's
    /// language leaves it.
    report_lang: Lang,
    /// The Scan tab's model chip.
    pub scan_model_picker: Entity<ModelPicker>,
    /// The running (or just-finished) scan orchestrator, when there is one.
    pub scan: Option<crate::scan::ScanRun>,
    /// URLs of the tabs the scan asked for since its tabs were last closed. A tab
    /// that opens after the close is closed when it opens.
    pub scan_tabs: Vec<String>,
    /// The same tabs by id and the windows its explore workers opened. A tab whose
    /// page moved on is closed by its id.
    pub scan_tab_ids: Vec<TabId>,
    /// The scan's tabs whose pages are done, to close in this wake
    /// ([`crate::scan::ScanAction::CloseTab`]).
    scan_tabs_done: Vec<TabId>,
    /// The tab an API scan was started from. A tab the scan opens starts with a copy
    /// of its session storage, where a site may keep its sign in.
    scan_start_tab: Option<TabId>,
    /// The tabs the scan was told it has, by the number it knows each by
    /// ([`redteam::slot_of`]).
    pub scan_slot_ids: std::collections::HashMap<usize, TabId>,
    /// The `<select>` whose option list is open over the page.
    pub select: Option<SelectElement>,
    /// An open `prompt()` dialog: the page can't type into the system prompt, so
    /// it gets a text-input overlay instead.
    pub prompt: Option<PromptOverlay>,
    /// An open right-click context menu, drawn over the page at its position.
    pub context_menu: Option<ContextMenu>,
    /// An open `<input type=color>` picker: a hex field over the page.
    pub color_picker: Option<ColorOverlay>,
    /// Where the debugger tools find Servo's debugging server.
    debug_endpoint: crate::debug::Endpoint,
    /// Mobile mode: the page is a phone-wide column in the middle of its area.
    pub mobile: bool,
    /// The color scheme pages are told to use (the menu's "Page theme").
    pub page_theme: crate::page_settings::PageTheme,
    /// Pages may show notifications (the menu's switch).
    notifications: bool,
    /// Requests a modify rule holds until the agent decides them.
    held_requests: crate::intercept::Held,
    /// The text the input method is still composing in the page (한 before it
    /// becomes 한글); `None` when nothing is being composed.
    pub composing: Option<String>,
    /// The tab `composing` was typed in.
    pub composing_in: TabId,
    /// The overlay that shows a preedit a `contenteditable` withholds, at its caret.
    pub preedit: crate::shell::preedit::Preedit,
    /// Addresses of closed tabs, newest last, for Cmd+Shift+T.
    closed_tabs: Vec<String>,
    /// How many popups of each agent's tabs were closed at once over the tab budget and
    /// are not reported yet.
    agent_popups_closed: std::collections::HashMap<tab_control::Slot, usize>,
    /// The outside agents seen since start; agent tabs name theirs by its slot.
    agents: tab_control::Agents,
    /// The spaces the tabs are grouped in; never empty.
    pub spaces: Vec<Space>,
    /// The space whose tabs the tab strip shows.
    pub space: SpaceId,
    next_space: u32,
    /// The Client tab was asked for where no window was at hand: the pump opens it.
    client_tab_due: bool,
    /// The grid view is open: every space as a tile, in place of the page.
    pub spaces_open: bool,
    pub spaces_focus: FocusHandle,
    /// The grid view zooming open or shut: when it began, the space whose picture
    /// moves between the page and its tile, and whether the view is opening.
    pub spaces_zoom: Option<(Instant, SpaceId, bool)>,
    /// A picture of each space's page for the grid view, taken while it is open.
    pub space_shots: Vec<(SpaceId, Arc<RenderImage>)>,
    space_shots_at: Instant,
    /// What the process holds, for the development build's overlay.
    pub memory: crate::memory::MemoryWatch,
    /// Whether the last memory pass found the app over its budget.
    over_budget: bool,
    /// The link a wheel-button press landed on; its release opens it in a new tab.
    pub wheel_link: Option<Url>,
    /// Page frames shown in the last full second, and the count of the running one.
    pub fps: u32,
    frames: u32,
    /// Whether the memory/FPS readout is shown (the menu's "Show memory and FPS").
    pub show_memory: bool,
    /// Whether the bookmark bar is shown (the menu's "Show bookmarks bar"); on by default.
    pub show_bookmarks: bool,
    /// A sampler task is running; keeps a second one from starting on a quick re-toggle.
    memory_sampling: bool,
    /// Servo's latest memory report, for the card a hovered tab shows.
    pub page_memory: crate::engine::MemoryReport,
    page_memory_asked: Option<Instant>,
    /// The empty tab-strip (title-bar) area got the first click of a pair, so a
    /// following double-click there is a real title-bar double-click and may zoom
    /// the window. Cleared when a tab or the "+" button is clicked, so a
    /// double-click that began on one of those (which shifts the layout) never
    /// reaches the window zoom. See `tab_strip::titlebar_zoom`.
    pub strip_titlebar_armed: bool,
    /// The agent's tool calls that wait for the user's yes or no.
    pub permissions: Rc<RefCell<PermissionStore<ChatRules>>>,
    pub permission_prompt: Entity<PermissionPrompt>,
    /// The first-run guide: which agent the chat talks to.
    pub onboarding: Entity<OnboardingModal>,
    /// The offer to bring Chrome's logins over, once after the guide and from the menu.
    pub browser_import: Entity<BrowserImportModal>,
    /// Notices in the window's corner: a download, an agent's cookie import.
    pub page_toast: Entity<PageEventToast>,
    /// The downloads whose file is on its way.
    arriving: Arriving,
    /// The hand-off pill over the page: who drives the shown tab, and the user's buttons.
    pub handoff_pill: Entity<rever_ui_menus::handoff_pill::HandoffPill>,
    /// Agents waiting for tabs the user holds, and approvals waiting for the user.
    handoffs: handoff::Handoffs,
    /// The engine ids of the tabs the user holds, for the network tap's mark.
    held_tabs: handoff::HeldTabs,
    /// The tab the pill was last drawn for: a press acts there.
    pub(crate) pill_tab: Cell<Option<TabId>>,
    /// The profiles, each a window of its own. Only the app's first window lists them.
    // shortcut: its toolbar button is off screen on the owner's request, so the menu
    // cannot be opened; give it a place (the ⋮ menu) before profiles are needed again.
    pub profile_menu: Option<Entity<ProfileMenu>>,
    /// Opens a window that goes through a proxy; in such a window, changes its proxy.
    pub proxy_button: Entity<ProxyButton>,
    /// What a profile or proxy window is called; `None` in the app's first window.
    pub window_label: Option<SharedString>,
    /// Keeps the conversation at its newest line while a reply streams.
    pub chat_scroll: gpui::ScrollHandle,
    /// The model chip of the composer: every agent's models in one list.
    pub model_picker: Entity<ModelPicker>,
    /// The model lists the picker shows; the CLIs' own answers are put in here.
    model_store: Rc<RefCell<ModelCatalogStore>>,
    /// The agent the conversation runs on.
    chat_agent: AcpAgentId,
    /// The chosen model's id and name; `None` leaves the agent's default.
    chat_model: Option<(String, String)>,
    /// When the running turn started, for the "working" line.
    pub turn_started: Option<Instant>,
    /// How far the newest reply is drawn; set while the chat is drawn.
    pub chat_reveal: Cell<Reveal>,
    /// The saved conversations, and the "history" chip that lists them.
    chat_history: ChatHistory,
    pub history_menu: Entity<ChatHistoryMenu>,
    /// The id the conversation on screen is saved under.
    pub conversation_id: String,
    chat_collapsed_store: ChatCollapsedStore,
    /// The chat panel is folded away; the toolbar button brings it back.
    pub chat_collapsed: bool,
    /// The chat panel covers the page.
    pub chat_expanded: bool,
    /// The chat column shows the open request instead of the conversation.
    pub request_in_front: bool,
    /// The panel's width as the user dragged it; the window can ask for less.
    pub chat_width: f32,
    /// While the panel's left edge is dragged: (pointer x at start, width at start).
    pub chat_drag: Option<(f32, f32)>,
    /// The width the panel was last drawn at, and while it slides to a new one:
    /// when the slide started and the width it started from.
    pub chat_drawn: f32,
    pub chat_slide: Option<(Instant, f32)>,
    /// The bottom panel's slide open or shut: when it began and the height it began at.
    pub panel_slide: Option<(Instant, f32)>,
    /// The height the bottom panel was last drawn at.
    pub panel_drawn: f32,
    /// The panel last open: it is still the one drawn while it slides shut.
    pub panel_last: Option<&'static str>,
    /// The chip bar's overflow menu is open: the chips that did not fit are listed in it.
    pub panel_overflow_open: bool,
    /// The chip bar's "+" tools menu (Decoder, Scope, …) is open.
    pub tools_menu_open: bool,
    /// The command palette (Cmd+K), when open.
    pub palette: Option<crate::shell::palette::Palette>,
    /// The Decoder popover, when open.
    pub decoder: Option<crate::shell::decoder::Decoder>,
    /// The Scope editor popover, when open.
    pub scope_editor: Option<crate::shell::scope_editor::ScopeEditor>,
    /// The Match & Replace editor popover, when open.
    pub match_replace: Option<crate::shell::match_replace::MatchReplaceEditor>,
    /// The saved rules that cannot be read.
    pub match_replace_kept: rever_core::kept_list::KeptList,
    /// The Comparer popover, when open.
    pub comparer: Option<crate::shell::comparer::Comparer>,
    /// The 대량 전송 (Intruder) tool, when open.
    pub intruder: Option<crate::shell::intruder::Intruder>,
    /// A monotonically rising id; a running Intruder stops when it no longer
    /// matches (the Stop button or a re-run bumps it).
    pub intruder_run: u64,
    /// The Sequencer tool, when open.
    pub sequencer: Option<crate::shell::sequencer::Sequencer>,
    pub sequencer_run: u64,
    /// The Collaborator (local OOB listener) tool, when open.
    pub collaborator: Option<crate::shell::collaborator::Collaborator>,
    /// A field that a just-opened overlay wants focused on the next render (the
    /// place that has the window). Taken and focused once.
    pub pending_focus: Option<FocusHandle>,
}

impl Browser {
    pub fn new(launch: Launch, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let Launch {
            url,
            open_panel,
            self_check,
            say,
            ui_shot,
        } = launch;
        let favicons = data_dir().join("favicons");
        let _ = std::fs::create_dir_all(&favicons);
        rever_ui_history::history_panel::set_favicon_dir(favicons);
        let (wake, mut woken) = futures::channel::mpsc::unbounded::<()>();
        let agent_wake = wake.clone();
        let (tool_tx, tool_commands) = futures::channel::mpsc::unbounded();
        let tool_tx_app = tool_tx.clone();
        let page_loads = crate::page_loads::PageLoads::default();
        let tool_browser = Arc::new(bridge::AppBrowser::new(
            tool_tx,
            wake.clone(),
            page_loads.clone(),
        ));
        let traffic = Arc::new(Mutex::new(TrafficStore::default()));
        let debug_endpoint = crate::debug::Endpoint::default();
        let arriving = Arriving::new({
            let wake = wake.clone();
            move || drop(wake.unbounded_send(()))
        });
        let (control, intercept, downloads, tool_context) = start_control(
            traffic.clone(),
            tool_browser.clone(),
            debug_endpoint.clone(),
            arriving.clone(),
        );
        let traffic_changed = Arc::new(AtomicBool::new(false));
        let held_tabs = handoff::HeldTabs::default();
        {
            let (store, wake, changed) = (traffic.clone(), wake.clone(), traffic_changed.clone());
            let downloads = downloads.clone();
            let held = held_tabs.clone();
            let arriving = arriving.clone();
            net::tap::set_network_tap(move |mut event| {
                arriving.tapped(&store, &mut event);
                match &event {
                    NetworkTapEvent::WebSocketOpened { .. }
                    | NetworkTapEvent::WebSocketFrame { .. } => {
                        record_ws(&store, &held, event);
                    }
                    NetworkTapEvent::Request { .. } | NetworkTapEvent::Response { .. } => {
                        record(&store, &held, &downloads, event);
                    }
                }
                changed.store(true, Ordering::Relaxed);
                let _ = wake.unbounded_send(());
            });
        }
        let servo_profile = data_dir().join("servo-profile");
        for file in crate::engine::keep_unreadable_logins(&servo_profile) {
            let what = rever_ui_menus::page_event_toast::UserFile::Logins;
            tool_browser
                .toast(rever_ui_menus::page_event_toast::PageEvent::Unreadable { what, file });
        }
        let mut engine = Engine::new(
            move || {
                let _ = wake.unbounded_send(());
            },
            window.scale_factor(),
            servo_profile,
            page_loads.clone(),
        );
        // Logins brought from another browser for this profile, left by the window that made
        // it. Before the first page, which may need them.
        for cookie in &crate::profile_windows::left_cookies(&data_dir()) {
            let (url, cookie) = crate::storage_host::import_target(cookie);
            if let Ok(url) = Url::parse(&url) {
                engine.set_cookie(url, bridge::to_engine_cookie(&cookie));
            }
        }
        // The saved snippets, for every page from its first document on.
        engine.set_page_scripts(rever_tools_page::inject::page_scripts(&data_dir()));
        let held_requests = crate::intercept::Held::new(page_loads);
        let note = {
            let (store, changed) = (traffic.clone(), traffic_changed.clone());
            let held = held_tabs.clone();
            move |patch| {
                note_answered(&store, &held, patch);
                changed.store(true, Ordering::Relaxed);
            }
        };
        engine.on_resource_load(crate::intercept::on_load(
            intercept,
            held_requests.clone(),
            note,
        ));
        // Tabs left alone go to sleep; looked at twice within the wait, so none
        // oversleeps it by much.
        cx.spawn_in(window, async move |this, cx| {
            loop {
                // Often enough that a burst of tabs past the memory budget is undone
                // within a minute or so.
                let pause = (tab_sleep_after() / 2).min(Duration::from_secs(10));
                cx.background_executor().timer(pause).await;
                let looked = this.update_in(cx, |this, window, cx| {
                    this.let_go_of_held();
                    this.sleep_idle_tabs(window, cx)
                });
                if looked.is_err() {
                    break;
                }
            }
        })
        .detach();
        let (pressed, mut pressures) = futures::channel::mpsc::unbounded();
        crate::memory::watch_pressure(move |pressure| {
            let _ = pressed.unbounded_send(pressure);
        });
        cx.spawn_in(window, async move |this, cx| {
            while let Some(pressure) = pressures.next().await {
                let relieved = this.update_in(cx, |this, window, cx| {
                    this.relieve_memory(pressure, window, cx)
                });
                if relieved.is_err() {
                    break;
                }
            }
        })
        .detach();
        // The offscreen windows of a check or a capture run are never on screen.
        let offscreen = self_check.is_some() || ui_shot.is_some();
        if !offscreen {
            let this = cx.weak_entity();
            window
                .observe_window_visibility(move |visibility, _, cx| {
                    let _ = this.update(cx, |this, _| {
                        this.window_hidden = !visibility.is_visible();
                        this.update_painting();
                    });
                })
                .detach();
            cx.observe_window_activation(window, |this, window, _| {
                this.window_focused = window.is_window_active();
                this.update_painting();
            })
            .detach();
        }
        // A --self-check run is a test: it must not add its pages to the user's history.
        let tell = {
            let browser = tool_browser.clone();
            Rc::new(move |event| browser.toast(event))
        };
        let stores = Stores::new(traffic.clone(), self_check.is_none(), tell, cx);
        let lang = stores.storage.get(crate::page_settings::LANG_KEY);
        let lang = crate::page_settings::lang_from(lang.as_deref()).unwrap_or_else(Lang::detect);
        // The preview run starts from a clean data dir, so the first-run onboarding
        // and browser-import modals would cover the surfaces being captured; mark
        // both as already handled.
        if ui_shot.is_some() {
            let _ = stores.storage.set("rev:agent-onboarded", "skipped");
            let _ = stores.storage.set("rev:browser-import-offered", "1");
        }
        let asked = url.is_some();
        let (pages, active) = start_pages(url, saved_tabs(stores.storage.as_ref()).as_deref());
        // Only the shown tab loads; the others stay asleep until they are used, so a
        // long list of tabs costs one page at start.
        // The tabs come back in the spaces they were in.
        let saved_spaces = start_spaces(
            stores.storage.get(space_rules::STORE_KEY).as_deref(),
            pages.len(),
            asked,
        );
        let spaces: Vec<Space> = (1u32..)
            .zip(saved_spaces.names)
            .map(|(id, name)| Space {
                id: SpaceId(id),
                name,
                shown: None,
            })
            .collect();
        let next_space = spaces.len() as u32 + 1;
        let mut tabs = Vec::new();
        for (index, (url, title)) in pages.into_iter().enumerate() {
            let space = spaces[saved_spaces.of[index]].id;
            let mut tab = Tab::new(engine.reserve(), space, url.to_string(), title.into());
            if index == active {
                engine
                    .open_as(tab.id, url, PhysicalSize::new(800, 600))
                    .expect("the page engine could not start");
            } else {
                tab.asleep = true;
            }
            tabs.push(tab);
        }
        let url = tabs[active].url.clone();
        let scan_target = redteam::ScanTarget::new(&tabs[active]);
        // The space shown is the one of the tab shown.
        let space = tabs[active].space;

        // Servo and the tap wake this task from their threads; the work happens here, on the main thread.
        cx.spawn_in(window, async move |this, cx| {
            while woken.next().await.is_some() {
                while woken.try_recv().is_ok() {}
                if this
                    .update_in(cx, |this, window, cx| this.pump(window, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        // The window closed. Servo ends after this, and that can take its time.
        cx.on_release(|this, cx| this.stores.write_waiting(cx))
            .detach();

        if let Some(dir) = self_check.clone() {
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(Duration::from_secs(8)).await;
                let _ = this.update(cx, |this, cx| {
                    this.write_self_check(&dir);
                    cx.quit();
                });
            })
            .detach();
        }

        if let Some(text) = say {
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(Duration::from_secs(2)).await;
                let _ = this.update(cx, |this, cx| {
                    // Anyone who can start the app could otherwise hand its
                    // full-access agent a task, so a release build only fills
                    // the composer and the user presses send. The port harness
                    // runs a debug build and needs the message sent.
                    if cfg!(debug_assertions) {
                        this.send_chat(&text, cx);
                    } else {
                        this.push_draft(&text, cx);
                    }
                });
            })
            .detach();
        }

        if let Some(dir) = ui_shot {
            let shot_window = window.window_handle();
            cx.spawn(async move |this, cx| {
                let _ = std::fs::create_dir_all(&dir);
                // A cloned executor, so waiting does not borrow `cx` across the
                // `this.update(cx, …)` calls that need it mutably.
                let executor = cx.background_executor().clone();
                let settle = |ms| executor.timer(Duration::from_millis(ms));
                // Let the first frame paint before touching anything.
                settle(1800).await;
                // The hand-off pill and the favicon ring: no agent (as before this
                // feature), the agent driving, waiting for the user, taken over, and
                // the two approvals.
                for (mode, suffix) in [(ThemeMode::Light, "light"), (ThemeMode::Dark, "dark")] {
                    for scene in ["none", "driving", "waiting", "took-over", "approval", "clear"] {
                        let _ = this.update(cx, |this, cx| {
                            this.theme_mode = mode;
                            this.rebuild_views(cx);
                            this.ui_shot_handoff(scene, cx);
                        });
                        settle(900).await;
                        report_shot(&dir, &format!("handoff-{scene}-{suffix}.png"));
                    }
                }
                let _ = this.update(cx, |this, cx| this.ui_shot_handoff("none", cx));
                // Seed two captured requests for the Comparer and a sample rule for
                // the Match & Replace editor, once, so both shots have content.
                let _ = this.update(cx, |this, _| {
                    this.stores
                        .traffic
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .import_requests(ui_shot_requests());
                    rever_scope::match_replace::set_rules(ui_shot_match_replace_rules());
                });
                // The browser import offer. The run's HOME decides which browsers it
                // finds: an empty one shows what a Mac without Full Disk Access sees.
                for (mode, suffix) in [(ThemeMode::Light, "light"), (ThemeMode::Dark, "dark")] {
                    let _ = this.update(cx, |this, cx| {
                        this.theme_mode = mode;
                        this.rebuild_views(cx);
                        this.open_browser_import(cx);
                    });
                    settle(1000).await;
                    report_shot(&dir, &format!("import-{suffix}.png"));
                    let _ = this.update(cx, |this, cx| {
                        this.browser_import.update(cx, |modal, cx| modal.close(cx));
                    });
                }
                for (mode, suffix) in [(ThemeMode::Light, "light"), (ThemeMode::Dark, "dark")] {
                    // (a) The chip bar with the terminal Scan button in both themes.
                    let _ = this.update(cx, |this, cx| {
                        this.theme_mode = mode;
                        this.spaces_open = false;
                        this.panel_overflow_open = false;
                        this.tools_menu_open = false;
                        this.rebuild_views(cx);
                        this.set_open_panel(Some("traffic"), cx);
                    });
                    settle(1000).await;
                    report_shot(&dir, &format!("bar-{suffix}.png"));
                    // (b) The "+ 더보기" menu: tools only now (the panels are gone).
                    let _ = this.update(cx, |this, cx| this.set_tools_menu(true, cx));
                    settle(800).await;
                    report_shot(&dir, &format!("tools-menu-{suffix}.png"));
                    // The command palette.
                    let _ = this.update(cx, |this, cx| {
                        this.set_tools_menu(false, cx);
                        this.open_palette(cx);
                    });
                    settle(800).await;
                    report_shot(&dir, &format!("palette-{suffix}.png"));
                    // The Decoder, seeded with Korean text in Base64-decode mode so
                    // the invalid-input error shows (the owner's reported bug).
                    let _ = this.update(cx, |this, cx| {
                        this.close_palette(cx);
                        this.open_decoder(cx);
                        if let Some(decoder) = this.decoder.as_ref() {
                            decoder.input.update(cx, |input, cx| {
                                input.set_text("안녕하세요, 리버 디코더!", cx)
                            });
                        }
                    });
                    settle(800).await;
                    report_shot(&dir, &format!("decoder-{suffix}.png"));
                    // The Match & Replace editor, filled with the sample rules.
                    let _ = this.update(cx, |this, cx| {
                        this.close_decoder(cx);
                        this.open_match_replace(cx);
                    });
                    settle(800).await;
                    report_shot(&dir, &format!("match-replace-{suffix}.png"));
                    // The Comparer, with the two seeded requests picked so the diff shows.
                    let _ = this.update(cx, |this, cx| {
                        this.close_match_replace(cx);
                        this.open_comparer(cx);
                        this.comparer_pick("cmp-a".to_owned(), cx);
                        this.comparer_pick("cmp-b".to_owned(), cx);
                    });
                    settle(800).await;
                    report_shot(&dir, &format!("comparer-{suffix}.png"));
                    // 대량 전송 (Intruder): a marked request and a results table with an
                    // outlier row highlighted.
                    let _ = this.update(cx, |this, cx| {
                        this.close_comparer(cx);
                        this.open_intruder_with(Some("cmp-a".to_owned()), cx);
                        if let Some(it) = this.intruder.as_mut() {
                            it.request.update(cx, |area, cx| {
                                area.set_text(
                                    "POST http://localhost:3000/login\nContent-Type: application/json\n\n{\"user\":\"§admin§\",\"pw\":\"x\"}",
                                    cx,
                                )
                            });
                            it.results = ui_shot_intruder_rows();
                        }
                    });
                    settle(700).await;
                    report_shot(&dir, &format!("intruder-{suffix}.png"));
                    // Sequencer: a sequential token set so the verdict reads "high".
                    let _ = this.update(cx, |this, cx| {
                        this.close_intruder(cx);
                        this.open_sequencer(cx);
                        if let Some(seq) = this.sequencer.as_ref() {
                            seq.tokens.update(cx, |area, cx| {
                                let list: String = (1000..1025)
                                    .map(|n| format!("sess_{n}"))
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                area.set_text(list, cx)
                            });
                        }
                    });
                    settle(700).await;
                    report_shot(&dir, &format!("sequencer-{suffix}.png"));
                    // Collaborator: listening, with a couple of recorded hits.
                    let _ = this.update(cx, |this, cx| {
                        this.close_sequencer(cx);
                        this.open_collaborator(cx);
                        if let Some(collab) = this.collaborator.as_mut() {
                            let token = collab.token().to_owned();
                            collab.seed_for_shot(
                                "127.0.0.1:9191",
                                vec![
                                    crate::shell::collaborator::Hit {
                                        ts_ms: 37_200_000,
                                        method: "GET".into(),
                                        path: format!("/{token}/ping"),
                                        source: "127.0.0.1:54233".into(),
                                    },
                                    crate::shell::collaborator::Hit {
                                        ts_ms: 37_205_000,
                                        method: "POST".into(),
                                        path: format!("/{token}/webhook"),
                                        source: "127.0.0.1:54240".into(),
                                    },
                                ],
                            );
                        }
                    });
                    settle(700).await;
                    report_shot(&dir, &format!("collaborator-{suffix}.png"));
                    let _ = this.update(cx, |this, cx| this.close_collaborator(cx));
                }
                // The tab strip with many tabs open: they shrink to share the strip.
                let _ = this.update(cx, |this, cx| {
                    this.add_ui_shot_tabs();
                    cx.notify();
                });
                for (mode, suffix) in [(ThemeMode::Light, "light"), (ThemeMode::Dark, "dark")] {
                    let _ = this.update(cx, |this, cx| {
                        this.theme_mode = mode;
                        this.rebuild_views(cx);
                    });
                    settle(800).await;
                    report_shot(&dir, &format!("tab-strip-{suffix}.png"));
                }
                // The strip while an agent drives the shown tab: a long title, the
                // working dot and the close button, at three window widths, with the
                // other tabs of the space and alone.
                let mut back = None;
                let size = cx
                    .update_window(shot_window, |_, window, _| window.viewport_size())
                    .ok();
                let _ = this.update(cx, |this, cx| {
                    let now = Instant::now();
                    this.agent_busy = true;
                    this.turn_started = Some(now);
                    let active = this.active;
                    back = Some(this.tabs[active].title.clone());
                    this.tabs[active].agent_acted = Some(now);
                    this.tabs[active].title =
                        "[게임] 나른한 오후 버그를 피해 달아나는 개발자의 하루".into();
                    cx.notify();
                });
                let alone_space = SpaceId(u32::MAX);
                for (tabs, mode, suffix) in [
                    ("many", ThemeMode::Light, "light"),
                    ("many", ThemeMode::Dark, "dark"),
                    ("one", ThemeMode::Light, "light"),
                ] {
                    let _ = this.update(cx, |this, cx| {
                        this.theme_mode = mode;
                        this.rebuild_views(cx);
                        if tabs == "one" {
                            let (space, active) = (this.space, this.active);
                            for (index, tab) in this.tabs.iter_mut().enumerate() {
                                if tab.space == space && index != active {
                                    tab.space = alone_space;
                                }
                            }
                        }
                    });
                    for width in [1600.0, 1000.0, 640.0] {
                        let _ = cx.update_window(shot_window, |_, window, _| {
                            window.resize(gpui::size(gpui::px(width), gpui::px(820.0)))
                        });
                        settle(700).await;
                        report_shot(
                            &dir,
                            &format!("tab-strip-agent-{tabs}-{width}-{suffix}.png"),
                        );
                    }
                }
                let _ = this.update(cx, |this, cx| {
                    let space = this.space;
                    for tab in this.tabs.iter_mut().filter(|tab| tab.space == alone_space) {
                        tab.space = space;
                    }
                    this.agent_busy = false;
                    this.turn_started = None;
                    let active = this.active;
                    this.tabs[active].agent_acted = None;
                    if let Some(title) = back.take() {
                        this.tabs[active].title = title;
                    }
                    cx.notify();
                });
                if let Some(size) = size {
                    let _ = cx.update_window(shot_window, |_, window, _| window.resize(size));
                }
                // The API Map "정적 숨기기" toggle: seed live XHR traffic (real
                // endpoints plus _next/data/*.json noise), then show it off and on.
                let _ = this.update(cx, |this, _| {
                    let mut store = this
                        .stores
                        .traffic
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    for (at, patch) in ui_shot_apimap_requests().into_iter().enumerate() {
                        store.upsert(patch, 1000 + at as u64);
                    }
                });
                for (mode, suffix) in [(ThemeMode::Light, "light"), (ThemeMode::Dark, "dark")] {
                    // Off: the map is flooded with the .json data noise.
                    let _ = this.update(cx, |this, cx| {
                        this.theme_mode = mode;
                        this.rebuild_views(cx);
                        this.set_open_panel(Some("apimap"), cx);
                        this.views
                            .apimap
                            .update(cx, |panel, cx| panel.set_hide_static(false, cx));
                    });
                    settle(900).await;
                    report_shot(&dir, &format!("apimap-off-{suffix}.png"));
                    // On: only the real endpoints remain.
                    let _ = this.update(cx, |this, cx| {
                        this.views
                            .apimap
                            .update(cx, |panel, cx| panel.set_hide_static(true, cx));
                    });
                    settle(900).await;
                    report_shot(&dir, &format!("apimap-on-{suffix}.png"));
                    // The Tree view of the same hosts.
                    let _ = this.update(cx, |this, cx| {
                        this.views.apimap.update(cx, |panel, cx| {
                            panel.set_view(rever_ui_apimap::api_map_panel::MapView::Tree, cx);
                        });
                    });
                    settle(900).await;
                    report_shot(&dir, &format!("apimap-tree-{suffix}.png"));
                    let _ = this.update(cx, |this, cx| {
                        this.views.apimap.update(cx, |panel, cx| {
                            panel.set_view(rever_ui_apimap::api_map_panel::MapView::Flow, cx);
                        });
                    });
                }
                // The Client tab: one site with its endpoints and a request in the editor.
                let _ = this.update(cx, |this, cx| {
                    this.theme_mode = ThemeMode::Light;
                    this.rebuild_views(cx);
                    this.set_open_panel(None, cx);
                    {
                        let mut store = this
                            .stores
                            .traffic
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        for (at, patch) in ui_shot_client_requests().into_iter().enumerate() {
                            store.upsert(patch, 2000 + at as u64);
                        }
                    }
                    this.views.client.update(cx, |panel, cx| {
                        panel.refresh("https://api.careers.test/", cx)
                    });
                    this.stores.client.update(cx, |store, cx| {
                        let picked = store.current_site().and_then(|site| {
                            let endpoint = site.endpoints.iter().find(|endpoint| {
                                endpoint.command.path.ends_with("/invitations")
                            })?;
                            Some(endpoint.command.name.clone())
                        });
                        if let Some(name) = picked {
                            store.select_endpoint(&name);
                        }
                        cx.notify();
                    });
                    this.stores.client_editor.update(cx, |editor, cx| {
                        editor.load_request(
                            ui_shot_client_request(false),
                            "POST /v1/organizations/acme/invitations",
                        );
                        cx.notify();
                    });
                    this.open_client(cx);
                });
                settle(1200).await;
                report_shot(&dir, "client-default.png");
                // The endpoint column at its least width: the rows scroll sideways.
                let _ = this.update(cx, |this, cx| {
                    this.stores.client.update(cx, |store, cx| {
                        store.set_columns(200.0, 120.0);
                        cx.notify();
                    });
                });
                settle(800).await;
                report_shot(&dir, "client-endpoints-narrow.png");
                // A request with more headers and a longer body than its pane is high.
                let _ = this.update(cx, |this, cx| {
                    this.stores.client.update(cx, |store, cx| {
                        store.set_columns(200.0, 360.0);
                        cx.notify();
                    });
                    this.stores.client_editor.update(cx, |editor, cx| {
                        editor.set_active(ui_shot_client_request(true));
                        cx.notify();
                    });
                });
                settle(800).await;
                report_shot(&dir, "client-request-long.png");
                // A JSON answer and then a raw one: each longer and wider than its box.
                for (name, status, text, content_type, body) in [
                    (
                        "client-response-json.png",
                        200,
                        "OK",
                        "application/json",
                        ui_shot_client_json(),
                    ),
                    (
                        "client-response-raw.png",
                        400,
                        "Bad Request",
                        "text/html",
                        ui_shot_client_html(),
                    ),
                ] {
                    let _ = this.update(cx, |this, cx| {
                        this.stores.client_editor.update(cx, |editor, cx| {
                            editor.set_active(ui_shot_client_request(false));
                            if let Some(request) = editor.begin_send() {
                                let answer =
                                    ui_shot_client_response(status, text, content_type, body);
                                editor.finish_send(request, Ok(answer), now_ms());
                            }
                            cx.notify();
                        });
                    });
                    settle(800).await;
                    report_shot(&dir, name);
                    if content_type != "application/json" {
                        continue;
                    }
                    let editor = |this: &Browser, cx: &App| {
                        this.views.client.read(cx).editor().clone()
                    };
                    // A drag over the body field: from the value of `next` on the
                    // second line (`  "next": "https…`) into the line under it.
                    ui_shot_drag(&this, cx, false, (11.0, 1.0), (16.0, 2.0)).await;
                    report_shot(&dir, "client-response-text-selected.png");
                    // The headers opened and a drag over the value of the first one
                    // (`content-type: application/json`).
                    let _ = this.update(cx, |this, cx| {
                        editor(this, cx).update(cx, |editor, cx| {
                            editor.show_response_headers(true, cx)
                        });
                    });
                    settle(400).await;
                    ui_shot_drag(&this, cx, true, (14.0, 0.0), (30.0, 0.0)).await;
                    report_shot(&dir, "client-response-headers-selected.png");
                    // The same body as a tree.
                    let _ = this.update(cx, |this, cx| {
                        editor(this, cx).update(cx, |editor, cx| {
                            editor.show_response_headers(false, cx);
                            editor.show_response_tree(true, cx);
                        });
                    });
                    settle(400).await;
                    report_shot(&dir, "client-response-json-tree.png");
                    let _ = this.update(cx, |this, cx| {
                        editor(this, cx)
                            .update(cx, |editor, cx| editor.show_response_tree(false, cx));
                    });
                }
                // The spaces grid with an agent at work in the shown space: its tile
                // carries the agent's status line and Stop.
                for (mode, suffix) in [(ThemeMode::Light, "light"), (ThemeMode::Dark, "dark")] {
                    let _ = this.update(cx, |this, cx| {
                        this.theme_mode = mode;
                        this.rebuild_views(cx);
                        let now = Instant::now();
                        this.agent_busy = true;
                        this.turn_started = Some(now);
                        let space = this.space;
                        if let Some(tab) = this.tabs.iter_mut().find(|tab| tab.space == space) {
                            tab.agent_acted = Some(now);
                        }
                        this.spaces_open = true;
                        this.spaces_zoom = None;
                        cx.notify();
                    });
                    settle(800).await;
                    report_shot(&dir, &format!("spaces-agent-{suffix}.png"));
                    // Half a second later the cursor is in the other half of its blink.
                    settle(500).await;
                    report_shot(&dir, &format!("spaces-agent-{suffix}-blink.png"));
                }
                let _ = this.update(cx, |this, cx| {
                    this.agent_busy = false;
                    this.turn_started = None;
                    this.spaces_open = false;
                    cx.notify();
                });
                // Scan setup in the page area and a long typed target at both widths.
                let _ = this.update(cx, |this, cx| {
                    this.theme_mode = ThemeMode::Dark;
                    this.rebuild_views(cx);
                    this.scan_target.page = Some((this.active_id(), "https://shop.test/products".to_owned()));
                    this.open_scan_tab(cx);
                });
                let size = cx.update_window(shot_window, |_, window, _| window.viewport_size()).ok();
                // Leave the chat open and give the page 420 pt beside it.
                for (suffix, width) in [("default", None), ("narrow", Some(420.0 + crate::shell::CHAT_WIDTH))] {
                    if let Some(width) = width {
                        let _ = cx.update_window(shot_window, |_, window, _| {
                            window.resize(gpui::size(gpui::px(width), gpui::px(820.0)))
                        });
                        let _ = this.update(cx, |this, cx| {
                            this.scan_target.source = redteam::TargetSource::Page;
                            this.open_scan_tab(cx);
                        });
                    }
                    settle(1900).await;
                    report_shot(&dir, &format!("scan-setup-{suffix}.png"));
                    if width.is_none() {
                        report_shot(&dir, "redteam-crt.png");
                    }
                    let _ = this.update(cx, |this, cx| {
                        this.views.redteam_target.update(cx, |input, cx| {
                            input.set_text("file:///Users/example/Downloads/apiscan-127.0.0.1-2026-12-16-113000.html", cx)
                        });
                        this.scan_target.source = redteam::TargetSource::Typed;
                    });
                    for (name, purpose) in [
                        ("api", crate::scan::ScanPurpose::ApiScan),
                        ("redteam", crate::scan::ScanPurpose::RedTeam),
                    ] {
                        let _ = this.update(cx, |this, cx| {
                            this.set_scan_purpose(purpose, cx);
                            cx.notify();
                        });
                        settle(500).await;
                        report_shot(&dir, &format!("scan-target-{name}-{suffix}.png"));
                    }
                }
                if let Some(size) = size {
                    let _ = cx.update_window(shot_window, |_, window, _| window.resize(size));
                }
                // The trust-tier badge: the three states the verified-owned-host
                // feature shows, plus the open verification card. Run with HOME set
                // to a temp folder so the verified host is stored there.
                let _ = this.update(cx, |this, cx| {
                    this.open_scan_tab(cx);
                    this.set_scan_purpose(crate::scan::ScanPurpose::RedTeam, cx);
                    this.close_trust_verify(cx);
                    this.scan_target.source = redteam::TargetSource::Typed;
                    this.views
                        .redteam_target
                        .update(cx, |input, cx| input.set_text("localhost:3000", cx));
                    this.scan_target_edited(cx);
                });
                settle(600).await;
                report_shot(&dir, "trust-lab.png");
                let _ = this.update(cx, |this, cx| {
                    this.views
                        .redteam_target
                        .update(cx, |input, cx| input.set_text("staging.example.com", cx));
                    this.scan_target_edited(cx);
                });
                settle(600).await;
                report_shot(&dir, "trust-external.png");
                let _ = this.update(cx, |this, cx| this.open_trust_verify(cx));
                settle(600).await;
                report_shot(&dir, "trust-verify-card.png");
                let _ = this.update(cx, |this, cx| {
                    this.close_trust_verify(cx);
                    let _ = rever_scope::owned::OwnedHostStore::new(&data_dir()).add(
                        "staging.example.com",
                        rever_scope::owned::VerifyMethod::WellKnown,
                        now_ms(),
                    );
                    this.scan_target_edited(cx);
                });
                settle(600).await;
                report_shot(&dir, "trust-verified.png");
                // The HTML report: a scan over the seeded API traffic ends, and the
                // end opens the report window and the HTML report tab by itself. Then
                // the buttons in setup and the window, and the tab. Run with HOME
                // set to a temp folder: the end writes into ~/Downloads.
                let _ = this.update(cx, |this, cx| this.seed_ui_shot_scan(cx));
                settle(2000).await;
                let report_tab = this.update(cx, |this, cx| {
                    let id = this.active_id();
                    this.open_scan_tab(cx);
                    id
                }).ok();
                settle(1900).await;
                report_shot(&dir, "report-html-dialog.png");
                let title = this
                    .update(cx, |this, _| this.lang.t("scan.report.title").to_owned())
                    .unwrap_or_default();
                let path = std::path::Path::new(&dir).join("report-html-window.png");
                match crate::shot::capture_window_titled(&path, &title) {
                    Ok(()) => println!("[ui-shot] {}", path.display()),
                    Err(error) => eprintln!("[ui-shot] report-html-window.png: {error}"),
                }
                let _ = this.update_in(cx, |this, window, cx| {
                    if let Some(index) = this.tabs.iter().position(|tab| Some(tab.id) == report_tab) {
                        this.select_tab(index, window, cx);
                    }
                });
                settle(5000).await;
                report_shot(&dir, "report-html-tab.png");
                // The scan view's agent cards, up to the longest counts a page reaches.
                let _ = this.update(cx, |this, cx| {
                    this.scan = Some(crate::scan::ScanRun::ui_shot_agents(
                        "https://shop.test/",
                        &[(7, 8), (2, 2), (1, 0), (100, 154), (12, 1)],
                        1,
                    ));
                    this.scan_view_due = Some(TabKind::Scan);
                    cx.notify();
                });
                settle(1500).await;
                report_shot(&dir, "scan-agents.png");
                // The cards' pictures of real pages: five still pages that paint once
                // and never again, driven by a chat turn so they are painted.
                let _ = this.update(cx, |this, cx| {
                    let now = Instant::now();
                    this.agent_busy = true;
                    this.turn_started = Some(now);
                    let first = this.tabs.len();
                    for n in 1..=5usize {
                        let page = format!(
                            "data:text/html,<body style='margin:0;background:rgb({},{},160);\
                             font:bold 220px sans-serif;color:white'><title>T{n}</title>A{n}</body>",
                            40 * n,
                            200 - 30 * n
                        );
                        let Ok(url) = Url::parse(&page) else { continue };
                        let Ok(id) = this.engine.open(url, PhysicalSize::new(800, 600)) else {
                            continue;
                        };
                        let mut tab = Tab::new(id, SCAN_SPACE, page, "".into());
                        tab.agent_acted = Some(now);
                        this.tabs.push(tab);
                        this.scan_tab_ids.push(id);
                        this.scan_slot_ids.insert(redteam::slot_of(id), id);
                    }
                    let rows = [(0, 0), (0, 2), (0, 2), (0, 0), (0, 0)];
                    // The numbers of tabs opened one after the other follow each other.
                    let slot = this.tabs.get(first).map_or(0, |tab| redteam::slot_of(tab.id));
                    this.scan = Some(crate::scan::ScanRun::ui_shot_agents(
                        "https://shop.test/",
                        &rows[..this.tabs.len() - first],
                        slot,
                    ));
                    this.scan_view_due = Some(TabKind::Scan);
                    cx.notify();
                });
                settle(1500).await;
                report_shot(&dir, "scan-thumbs-early.png");
                settle(3000).await;
                report_shot(&dir, "scan-thumbs-late.png");
                // Away to the Client tab, which lets the pictures go, and back.
                let _ = this.update(cx, |this, _| {
                    this.client_tab_due = true;
                    let _ = this.wake.unbounded_send(());
                });
                settle(1000).await;
                let _ = this.update(cx, |this, _| {
                    this.scan_view_due = Some(TabKind::Scan);
                    let _ = this.wake.unbounded_send(());
                });
                settle(1500).await;
                report_shot(&dir, "scan-thumbs-return.png");
                // Real controls on the watched page, at known CSS coordinates. Keep
                // the earlier thumbnail samples on their original A1..A5 pages.
                use rever_tools_browser::action_marks::{ActionMark, MarkKind, RefPoint};
                let loaded = this.update(cx, |this, _| {
                    let Some(id) = this.scan_view_tab() else { return false };
                    let page = "data:text/html,<!doctype html><style>
                        body{margin:32px;background:rgb(246,247,249);color:rgb(31,41,55);font:14px sans-serif}
                        input,button{position:absolute;box-sizing:border-box;border-radius:6px;font:14px sans-serif}
                        input{left:32px;top:108px;width:336px;height:36px;padding:10px;border:1px solid silver}
                        button{left:236px;top:210px;width:132px;height:38px;border:0;color:white;background:rgb(59,130,246)}
                        p{position:absolute;top:207px;color:slategray}
                        </style><title>Catalog</title><h2>Product catalog</h2>
                        <input placeholder='Search products'><p>Showing 12 of 48</p><button>Load more</button>";
                    this.engine.load(id, Url::parse(page).unwrap());
                    true
                });
                if !matches!(loaded, Ok(true)) {
                    eprintln!("[ui-shot] No worker page opened for the cursor previews");
                    let _ = this.update(cx, |_, cx| cx.quit());
                    return;
                }
                settle(1500).await;
                for (ms, name, action) in [
                    (100, "travel", Some("clicking")),
                    (620, "arrival", Some("clicking")),
                    (2800, "idle", None),
                    (1200, "type", Some("typing")),
                    (2800, "paste", None),
                    (2800, "cards", None),
                ] {
                    let _ = this.update(cx, |this, cx| {
                        let now = Instant::now();
                        let scan = this.scan.as_mut().unwrap();
                        scan.ui_shot_cursor(now, action);
                        this.redteam_running = scan.running();
                        this.refresh_scan_agents();
                        let tab = this.scan_agents[0].tab;
                        let button = ActionMark {
                            tab,
                            kind: MarkKind::Click,
                            point: RefPoint {
                                scrolled: false,
                                x: 302., y: 229., left: 236., top: 210., width: 132., height: 38.,
                            },
                            label: "Load more".into(),
                            at_ms: 1000,
                            measured_at: std::time::Instant::now(),
                            scroll_delta_y: 0.,
                        };
                        let field = ActionMark {
                            tab,
                            kind: MarkKind::Type,
                            point: RefPoint {
                                scrolled: false,
                                x: 200., y: 126., left: 32., top: 108., width: 336., height: 36.,
                            },
                            label: String::new(),
                            at_ms: 2000,
                            measured_at: std::time::Instant::now(),
                            scroll_delta_y: 0.,
                        };
                        if name == "paste" {
                            use crate::scan::ActivityTag;
                            this.scan_feed.reset(0);
                            this.feed_start.set((0, None));
                            this.remember_gesture(&button, cx);
                            let tab_id = this.scan_agent_tab(tab).and_then(|id| this.engine.webview_u64(id));
                            let log = &mut this.scan.as_mut().unwrap().activity;
                            *log = Default::default();
                            log.push(5, ActivityTag::Tool, Some(1), r#"Click button "Load more""#);
                            for (at, method, path, query, start, status, body) in [
                                (5, "GET", "/api/products", "?page=2&limit=12", 1050, 200, r#"{"items":[],"total":48,"next":3}"#),
                                (9, "POST", "/api/search", "", 5500, 201, r#"{"results":[],"count":0}"#),
                            ] {
                                let row = traffic::StoredRequest {
                                    url: format!("https://shop.test{path}{query}"),
                                    started_at: start, tab_id, status: Some(status),
                                    response_body: Some(body.into()), ..Default::default()
                                };
                                log.push(at, ActivityTag::Api, None, &format!("{method} {path}"));
                                this.discoveries.add(log.total, &format!("{method} https://shop.test{path}"), &row, Some(1));
                            }
                            log.push(10, ActivityTag::Tool, Some(1), "Scroll down");
                            this.scan_feed.set_follow_mode(gpui::FollowMode::Tail);
                        }
                        if matches!(name, "paste" | "cards") {
                            let age = if name == "paste" { 40 } else { 1000 };
                            if let Some(row) = this.discoveries.cards.get_mut(&2) {
                                row.created = now - Duration::from_millis(age);
                            }
                        }
                        let (start, end) = if name == "type" { (button, field) } else { (field, button) };
                        let at = now - Duration::from_millis(ms);
                        let marks = &mut this.scan_marks;
                        marks.clear();
                        crate::shell::keep_marks(marks, vec![start], at - Duration::from_secs(2));
                        crate::shell::keep_marks(marks, vec![end], at);
                        cx.notify();
                    });
                    let _ = cx.update_window(shot_window, |_, window, _| window.refresh());
                    settle(700).await;
                    report_shot(&dir, &format!("scan-cursor-{name}.png"));
                }
                let _ = this.update(cx, |_, cx| cx.quit());
            })
            .detach();
        }

        let app_theme = AppThemeStore::load(stores.storage.as_ref());
        let page_theme = crate::page_settings::PageTheme::from_name(
            stores
                .storage
                .get(crate::page_settings::PAGE_THEME_KEY)
                .as_deref(),
        );
        let notifications = crate::page_settings::notifications_on(
            stores
                .storage
                .get(crate::page_settings::NOTIFICATIONS_KEY)
                .as_deref(),
        );
        engine.set_notifications(notifications);
        let show_memory = crate::page_settings::show_memory_on(
            stores
                .storage
                .get(crate::page_settings::SHOW_MEMORY_KEY)
                .as_deref(),
        );
        // The shell watches our own memory and frame rate only while the readout is shown.
        if show_memory {
            Self::spawn_memory_sampling(cx);
        }
        let show_bookmarks = crate::page_settings::show_bookmarks_on(
            stores
                .storage
                .get(crate::page_settings::SHOW_BOOKMARKS_KEY)
                .as_deref(),
        );
        let panel_docked = crate::page_settings::panel_docked_on(
            stores
                .storage
                .get(crate::page_settings::PANEL_DOCK_KEY)
                .as_deref(),
        );
        // Load the one shared target scope and feed both consumers ([`Self::apply_scope`]).
        if let Some(unread) = Self::load_scope(stores.storage.as_ref()) {
            tool_browser.toast(unread);
        }
        // The Match & Replace rules the network editor and the Repeater read.
        let (rules, match_replace_kept) =
            crate::page_settings::saved_match_replace(stores.storage.as_ref());
        if !rules.is_empty() {
            rever_scope::match_replace::set_rules(rules);
        }
        // REVER_THEME wins over the saved choice, for previews and captures.
        let theme_mode = if std::env::var("REVER_THEME").is_ok_and(|mode| !mode.is_empty()) {
            ThemeMode::from_env()
        } else {
            theme_from_stored(app_theme.mode())
        };
        // REVER_LAYOUT wins over the saved choice too.
        let layout = Layout::from_name(
            std::env::var("REVER_LAYOUT")
                .ok()
                .or_else(|| stores.storage.get(LAYOUT_KEY))
                .as_deref(),
        );
        let views = Views::new(
            &stores,
            lang,
            theme_mode,
            tool_browser.clone(),
            tool_context.clone(),
            cx,
        );
        views
            .address
            .update(cx, |input, cx| input.set_text(address_text(&url), cx));

        let this = cx.weak_entity();
        // The menus read language and theme on every render, so a switch shows at once.
        let look: LookFn = {
            let this = this.clone();
            Rc::new(move |cx| {
                this.read_with(cx, |this, _| Look {
                    theme_mode: this.theme_mode,
                    lang: this.lang,
                })
                .unwrap_or(Look { theme_mode, lang })
            })
        };
        // The Scan tab is a fixed dark CRT skin, so its model chip is drawn
        // dark whatever the app theme is; on a light theme it had read as faint
        // grey on the black panel.
        let scan_look: LookFn = {
            let look = look.clone();
            Rc::new(move |cx| Look {
                theme_mode: ThemeMode::Dark,
                ..look(cx)
            })
        };
        let permissions = crate::permissions::open_queue(stores.storage.as_ref());
        tool_context
            .state::<rever_tools_automation::workflow_executor::AskEveryTime>()
            .set(!permissions.acp_auto_approve());
        let permissions = Rc::new(RefCell::new(permissions));
        let permission_prompt = cx.new(|cx| {
            let permissions = permissions.clone();
            let props = move |_: &App| {
                let store = permissions.borrow();
                PermissionPromptProps {
                    current: store
                        .current_permission()
                        .map(|waiting| (waiting.id(), waiting.request().clone())),
                    queue_len: store.permission_queue().len(),
                }
            };
            PermissionPrompt::new(props, look.clone(), cx)
        });
        cx.subscribe(
            &permission_prompt,
            |this, _, event: &PermissionPromptEvent, cx| this.answer_permission(event, cx),
        )
        .detach();
        let menu = cx.new(|_| {
            let this = this.clone();
            AppMenu::new(move |cx| menu_props(&this, cx), look.clone())
        });
        let setup: Rc<dyn SetupHost> = Rc::new(crate::setup_host::SetupBridge::new(
            stores.storage.clone(),
            self_check.is_some(),
            tool_browser.clone(),
            this.clone(),
        ));
        let onboarding = cx.new(|cx| OnboardingModal::new(setup.clone(), look.clone(), cx));
        let own_window = crate::profile_windows::this_window();
        let window_proxy = own_window.as_ref().and_then(|own| own.proxy.clone());
        let window_label = own_window.map(|own| SharedString::from(own.label));
        // A profile window is one profile: the list of them stays in the first window.
        let profile_menu = (window_label.is_none() && self_check.is_none()).then(|| {
            let store = cx.new(|_| ProfilesStore::new(setup.clone()));
            cx.new(|cx| ProfileMenu::new(store, setup.clone(), look.clone(), cx))
        });
        let proxy_button = {
            let this = this.clone();
            let tab = move |cx: &App| {
                this.read_with(cx, |this, _| {
                    let tab = &this.tabs[this.active];
                    rever_ui_state::tabs::Tab {
                        id: tab.id.0.to_string(),
                        url: tab.url.clone(),
                        title: tab.title.to_string(),
                        web_contents_id: None,
                        initial_url: String::new(),
                        // The window's proxy is every tab's; "isolated" is what lets
                        // the button change it in place.
                        partition: window_proxy.as_ref().map(|_| "window".to_owned()),
                        proxy: window_proxy.clone(),
                        profile_id: None,
                    }
                })
                .ok()
            };
            let button =
                cx.new(|cx| ProxyButton::new(setup.clone(), tab, |_| {}, look.clone(), cx));
            button.update(cx, |button, _| button.set_http_only(true));
            button
        };
        place_popups(layout, &proxy_button, profile_menu.as_ref(), cx);
        if window_label.is_none() && self_check.is_none() {
            // What a crashed incognito or proxy window left on the disk.
            crate::profile_windows::sweep_ephemeral(&data_dir().join("profiles"));
        }
        let browser_import = {
            // A self-check run offers nothing: its storage starts empty every time.
            let storage: Rc<dyn rever_ui_state::Storage> = if self_check.is_some()
                || crate::profile_windows::this_window().is_some()
            {
                let offered = rever_ui_state::storage::MemoryStorage::new();
                let _ = rever_ui_state::Storage::set(&offered, "rev:browser-import-offered", "1");
                Rc::new(offered)
            } else {
                stores.storage.clone()
            };
            cx.new(|cx| BrowserImportModal::new(setup, storage, look.clone(), cx))
        };
        let page_toast = cx.new(|_| {
            let show_in_folder = move |id: i64, _: &mut Window, cx: &mut App| {
                if let Some(file) = downloads.saved_file(id as u64) {
                    cx.reveal_path(&file);
                }
            };
            PageEventToast::new(show_in_folder, look.clone())
        });
        let handoff_pill = cx.new(|_| {
            let this = this.clone();
            rever_ui_menus::handoff_pill::HandoffPill::new(
                move |action, _, cx| {
                    let _ = this.update(cx, |this, cx| this.press_pill(action, cx));
                },
                look.clone(),
            )
        });
        // The conversation the app was closed with comes back, and the rest is one
        // click away in the history menu.
        let chat_history = ChatHistory::load(stores.storage.as_ref());
        let (conversation_id, chat) = match chat_history.conversations().first() {
            // A self-check run starts from nothing, whatever was saved.
            Some(latest) if self_check.is_none() => {
                (latest.id.clone(), messages_to_lines(&latest.messages))
            }
            _ => (fresh_conversation_id(), Vec::new()),
        };
        let chat_collapsed_store = ChatCollapsedStore::load(stores.storage.as_ref());
        let history_menu = cx.new(|_| {
            let this = this.clone();
            ChatHistoryMenu::new(move |cx| history_props(&this, cx), look.clone())
        });
        cx.subscribe(&history_menu, |this, menu, event: &ChatHistoryEvent, cx| {
            match event {
                ChatHistoryEvent::Open(id) => this.open_conversation(id, cx),
                ChatHistoryEvent::Remove(id) => this.remove_conversation(id, cx),
            }
            menu.update(cx, |menu, cx| menu.set_open(false, cx));
        })
        .detach();
        let chat_agent = stores
            .storage
            .get(AGENT_STORAGE_KEY)
            .and_then(|id| chat_agents::agent_by_id(&id))
            .unwrap_or(AcpAgentId::ClaudeCode);
        let chat_model = stores
            .storage
            .get(MODEL_STORAGE_KEY)
            .filter(|id| !id.is_empty())
            .map(|id| {
                let name = stores
                    .storage
                    .get(MODEL_NAME_STORAGE_KEY)
                    .unwrap_or_else(|| id.clone());
                (id, name)
            });
        // The lists on disk first, so the picker is full at once.
        let catalog = ModelCatalog::new(&data_dir());
        let model_store = Rc::new(RefCell::new(ModelCatalogStore::new()));
        for agent in LIVE_MODEL_AGENTS {
            model_store
                .borrow_mut()
                .put(agent, catalog.cached(agent).as_ref());
        }
        let model_picker = cx.new(|cx| {
            let this = this.clone();
            let host = Rc::new(PickerHost {
                models: model_store.clone(),
            });
            ModelPicker::new(move |cx| picker_props(&this, cx), host, look.clone(), cx)
        });
        cx.subscribe(&model_picker, |this, _, event: &ModelPickerEvent, cx| {
            let ModelPickerEvent::Selected {
                agent_id,
                model_id,
                name,
                ..
            } = event;
            this.choose_model(*agent_id, model_id, name, cx);
        })
        .detach();
        // The Scan tab's own model chip; the scan's CLI sessions run on it.
        let scan_model_picker = cx.new(|cx| {
            let this = this.clone();
            let host = Rc::new(PickerHost {
                models: model_store.clone(),
            });
            ModelPicker::new(move |cx| scan_picker_props(&this, cx), host, scan_look, cx)
        });
        cx.subscribe(
            &scan_model_picker,
            |this, _, event: &ModelPickerEvent, cx| {
                let ModelPickerEvent::Selected {
                    agent_id,
                    model_id,
                    name,
                    ..
                } = event;
                // Scan workers are Claude CLI sessions, which GLM can back too;
                // other agents' models do not apply.
                if matches!(agent_id, AcpAgentId::ClaudeCode | AcpAgentId::Glm) {
                    this.redteam_agent = *agent_id;
                    this.redteam_model = Some((model_id.to_owned(), name.to_owned()));
                    this.redteam_notice = None;
                    cx.notify();
                }
            },
        )
        .detach();
        // The CLIs themselves know their models; asked once per start, off the main thread.
        if self_check.is_none() {
            cx.spawn(async move |this, cx| {
                let fresh = cx
                    .background_executor()
                    .spawn(async move {
                        let (cli, version) = (ClaudeCliFinder::new(), env!("CARGO_PKG_VERSION"));
                        LIVE_MODEL_AGENTS.map(|agent| {
                            (
                                agent,
                                catalog.refresh(agent, &cli, version, || now_ms() as i64),
                            )
                        })
                    })
                    .await;
                let _ = this.update(cx, |this, cx| {
                    for (agent, list) in &fresh {
                        this.model_store.borrow_mut().put(agent, list.as_ref());
                    }
                    this.model_picker.update(cx, |_, cx| cx.notify());
                });
            })
            .detach();
        }
        // Escape closes the open request, but only while it is on screen.
        cx.observe_keystrokes(|this: &mut Self, event, _, cx| {
            if event.keystroke.key == "escape" && this.request_in_front && !this.chat_collapsed {
                this.views.drawer.update(cx, |drawer, cx| drawer.close(cx));
            }
        })
        .detach();
        let page_focus = cx.focus_handle();
        // A composition left open when the page loses the focus (to the address bar, to
        // the chat) is not drawn at a caret the page no longer shows.
        cx.on_blur(&page_focus, window, |this, _, cx| this.hide_preedit(cx))
            .detach();
        cx.on_focus_lost(window, |this, window, cx| {
            crate::shell::shortcuts::field_gone(&this.page_focus, &this.root_focus, window, cx)
        })
        .detach();
        let front = tabs[active].id;
        let find = Self::new_find_bar(&tabs[active], look, window, cx);
        Self {
            engine,
            tabs,
            active,
            spaces,
            space,
            next_space,
            client_tab_due: false,
            spaces_open: false,
            spaces_focus: cx.focus_handle(),
            spaces_zoom: None,
            space_shots: Vec::new(),
            space_shots_at: Instant::now(),
            memory: Default::default(),
            over_budget: false,
            wheel_link: None,
            fps: 0,
            frames: 0,
            show_memory,
            show_bookmarks,
            memory_sampling: show_memory,
            page_memory: Vec::new(),
            page_memory_asked: None,
            permissions,
            permission_prompt,
            onboarding,
            browser_import,
            page_toast,
            arriving,
            handoff_pill,
            handoffs: handoff::Handoffs::default(),
            held_tabs,
            pill_tab: Cell::new(None),
            profile_menu,
            proxy_button,
            window_label,
            chat,
            chat_queue: Vec::new(),
            chat_queue_seq: 0,
            queue_edit: None,
            open_panel,
            page_bounds: Rc::new(Cell::new(Bounds::default())),
            stores,
            storage_browser: tool_browser,
            views,
            menu,
            traffic_changed,
            workflows_modified: None,
            eval_results: Rc::default(),
            agent: None,
            agent_busy: false,
            wake: agent_wake,
            tool_commands,
            tool_tx: tool_tx_app,
            close_scan_tabs: false,
            ws_probed: Default::default(),
            scan_summary: Default::default(),
            scan_source: Default::default(),
            scan_ahead: Default::default(),
            scan_analysts: Default::default(),
            control,
            tool_context,
            page_focus,
            root_focus: cx.focus_handle(),
            find,
            find_escaped: false,
            accent_waits: false,
            address_bar: AddressBar::new(front),
            lang,
            theme_mode,
            layout,
            app_theme,
            last_rgba: None,
            self_check,
            dialog_answers: tab_control::ArmedAnswers::default(),
            dialog_log: Vec::new(),
            dialog_auto_dismiss: true,
            upload_arms: Vec::new(),
            upload_taken: Vec::new(),
            agent_marks_watched: false,
            waiting_shots: Vec::new(),
            waiting_inputs: Vec::new(),
            wheel_wake_due: false,
            window_hidden: false,
            window_focused: offscreen || window.is_window_active(),
            panel_height: 320.0,
            panel_docked,
            panel_drag: None,
            scan_target,
            scan_banner_started: None,
            // The panel always runs the full scan; there is no mode picker.
            redteam_intensity: "redteam",
            redteam_pages: crate::scan::default_pages(crate::scan::ScanPurpose::default()),
            redteam_running: false,
            redteam_log_open: true,
            redteam_log_scroll: gpui::ScrollHandle::new(),
            redteam_log_stick: true,
            redteam_report_win: None,
            scan_view_due: None,
            menu_tab_due: None,
            scan_view_agent: None,
            scan_feed: new_scan_feed(),
            feed_start: Cell::new((0, None)),
            discoveries: Default::default(),
            scan_activity_scroll: gpui::UniformListScrollHandle::new(),
            scan_activity_stick: true,
            scan_log_share: crate::shell::SCAN_LOG_SHARE,
            scan_log_full: false,
            scan_log_agent: None,
            scan_marks: Vec::new(),
            watch_areas: crate::shell::WatchAreas::for_window(window),
            chat_fold: ChatFold::Untouched,
            scan_agents: Vec::new(),
            scan_thumbs: Vec::new(),
            scan_thumbs_at: Instant::now(),
            scan_thumbs_wanted: Vec::new(),
            thumbs_wake_due: false,
            scan: None,
            scan_tabs: Vec::new(),
            scan_tab_ids: Vec::new(),
            scan_tabs_done: Vec::new(),
            scan_start_tab: None,
            scan_slot_ids: std::collections::HashMap::new(),
            select: None,
            prompt: None,
            context_menu: None,
            color_picker: None,
            mobile: false,
            page_theme,
            notifications,
            debug_endpoint,
            held_requests,
            composing: None,
            composing_in: TabId(0),
            preedit: Default::default(),
            closed_tabs: Vec::new(),
            agent_popups_closed: std::collections::HashMap::new(),
            agents: tab_control::Agents::default(),
            chat_scroll: {
                // The conversation that came back is shown from its newest line.
                let scroll = gpui::ScrollHandle::new();
                scroll.scroll_to_bottom();
                scroll
            },
            model_picker,
            scan_model_picker,
            redteam_model: crate::scan::test_scan_model_from_env()
                .map(|(_, model)| (model.clone(), model)),
            redteam_agent: crate::scan::test_scan_model_from_env()
                .map_or(AcpAgentId::ClaudeCode, |(agent, _)| agent),
            redteam_cli_env: Vec::new(),
            redteam_notice: None,
            redteam_purpose: crate::scan::ScanPurpose::default(),
            scan_fence: None,
            public_grace_until: None,
            scan_explore: true,
            trust_verify: None,
            check_again: None,
            last_list: RefCell::default(),
            copied_finding: None,
            findings_scroll: gpui::ScrollHandle::new(),
            scan_page_scroll: gpui::ScrollHandle::new(),
            scan_ask_focus: cx.focus_handle(),
            scan_sign_in: false,
            scan_export_notice: None,
            report_lang: lang,
            model_store,
            chat_agent,
            chat_model,
            turn_started: None,
            chat_reveal: Cell::new(Reveal::none()),
            chat_history,
            history_menu,
            conversation_id,
            chat_collapsed: chat_collapsed_store.collapsed(),
            chat_collapsed_store,
            chat_expanded: false,
            request_in_front: false,
            chat_width: crate::shell::CHAT_WIDTH,
            chat_drag: None,
            chat_drawn: 0.0,
            chat_slide: None,
            panel_slide: None,
            panel_overflow_open: false,
            tools_menu_open: false,
            palette: None,
            decoder: None,
            scope_editor: None,
            match_replace: None,
            match_replace_kept,
            comparer: None,
            intruder: None,
            intruder_run: 0,
            sequencer: None,
            sequencer_run: 0,
            collaborator: None,
            strip_titlebar_armed: false,
            pending_focus: None,
            panel_drawn: 0.0,
            panel_last: None,
        }
    }

    pub fn active_id(&self) -> TabId {
        self.tabs[self.active].id
    }

    /// The page drawn in the window: the active tab's, or under the scan view the
    /// page tab of the agent it shows.
    fn shown_page(&self) -> TabId {
        if self.tabs[self.active].kind == TabKind::Scan
            && let Some(id) = self.scan_view_tab()
        {
            return id;
        }
        self.active_id()
    }

    /// Take the scan's agents once for this pump and the frames drawn after it.
    pub(super) fn refresh_scan_agents(&mut self) {
        self.scan_agents = self
            .scan
            .as_ref()
            .map(crate::scan::ScanRun::agents)
            .unwrap_or_default();
    }

    /// The page of `tab` as the GPU drew it, for a rail picture. Taking it settles the
    /// frame as [`Engine::settle`] would, and the page keeps no older one for it.
    fn thumb_of(engine: &Engine, tab: TabId) -> Option<Thumb> {
        // One: GPUI copies the surface into its own drawable every frame, so the page
        // may draw into it again as soon as the next picture is taken.
        #[cfg(target_os = "macos")]
        return engine.frame_surface_keeping(tab, 1);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (engine, tab);
            None
        }
    }

    /// Let go of the rail pictures, and give their surfaces back to the pages: the
    /// Scan tab is left. The page the view shows keeps its own.
    fn release_thumbs(&mut self) {
        let shown = self.scan_view_tab();
        for id in drop_thumbs(&mut self.scan_thumbs, |_| true) {
            if Some(id) != shown {
                self.engine.forget_shown(id);
            }
        }
    }

    /// Back on the Scan tab: every agent's page gets its rail picture again, painted
    /// since or not.
    fn want_all_thumbs(&mut self, cx: &mut Context<Self>) {
        want_every_slot(&mut self.scan_thumbs_wanted, &self.scan_slot_ids);
        self.wake_for_thumbs(cx);
    }

    /// Pump again when the rail pictures are next due: a page that painted between
    /// two due pumps and then kept still sends no event that would.
    fn wake_for_thumbs(&mut self, cx: &mut Context<Self>) {
        let Some(wait) = thumbs_wake_in(
            !self.scan_thumbs_wanted.is_empty(),
            self.thumbs_wake_due,
            self.scan_thumbs_at.elapsed(),
        ) else {
            return;
        };
        self.thumbs_wake_due = true;
        let wake = self.wake.clone();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(wait).await;
            let _ = this.update(cx, |this, _| this.thumbs_wake_due = false);
            let _ = wake.unbounded_send(());
        })
        .detach();
    }

    /// Show the agent `number` large in the scan view, from its last frame on.
    pub(crate) fn pick_scan_agent(
        &mut self,
        number: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let before = self.shown_page();
        self.scan_view_agent = Some(number);
        let shown = self.shown_page();
        drop_thumbs(&mut self.scan_thumbs, |id| id == shown);
        // The agent shown until now gets its rail picture at once, not when its page
        // paints again.
        if before != shown
            && self.scan_slot_ids.values().any(|id| *id == before)
            && let Some(frame) = Self::thumb_of(&self.engine, before)
        {
            self.scan_thumbs.retain(|(id, _)| *id != before);
            self.scan_thumbs.push((before, frame));
            self.discoveries.published(&self.engine, before);
        }
        self.update_painting();
        self.capture(window);
        cx.notify();
    }

    /// The page tab of the agent the scan view shows, while the scan has it.
    pub(crate) fn scan_view_tab(&self) -> Option<TabId> {
        let agent = crate::scan::shown_agent(&self.scan_agents, self.scan_view_agent)?;
        self.scan_agent_tab(agent.tab)
    }

    /// The page tab the scan knows as `slot`, while it is open.
    pub(crate) fn scan_agent_tab(&self, slot: usize) -> Option<TabId> {
        let ids: Vec<TabId> = self.tabs.iter().map(|tab| tab.id).collect();
        redteam::slot_tab(&ids, &self.scan_slot_ids, slot)
    }

    /// Load a captured request into the repeater panel's store and open the
    /// panel (the "↻R" / "send to repeater" action).
    pub fn load_repeater(&mut self, request_id: &str, cx: &mut Context<Self>) {
        let stored = self.stores.traffic.lock().unwrap().get(request_id).cloned();
        let source = stored.as_ref().map(|row| self.source_of(row));
        self.stores.repeater.update(cx, |store, cx| {
            store.load_from_traffic(request_id, stored.as_ref());
            // A request that is gone leaves the one that is loaded.
            if source.is_some() {
                store.set_source(source);
            }
            cx.notify();
        });
        // An expanded chat covers the bottom panel.
        if self.chat_expanded {
            self.toggle_chat_expanded(cx);
        }
        self.set_open_panel(Some("repeater"), cx);
    }

    /// The page that sent a captured request: its tab while that is open, also when it slept
    /// since, and its origin.
    pub(crate) fn source_of(&self, row: &traffic::StoredRequest) -> rever_ui_repeater::Source {
        let sender = row.tab_id.and_then(|key| self.engine.tab_ever_of(key));
        rever_ui_repeater::Source {
            tab: sender
                .filter(|id| self.tabs.iter().any(|tab| tab.id == *id))
                .map(|id| id.0),
            page: panels::page_of(row),
        }
    }

    /// The tab a targeted command names by index, or the active tab when the
    /// index is absent or out of range.
    /// A tab a tool reaches behind the shown one is woken and counts as used.
    /// Whether the running scan explores with model workers, on a public host or a
    /// local one ([`redteam::keeps_to_scan_tabs`]), or did so moments ago
    /// ([`redteam::public_guard`]).
    fn public_exploring(&self) -> bool {
        let exploring = self.scan.as_ref().is_some_and(redteam::keeps_to_scan_tabs);
        redteam::public_guard(exploring, self.public_grace_until, Instant::now())
    }

    /// Why an agent's command may not run now: while a scan explores it must act
    /// on one of the scan's tabs ([`redteam::public_refusal`]).
    fn public_refusal(&self, command: &bridge::Command) -> Option<String> {
        if !self.public_exploring() {
            return None;
        }
        let tabs: Vec<TabId> = self.tabs.iter().map(|tab| tab.id).collect();
        // A tab that is gone is at no index any scan tab has.
        let reach = command.reach(|target| self.target_index(Some(target)).unwrap_or(usize::MAX));
        redteam::public_refusal(reach, &tabs, self.active, &self.scan_tab_ids)
    }

    /// Where the tab a command names is now ([`tab_control::target_position`]).
    fn target_index(&self, target: Option<bridge::Target>) -> Option<usize> {
        tab_control::target_position(&self.tabs, self.active, target)
    }

    /// Where the tab is that sent the request an intercept rule holds under this id.
    fn held_from(&self, request: &str) -> Option<usize> {
        let key = self.held_requests.tab_of(request)?;
        let mut tabs = self.tabs.iter();
        tabs.position(|tab| self.engine.webview_u64(tab.id) == Some(key))
    }

    /// Carry out a decision on a request an intercept rule holds. False when it holds
    /// none under that id.
    fn decide_held(&self, id: &str, decision: crate::intercept::Decision) -> bool {
        let state = self
            .tool_context
            .state::<rever_tools_debug::intercept::InterceptState>();
        let traffic = &self.stores.traffic;
        let decided = self.held_requests.decide(&state, traffic, id, decision);
        if decided {
            self.traffic_changed.store(true, Ordering::Relaxed);
        }
        decided
    }

    /// Let go of the held requests that nobody decided on in time, or whose page is gone.
    fn let_go_of_held(&self) {
        for (id, decision) in self.held_requests.overdue(Instant::now()) {
            self.decide_held(&id, decision);
        }
    }

    /// The tab a command names, awake. `None` when it named a tab by number that is
    /// closed now.
    fn resolve_tab(&mut self, target: Option<bridge::Target>) -> Option<TabId> {
        let index = self.target_index(target)?;
        self.wake_tab(index);
        Some(self.tabs[index].id)
    }

    /// [`Self::resolve_tab`] for a command that names a tab; `active` as before for one
    /// that does not.
    fn named_or_active(&mut self, target: Option<bridge::Target>, active: TabId) -> Option<TabId> {
        match target {
            Some(_) => self.resolve_tab(target),
            None => Some(active),
        }
    }

    /// Open a sleeping tab's page again, and count the tab as used now. The page gets
    /// the size of the shown tab's page, so it is not laid out twice.
    fn wake_tab(&mut self, index: usize) {
        let size = self
            .tabs
            .iter()
            .find_map(|tab| self.engine.size(tab.id))
            .unwrap_or(PhysicalSize::new(800, 600));
        let tab = &mut self.tabs[index];
        tab.used = Instant::now();
        if !tab.asleep {
            return;
        }
        // An address that does not open leaves the tab asleep, to try again next time.
        if tab.wake(&mut self.engine, size) {
            // The page has a new key: a scan's tab is the scan's again before Servo sends
            // its first request, or the hook takes its writes for the user's.
            if self.scan_tab_ids.contains(&tab.id) {
                self.engine.enrol_scan_tab(tab.id, None);
            }
            // A held tab's new page is marked from its first request.
            self.sync_held_tabs();
        }
    }

    /// Put the page of the tab at `index` into the user's history, if it belongs there and
    /// is not in it yet.
    fn list_visit(&mut self, index: usize, title: &str, cx: &mut Context<Self>) {
        let tab = &mut self.tabs[index];
        if !tab.takes_visit() {
            return;
        }
        let entry = NewHistoryEntry {
            tab_id: history_tab_id(tab.id),
            url: tab.url.clone(),
            title: title.to_owned(),
        };
        self.stores.history.update(cx, |history, cx| {
            history.push(entry);
            cx.notify();
        });
    }

    /// Close the pages of the tabs nobody used for a while; the tabs stay in the strip.
    fn sleep_left_alone(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let working = self.agent_busy || self.scan.is_some();
        let after = tab_sleep_after();
        let active = self.active;
        for (index, tab) in self.tabs.iter_mut().enumerate() {
            let held = held_by_user(tab);
            let idle = tab.used.elapsed();
            let ready = |typed| {
                let (shown, asleep) = (index == active, tab.dormant());
                sleeps(shown, asleep, idle, working, after, held, typed)
            };
            if !ready(self.engine.typed(tab.id)) {
                // Only typed text keeps it awake: is it still there?
                if ready(false) {
                    self.engine.ask_for_text(tab.id);
                }
                continue;
            }
            tab.sleep(&mut self.engine);
            // Its last picture goes too: a page's worth of pixels per tab.
            if let Some(frame) = tab.frame.take() {
                frame.release(window);
            }
            cx.notify();
        }
    }

    /// What goes to sleep now: the tabs nobody used for a while, and one more past the
    /// memory budget.
    fn sleep_idle_tabs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.sleep_left_alone(window, cx);
        let budget = memory_budget(std::env::var("REVER_MEMORY_BUDGET_MB").ok().as_deref());
        let footprint = crate::memory::footprint().unwrap_or(0);
        let was_over = std::mem::replace(&mut self.over_budget, footprint > budget);
        if self.over_budget {
            self.engine.drop_kept_documents();
            // That may be enough: a tab is only chosen when the next pass is over too.
            if !was_over {
                return;
            }
        }
        let states = self.tab_states();
        let asked = if self.over_budget {
            self.ask_all_for_text(&states)
        } else {
            Vec::new()
        };
        if let Some(index) = over_budget_victim(&states, footprint, budget)
            && !asked.contains(&index)
        {
            self.sleep_for_memory(index, window);
            cx.notify();
        }
    }

    /// Memory is short: ask the tabs that may go for it whether their typed text is still
    /// there. Gives those that were asked now, whose answers are waited for.
    fn ask_all_for_text(&self, states: &[TabState]) -> Vec<usize> {
        let tabs = self.tabs.iter().zip(states).enumerate();
        tabs.filter(|(_, (tab, state))| {
            state.typed
                && state.may_sleep()
                && state.idle >= OVER_BUDGET_MIN_IDLE
                && self.engine.ask_for_text(tab.id)
        })
        .map(|(index, _)| index)
        .collect()
    }

    /// Close the page of the tab at `index`; the tab stays and loads it again when used.
    fn sleep_for_memory(&mut self, index: usize, window: &mut Window) {
        let tab = &mut self.tabs[index];
        tab.sleep(&mut self.engine);
        if let Some(frame) = tab.frame.take() {
            frame.release(window);
        }
    }

    /// Whether the user hears how a download in this tab ended.
    fn hears_of_downloads(&self, tab: TabId) -> bool {
        let tab = self.tabs.iter().find(|open| open.id == tab);
        tab.is_none_or(tells_of_downloads)
    }

    /// Whoever acted in the tab of `download` when its request went out started it:
    /// `wait_for_download` gives it to nobody else, and to nobody before this.
    fn note_who_started(&self, download: &DownloadRecord) {
        let tab = download.tab.and_then(|key| self.engine.tab_of(key));
        let open = self.tabs.iter().find(|open| Some(open.id) == tab);
        self.tool_context.state::<DownloadState>().started_by(
            download.id,
            open.and_then(|tab| tab.actors.at(download.sent_at)),
        );
    }

    /// Record the downloads that broke off, and tell the user.
    fn broken_downloads(&mut self, files: Vec<arriving::File>, cx: &mut Context<Self>) {
        for mut file in files {
            let tab = file.incoming().tab.and_then(|key| self.engine.tab_of(key));
            file.user_held |= tab.is_some_and(|tab| self.user_holds(tab));
            let downloads = self.tool_context.state::<DownloadState>();
            let record = downloads.broke_off(&file.incoming(), file.size, now_ms());
            self.note_who_started(&record);
            if file.told.unwrap_or(true) {
                self.page_toast.update(cx, |toast, cx| {
                    toast.page_event(download_notice(record), cx)
                });
            }
        }
    }

    /// macOS reported memory pressure: give back what is not on screen. Servo's caches
    /// and the oldest captured response bodies go (each row keeps its metadata and says
    /// its body was released); under critical pressure the tabs nobody has looked at or
    /// driven for a minute also go to sleep, as they do past the memory budget.
    fn relieve_memory(&mut self, pressure: Pressure, window: &mut Window, cx: &mut Context<Self>) {
        let before = crate::memory::footprint().unwrap_or(0);
        self.engine.release_caches();
        let bodies = self.stores.traffic.lock().unwrap().release_bodies();
        if bodies > 0 {
            self.traffic_changed.store(true, Ordering::Relaxed);
        }
        let mut slept = 0;
        if pressure == Pressure::Critical {
            let states = self.tab_states();
            let asked = self.ask_all_for_text(&states);
            slept = self.sleep_under_pressure(states, &asked, false, window);
            if !asked.is_empty() {
                // The tabs whose text turns out to be gone follow in a moment, or one that
                // still has some when there is no other.
                cx.spawn_in(window, async move |this, cx| {
                    cx.background_executor().timer(TEXT_ANSWER).await;
                    let _ = this.update_in(cx, |this, window, cx| {
                        let states = this.tab_states();
                        this.sleep_under_pressure(states, &[], slept > 0, window);
                        cx.notify();
                    });
                })
                .detach();
            }
        }
        // No malloc_zone_pressure_relief here: under high pressure on macOS 26 the
        // page traffic it adds may meet the kernel bug that zeroes reused pages.
        eprintln!(
            "[memory] {pressure:?} pressure at {}: released {bodies} captured bodies and put {slept} tabs to sleep",
            crate::memory::megabytes(before)
        );
        cx.notify();
    }

    /// Put the tabs critical pressure takes to sleep, and say how many.
    fn sleep_under_pressure(
        &mut self,
        states: Vec<TabState>,
        asked: &[usize],
        went: bool,
        window: &mut Window,
    ) -> usize {
        let victims = critical_victims(states, asked, went);
        for index in &victims {
            self.sleep_for_memory(*index, window);
        }
        victims.len()
    }

    /// The tab's last frame as PNG bytes.
    fn png_of(&self, tab: TabId) -> Result<Vec<u8>, String> {
        let image = self
            .engine
            .frame(tab)
            .ok_or_else(|| "the page has not been painted yet".to_owned())?;
        let mut bytes = Vec::new();
        image
            .write_to(
                &mut std::io::Cursor::new(&mut bytes),
                image::ImageFormat::Png,
            )
            .map_err(|error| error.to_string())?;
        Ok(bytes)
    }

    /// What the paint and sleep decisions need of every tab.
    fn tab_states(&self) -> Vec<TabState> {
        // Under the scan view the page shown is its agent's.
        let shown = self.shown_page();
        self.tabs
            .iter()
            .map(|tab| TabState {
                shown: tab.id == shown,
                asleep: tab.dormant(),
                agent: self.agent_on(tab),
                idle: tab.used.elapsed(),
                typed: self.engine.typed(tab.id),
                held: held_by_user(tab),
            })
            .collect()
    }

    /// Wake the engine shortly after a wheel event: a page that has not answered it by
    /// then is scrolled anyway (the servo-paint patch), and nothing else may wake it.
    pub(crate) fn wake_after_wheel(&mut self, cx: &mut Context<Self>) {
        if self.wheel_wake_due {
            return;
        }
        self.wheel_wake_due = true;
        let wake = self.wake.clone();
        cx.spawn(async move |this, cx| {
            // Just past the patch's 33ms wait.
            cx.background_executor()
                .timer(Duration::from_millis(40))
                .await;
            let _ = this.update(cx, |this, _| this.wheel_wake_due = false);
            let _ = wake.unbounded_send(());
        })
        .detach();
    }

    /// Paint only the tabs someone is looking at or driving, and a tab whose input
    /// waits for a frame; slow the animations of those nobody works in.
    fn update_painting(&self) {
        for (tab, state) in self.tabs.iter().zip(self.tab_states()) {
            if !state.asleep {
                let waited = self
                    .waiting_inputs
                    .iter()
                    .any(|waiting| waiting.0 == tab.id);
                self.engine
                    .set_painting(tab.id, paints(&state, self.window_hidden) || waited);
                self.engine
                    .set_slow_frames(tab.id, slows(&state, self.window_focused, waited));
            }
        }
    }

    /// A tab is hovered: measure what the pages hold, at most once in two seconds.
    pub(crate) fn measure_page_memory(&mut self) {
        let fresh = Duration::from_secs(2);
        if self.page_memory_asked.is_none_or(|at| at.elapsed() > fresh) {
            self.page_memory_asked = Some(Instant::now());
            self.engine.measure_memory();
        }
    }

    fn pump(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh_scan_agents();
        let active = self.shown_page();
        // The view takes the shown agent's frames and the page soon draws into older
        // ones again: a card picture from before would show a page half drawn.
        drop_thumbs(&mut self.scan_thumbs, |id| id == active);
        let mut frame_ready = false;
        let mut console_changed = false;
        let mut opened = None;
        let mut tabs_changed = false;
        // Tabs behind the active one that built a frame.
        let mut behind = Vec::new();
        let mut closed = Vec::new();
        // A turn or scan that ends in this pump still needs its last redraw.
        let was_busy = self.agent_busy || self.scan.is_some();
        let mut any_event = false;
        let mut no_text = false;
        let track_frames =
            !self.scan_slot_ids.is_empty() && self.tabs.iter().any(|tab| tab.kind == TabKind::Scan);
        for event in self.engine.pump() {
            any_event = true;
            if let EngineEvent::LoadStarted(id) | EngineEvent::Url(id, _) = &event
                && self.scan_slot_ids.values().any(|tab| tab == id)
            {
                self.discoveries.frames.remove(&id.0);
                rever_tools_browser::action_marks::page_changed(
                    &self.tool_context,
                    redteam::slot_of(*id),
                );
            }
            if track_frames
                && let EngineEvent::FrameReady(id) = &event
                && self.scan_slot_ids.values().any(|tab| tab == id)
            {
                self.discoveries
                    .frames
                    .insert(id.0, discoveries::EvidenceFrame::Ready);
            }
            match event {
                EngineEvent::LoadStarted(_) => {}
                EngineEvent::NoText => no_text = true,
                EngineEvent::FrameReady(tab) if tab == active => frame_ready = true,
                EngineEvent::FrameReady(tab) => {
                    // Once a pump however many frames it built.
                    if !behind.contains(&tab) {
                        behind.push(tab);
                    }
                }
                EngineEvent::Closed(id) => closed.push(id),
                // Any event redraws the page below, and the redraw reads the cursor. A
                // box that only sets `cursor` paints no frame when the pointer enters it.
                EngineEvent::Cursor => {}
                EngineEvent::Opened { id, opener } => {
                    // A window an explore worker's click opened closes with the scan.
                    // One the user opens from a tab of theirs is never the scan's.
                    self.agents.refresh();
                    let from = self.tabs.iter().position(|tab| tab.id == opener);
                    let opener = from.map(|from| &self.tabs[from]);
                    let (space, shown) = popup_place(opener.map(|tab| tab.space), self.space);
                    if space == SCAN_SPACE {
                        self.scan_tab_ids.push(id);
                        if let (Some(scan), Some(key)) = (&self.scan, self.engine.webview_u64(id)) {
                            scan.capture.lock().unwrap().tabs.insert(key);
                        }
                    }
                    let control = tab_control::popup_control(
                        opener.map(|tab| &tab.control),
                        space == SCAN_SPACE,
                        &|agent| {
                            tab_control::open_refusal(
                                Some(agent),
                                &self.tabs,
                                space == SCAN_SPACE,
                                &self.agents,
                            )
                            .is_some()
                        },
                        now_ms(),
                    );
                    let Some(control) = control else {
                        // Over the budget: the window closes before anyone sees it.
                        self.engine.close(id);
                        if let Some(agent) = opener.and_then(|tab| tab.control.agent) {
                            *self.agent_popups_closed.entry(agent).or_default() += 1;
                        }
                        continue;
                    };
                    if let Some(from) =
                        from.filter(|_| space == SCAN_SPACE && control.opened_by == TabOwner::Agent)
                    {
                        // The worker may act in it, as in the tab it came from.
                        self.tool_context
                            .state::<rever_tools_browser::explore_share::ExploreShare>()
                            .add_window(
                                self.tabs.len(),
                                redteam::slot_of(id),
                                redteam::slot_of(self.tabs[from].id),
                            );
                    }
                    let mut tab = Tab::new(id, space, String::new(), "".into());
                    tab.control = control;
                    if let Some(from) = from {
                        tab.comes_from(&self.tabs[from]);
                    }
                    self.tabs.push(tab);
                    self.sync_held_tabs();
                    if shown {
                        opened = Some(id);
                    }
                }
                EngineEvent::Title(tab, title) => {
                    let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab) else {
                        continue;
                    };
                    // As onTitle in WebviewTab.tsx: an empty title is not a title for the history.
                    if !title.is_empty() {
                        let (tab_id, url) = (history_tab_id(tab.id), tab.url.clone());
                        self.stores.history.update(cx, |history, cx| {
                            history.update_title(&tab_id, &url, &title);
                            cx.notify();
                        });
                    }
                    tab.title = title.into();
                    tabs_changed = true;
                }
                EngineEvent::Favicon(tab, icon) => {
                    let Some(index) = self.tabs.iter().position(|t| t.id == tab) else {
                        continue;
                    };
                    let Some(mut icon) = icon else {
                        self.drop_stale_icon(index, window);
                        continue;
                    };
                    let tab = &mut self.tabs[index];
                    // Kept on disk too: the bookmark bar and the history show it from there.
                    if let Some(host) = rever_ui_history::history_panel::favicon_host(&tab.url) {
                        rever_ui_history::history_panel::save_favicon(&host, |file| {
                            icon.save(file)
                        });
                        self.views.bookmark_bar.update(cx, |_, cx| cx.notify());
                    }
                    // GPUI paints BGRA.
                    for pixel in icon.as_chunks_mut::<4>().0 {
                        pixel.swap(0, 2);
                    }
                    let icon = Arc::new(RenderImage::new(vec![Frame::new(icon)]));
                    tab.favicon_from.clone_from(&tab.url);
                    if let Some(old) = tab.favicon.replace(icon) {
                        let _ = window.drop_image(old);
                    }
                }
                EngineEvent::Url(tab, url) => {
                    let Some(index) = self.tabs.iter().position(|t| t.id == tab) else {
                        continue;
                    };
                    // The page went elsewhere: the caret its preedit was drawn at is gone.
                    if tab == active {
                        self.preedit.hide();
                    }
                    let address = &self.views.address;
                    let focused = address.focus_handle(cx).is_focused(window);
                    let was = &self.tabs[index].url;
                    if tab == active
                        && let Some(text) = self.address_bar.page_at(was, &url, focused)
                        && address.read(cx).text() != text
                    {
                        address.update(cx, |input, cx| {
                            input.set_text(text, cx);
                            if focused {
                                // What is typed next replaces the address, as after Cmd+L.
                                input.select_text(cx);
                            }
                        });
                    }
                    if self.arriving.brings(self.engine.webview_u64(tab), &url) {
                        self.tabs[index].shows_file(url);
                    } else {
                        self.tabs[index].shows(url);
                    }
                    self.drop_stale_icon(index, window);
                    tabs_changed = true;
                    // Its title follows.
                    self.list_visit(index, "", cx);
                    self.sync_scan_target(index, cx);
                }
                EngineEvent::Memory(report) => {
                    self.page_memory = report;
                    cx.notify();
                }
                EngineEvent::Notification { title, body } => {
                    crate::page_settings::show_notification(&title, &body);
                }
                EngineEvent::Console { level, message } => {
                    self.stores
                        .traffic
                        .lock()
                        .unwrap()
                        .append_console(ConsoleEntry {
                            ts: now_ms(),
                            kind: console_kind(&level).to_owned(),
                            text: message,
                            ..ConsoleEntry::default()
                        });
                    console_changed = true;
                }
            }
        }
        // At once: a page that changes its address all the time would be asked at each look,
        // and its answer be an old one at the next.
        if no_text {
            self.sleep_left_alone(window, cx);
        }
        let told = |tab| self.hears_of_downloads(tab);
        let broken = self.arriving.settle(&self.engine, told);
        self.broken_downloads(broken, cx);
        for tab in self.tabs.iter_mut().filter(|tab| !tab.dormant()) {
            tabs_changed |= tab.finds_file(&self.engine);
        }
        if frame_ready {
            self.capture(window);
        }
        // Screenshots that waited for a tab to paint again.
        for (tab, answer, asked) in std::mem::take(&mut self.waiting_shots) {
            let new_frame = behind.contains(&tab) || (tab == active && frame_ready);
            if shot_ready(new_frame, asked.elapsed()) {
                let _ = answer.send(self.png_of(tab));
            } else {
                self.waiting_shots.push((tab, answer, asked));
            }
        }
        // Input that waited for its tab to paint, in the order it came.
        for (tab, events, answer, asked) in std::mem::take(&mut self.waiting_inputs) {
            if !self.tabs.iter().any(|open| open.id == tab) {
                let _ = answer.send(Err(bridge::TAB_GONE.to_owned()));
            } else if shot_ready(self.engine.hit_testable(tab), asked.elapsed()) {
                if !self.engine.hit_testable(tab) {
                    self.engine.input_waited_out(tab);
                }
                self.engine.tool_input(tab, events);
                let _ = answer.send(Ok(()));
            } else {
                self.waiting_inputs.push((tab, events, answer, asked));
            }
        }
        let painted = frame_ready || !behind.is_empty();
        // The rail's pictures follow the agents' pages, twice a second at most. Only
        // while the Scan tab is shown: on leaving it they are let go.
        let scan_shown = self.tabs[self.active].kind == TabKind::Scan;
        let slots: Vec<TabId> = self.scan_slot_ids.values().copied().collect();
        keep_wanted(&mut self.scan_thumbs_wanted, scan_shown, active, &slots);
        let take = thumbs_to_take(
            &mut self.scan_thumbs_wanted,
            behind
                .iter()
                .copied()
                .filter(|tab| scan_shown && slots.contains(tab)),
            scan_shown && thumbs_due(self.scan_thumbs_at, Instant::now()),
        );
        if !take.is_empty() {
            self.scan_thumbs_at = Instant::now();
        }
        for &tab in behind
            .iter()
            .filter(|tab| !take.iter().any(|(id, _)| id == *tab))
        {
            self.engine.settle(tab);
        }
        let engine = &self.engine;
        let thumbs_taken = take_thumbs(
            take,
            &mut self.scan_thumbs,
            &mut self.scan_thumbs_wanted,
            |tab| {
                let frame = Self::thumb_of(engine, tab)?;
                self.discoveries.published(engine, tab);
                Some(frame)
            },
            |tab| engine.painting(tab),
        );
        self.wake_for_thumbs(cx);
        // The grid view's pictures follow their pages, twice a second at most.
        if self.spaces_open && painted && self.space_shots_at.elapsed() > Duration::from_millis(500)
        {
            self.capture_spaces(window);
        }
        if tabs_changed {
            self.note_session();
        }
        // The debugger tools connect to Servo's debugging server once it is up.
        if self.debug_endpoint.lock().unwrap().is_none() {
            *self.debug_endpoint.lock().unwrap() = self.engine.devtools();
            if std::env::var_os("REVER_DEVTOOLS_DEBUG").is_some() {
                eprintln!("[devtools] {:?}", self.engine.devtools());
            }
        }
        // A tab that woke has a new engine id. Last, so the console lines of this
        // pump were stored while the switch was still on.
        self.sync_held_tabs_after_pump();
        // The user took over an agent's tab: from now on its page is one of theirs.
        for index in 0..self.tabs.len() {
            let title = self.tabs[index].title.clone();
            self.list_visit(index, &title, cx);
        }
        self.let_go_of_held();
        for (tab, control) in self.engine.take_controls() {
            self.answer_control(tab, control, window, cx);
        }
        for id in closed {
            // The last tab stays: `close_tab` never closes it.
            if let Some(index) = self.tabs.iter().position(|tab| tab.id == id) {
                if keeps_place(&self.tabs[index], &self.scan_slot_ids) {
                    self.engine.close(id);
                    self.tabs[index].control = tab_control::TabControl::default();
                    continue;
                }
                self.close_tab(index, window, cx);
                self.hold_find_keys(window, cx);
            }
        }
        // As a browser does for a link that opens a window: show the new tab.
        if let Some(index) = opened.and_then(|id| self.tabs.iter().position(|tab| tab.id == id)) {
            self.select_tab(index, window, cx);
            self.hold_find_keys(window, cx);
        }
        for result in self.eval_results.take() {
            let reply = result.and_then(|value| panels::eval_reply(&value));
            self.views
                .console
                .update(cx, |console, cx| console.finish_eval(reply, cx));
        }
        if console_changed {
            self.views.console.update(cx, |panel, cx| panel.refresh(cx));
            self.views
                .exceptions
                .update(cx, |panel, cx| panel.refresh(cx));
        }
        let traffic_changed = self.traffic_changed.swap(false, Ordering::Relaxed);
        if traffic_changed {
            // The CLI editor lists the captured requests.
            self.views.workflows.update(cx, |_, cx| cx.notify());
            self.views.traffic.update(cx, |panel, cx| panel.refresh(cx));
            self.views
                .websocket
                .update(cx, |panel, cx| panel.refresh(cx));
            self.views.apimap.update(cx, |panel, cx| panel.refresh(cx));
            self.views.wasm.update(cx, |panel, cx| panel.refresh(cx));
            // The Client shelf collects while its tab is closed too. On the Client tab
            // the page in front is the one that was used last.
            let page_url = front_web_tab(&self.tabs, self.active)
                .map_or(String::new(), |index| self.tabs[index].url.clone());
            self.views
                .client
                .update(cx, |panel, cx| panel.refresh(&page_url, cx));
        }
        // The agent's macro tools write the workflows file from the control server's
        // thread: the panel reads it again when the file has changed.
        let modified = std::fs::metadata(panels::workflows_file())
            .and_then(|file| file.modified())
            .ok();
        if modified != self.workflows_modified {
            self.workflows_modified = modified;
            self.views.workflows_store.update(cx, |store, cx| {
                store.reload();
                cx.notify();
            });
        }
        if self.client_tab_due {
            self.client_tab_due = false;
            self.show_client_tab(window, cx);
            // As below: a notify from here does not by itself schedule a frame.
            window.refresh();
        }
        if let Some(index) = due_tab(&mut self.menu_tab_due, &self.tabs) {
            self.select_tab(index, window, cx);
            self.hold_find_keys(window, cx);
            // As above.
            window.refresh();
        }
        if let Some(kind) = self.scan_view_due.take() {
            self.show_scan_tab(kind, window, cx);
            // As above: a notify from here does not by itself schedule a frame.
            window.refresh();
        }
        self.pump_agent(cx);
        self.pump_scan(cx);
        let done = done_tabs_to_close(&self.tabs, std::mem::take(&mut self.scan_tabs_done));
        if !done.is_empty() {
            // The scan view finds the frame to let go by the slot, so the slots go last.
            self.drop_scan_tabs(&done, window, cx);
            self.scan_slot_ids.retain(|_, id| !done.contains(id));
        }
        if self.close_scan_tabs {
            self.close_scan_tabs = false;
            // By id only: a tab of the user's at a scan page's URL stays open.
            self.scan_tabs.clear();
            let ids = scan_end_ids(&self.tabs, std::mem::take(&mut self.scan_tab_ids));
            self.drop_scan_tabs(&ids, window, cx);
            // A late tab of the last scan closes here too, while the next one runs.
            if !self.redteam_running {
                self.release_scan_fence();
            }
        }
        let commanded = self.run_tool_commands(window, cx);
        self.update_painting();
        // A scan that ended stays in `scan`, for its report.
        let working = self.agent_busy || self.redteam_running;
        self.stores.write_soon(working, cx);
        // Redrawing every view costs a frame of main-thread time: only when something
        // could have changed what they show.
        if any_event
            || traffic_changed
            || commanded
            || was_busy
            || self.agent_busy
            || self.scan.is_some()
            || !self.waiting_shots.is_empty()
            || !self.waiting_inputs.is_empty()
            || thumbs_taken
        {
            cx.notify();
        }
    }

    /// Paint the active tab and keep the result for the next render.
    fn capture(&mut self, window: &mut Window) {
        // The GPU's picture as it is. A self-check run compares pixels, so it reads them.
        #[cfg(target_os = "macos")]
        if self.self_check.is_none() {
            if let Some(surface) = self.engine.frame_surface(self.shown_page()) {
                self.frames += 1;
                self.show_frame(PageFrame::Surface(surface), window);
            }
            return;
        }
        let Some(image) = self.engine.frame_bgra(self.shown_page()) else {
            return;
        };
        if self.self_check.is_some() {
            let mut rgba = image.clone();
            for pixel in rgba.as_chunks_mut::<4>().0 {
                pixel.swap(0, 2);
            }
            self.last_rgba = Some(rgba);
        }
        self.frames += 1;
        let frame = Arc::new(RenderImage::new(vec![Frame::new(image)]));
        self.show_frame(PageFrame::Image(frame), window);
    }

    fn show_frame(&mut self, frame: PageFrame, window: &mut Window) {
        let source = self.shown_page();
        self.discoveries.published(&self.engine, source);
        self.tabs[self.active].frame_source = Some(source);
        if let Some(old) = self.tabs[self.active].frame.replace(frame) {
            old.release(window);
        }
    }

    /// Make the active page as large as the area the interface gave it.
    pub fn fit_page(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // A --self-check run can pin the page to a fixed CSS viewport at scale 1 via
        // REVER_SELFCHECK_VIEWPORT="WIDTHxHEIGHT", so a capture matches another browser's
        // screenshot regardless of this window's size or the screen's scale factor.
        if let Some(size) = self.self_check.as_ref().and_then(|_| fixed_viewport()) {
            self.engine.set_scale(1.0);
            if self.engine.size(self.active_id()) != Some(size) {
                self.engine.resize(self.active_id(), size);
                self.pump(window, cx);
            }
            return;
        }
        let bounds = page_area(self.page_bounds.get(), self.mobile);
        let scale = window.scale_factor();
        // Keep Servo's device-pixel ratio and the surface size in step with the screen
        // the window is on, so moving between a 1x and a 2x screen re-lays-out instead
        // of leaving the page shrunk and clicks offset.
        self.engine.set_scale(scale);
        let device = |length: Pixels| (f32::from(length) * scale).round().max(1.0) as u32;
        let size = PhysicalSize::new(device(bounds.size.width), device(bounds.size.height));
        if self.engine.size(self.active_id()) != Some(size) {
            self.engine.resize(self.active_id(), size);
            self.pump(window, cx);
        }
    }

    /// The user's Back, Forward or Reload (`step`) for the tab in front.
    pub(crate) fn step_page(&mut self, step: fn(&Engine, TabId), window: &Window, cx: &App) {
        let focused = self.views.address.focus_handle(cx).is_focused(window);
        self.address_bar.page_sent(focused);
        self.engine.user_acts(self.active_id());
        self.tabs[self.active].user_did = Some(Instant::now());
        step(&self.engine, self.active_id());
    }

    pub fn navigate(&mut self, input: &str, cx: &mut Context<Self>) {
        let Ok(url) = Url::parse(&normalize_address(input)) else {
            return;
        };
        if self.tabs[self.active].kind == TabKind::Web {
            self.engine.user_acts(self.active_id());
            // The page on the screen goes: what is listed next is the one asked for.
            let tab = &mut self.tabs[self.active];
            (tab.asked, tab.unlisted) = (true, false);
            tab.user_did = Some(Instant::now());
            self.engine.load(self.active_id(), url);
        } else if self.tabs[self.active].kind.is_scan() {
            // The scan view stays: the address opens in a tab of its own.
            self.open_tab_from_menu(url.as_str(), cx);
        } else {
            // An address typed on the Client tab turns that tab into the page.
            self.tabs[self.active].become_page(&url);
            Self::show_find_of(&self.find, &self.tabs[self.active], cx);
            self.follow_scan_target(cx);
            self.wake_tab(self.active);
            // The page was not drawn under the Client tab: its area is measured again.
            self.page_bounds.set(Bounds::default());
            self.update_painting();
            self.save_session();
        }
        cx.notify();
    }

    /// Fill the current space with sample tabs so `--ui-shot` can capture the
    /// shrink-to-fit strip. The tabs carry no engine page (none is loaded in a
    /// shot); only their titles and favicons are drawn.
    fn add_ui_shot_tabs(&mut self) {
        let titles = [
            "example.com",
            "Hacker News",
            "GitHub: rever-browser pull requests",
            "docs.rs — gpui",
            "Servo",
            "Rust Playground",
            "api.example.com/v1/login",
            "Stack Overflow — flexbox shrink",
            "crates.io",
        ];
        for (offset, title) in titles.iter().enumerate() {
            self.tabs.push(Tab::new(
                TabId(9000 + offset as u32),
                self.space,
                String::new(),
                (*title).into(),
            ));
        }
    }

    /// A panel or a menu asked for this page: show it in the address bar and load it in
    /// the active tab, as the navigation request effect in App.tsx does.
    pub fn open_url(&mut self, url: &str, cx: &mut Context<Self>) {
        self.address_bar.sent();
        self.views
            .address
            .update(cx, |input, cx| input.set_text(address_text(url), cx));
        self.navigate(url, cx);
    }

    pub fn new_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Ok(url) = Url::parse(NEW_TAB_URL)
            && self.open_tab(url, window, cx)
        {
            // A blank page takes no text, so typing starts in the address bar.
            window.focus(&self.views.address.focus_handle(cx), cx);
        }
    }

    /// Open `url` in a new tab and show it. False when the engine opened none.
    pub fn open_tab(&mut self, url: Url, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let size = self
            .engine
            .size(self.active_id())
            .unwrap_or(PhysicalSize::new(800, 600));
        let address = url.to_string();
        let Ok(id) = self.engine.open(url, size) else {
            return false;
        };
        self.tabs.push(Tab::new(id, self.space, address, "".into()));
        self.select_tab(self.tabs.len() - 1, window, cx);
        true
    }

    /// Open `url` in a new tab behind the shown one, as a wheel-button click on a link does.
    pub fn open_background_tab(&mut self, url: Url, cx: &mut Context<Self>) {
        let size = self
            .engine
            .size(self.active_id())
            .unwrap_or(PhysicalSize::new(800, 600));
        let address = url.to_string();
        let Ok(id) = self.engine.open(url, size) else {
            return;
        };
        self.tabs.push(Tab::new(id, self.space, address, "".into()));
        self.save_session();
        cx.notify();
    }

    pub fn select_tab(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(index) = shown_tab_for(&self.tabs, index) else {
            return;
        };
        // The tab being left is idle from now on. When it was just closed there is
        // none: `active` still names its place, which may be past the end.
        let leaving_scan = self
            .tabs
            .get(self.active)
            .is_some_and(|left| left.kind == TabKind::Scan);
        // A full-width chat would hide setup, including a pending confirmation.
        if self.tabs[index].kind.is_scan() {
            self.chat_expanded = false;
        }
        let to_scan = self.tabs[index].kind == TabKind::Scan;
        if to_scan && !leaving_scan {
            self.want_all_thumbs(cx);
        }
        if leaving_scan && !to_scan {
            self.release_thumbs();
            if self.chat_fold.leave(self.chat_collapsed, false) {
                self.set_chat_folded(false);
            }
        }
        // The scan view takes the chat panel's width while the scan runs.
        if to_scan && self.redteam_running && self.chat_fold.enter(self.chat_collapsed) {
            self.set_chat_folded(true);
        }
        if let Some(left) = self.tabs.get_mut(self.active) {
            left.used = Instant::now();
            // Its picture holds a surface of the page. The tab is painted again when
            // it is picked, before the window draws it.
            if let Some(frame) = left.frame.take() {
                frame.release(window);
            }
        }
        self.scan_banner_started = None;
        if self.composing_in != self.tabs[index].id {
            self.finish_composing(cx);
        }
        self.active = index;
        self.follow_scan_target(cx);
        // The preedit drawn over the tab being left belongs to that page.
        self.preedit.hide();
        // The tab's space becomes the one shown, and remembers this tab.
        let (space, shown) = (self.tabs[index].space, self.tabs[index].id);
        self.space = space;
        if let Some(entry) = self.spaces.iter_mut().find(|entry| entry.id == space) {
            entry.shown = Some(shown);
        }
        self.wake_tab(index);
        Self::show_find_of(&self.find, &self.tabs[index], cx);
        focus_internal_tab(
            self.tabs[index].kind,
            &self.root_focus,
            &self.scan_ask_focus,
            self.visible_scan_ask(),
            window,
            cx,
        );
        let held = self.views.address.read(cx).text().to_owned();
        if let Some(text) = self.address_bar.show(&mut self.tabs, index, &held)
            && text != held
        {
            self.views
                .address
                .update(cx, |input, cx| input.set_text(text, cx));
        }
        self.fit_page(window, cx);
        // The tab paints again now, not at the next network event.
        self.update_painting();
        let _ = self.wake.unbounded_send(());
        self.capture(window);
        self.save_session();
        cx.notify();
    }

    /// Remember the open tabs for the next start. The user opened, closed or chose one, so
    /// they are written now.
    fn save_session(&mut self) {
        self.note_session();
        // What failed is written at the next call.
        if let Err(error) = self.stores.storage.write_waiting() {
            eprintln!("rever: the open tabs were not saved: {error}");
        }
    }

    /// [`save_session`](Self::save_session) for a page that changed its title or its address,
    /// as one can do every second: [`Stores::write_soon`] writes them.
    fn note_session(&mut self) {
        let storage = self.stores.storage.as_ref();
        storage.set_later(TABS_KEY, &session_json(&self.tabs, self.active));
        // The spaces, for the same tabs: the ones the line above saved have an address.
        let spaces = spaces_json(&self.tabs, &self.spaces, self.space);
        storage.set_later(space_rules::STORE_KEY, &spaces);
    }

    pub fn close_tab(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        // Never close the last tab, as in the tabs store.
        if self.tabs.len() == 1 || index >= self.tabs.len() {
            return;
        }
        // A scan's page tab is in no space the user sees: it goes without a neighbour.
        if self.tabs[index].space == SCAN_SPACE {
            let id = self.tabs[index].id;
            return self.drop_scan_tabs(&[id], window, cx);
        }
        let Some(neighbour) = space_rules::neighbour_after_close(&self.tab_spaces(), index) else {
            // The only tab of its space: the space closes with it.
            return self.close_space(self.tabs[index].space, window, cx);
        };
        self.drop_tab(index, window, cx);
        // Positions after `index` moved down by one.
        let place = |tab: usize| if tab > index { tab - 1 } else { tab };
        if index != self.active {
            // The shown tab stays as it is: an agent closes its tabs while the user works.
            // Selecting it again would hide the character they are composing, and with a
            // view of the app in front take the focus from the chat or the address bar.
            self.active = place(self.active);
            self.save_session();
            cx.notify();
            return;
        }
        // Closing the shown tab shows its neighbour in the space.
        self.select_tab(place(neighbour), window, cx);
    }

    /// Close the scan's page tabs `ids` and keep the shown tab shown. Not through
    /// `close_tab`: the scan space is in no space list, so closing its last tab would
    /// try to close a space the user does not have.
    fn drop_scan_tabs(&mut self, ids: &[TabId], window: &mut Window, cx: &mut Context<Self>) {
        let shown = self.tabs.get(self.active).map(|tab| tab.id);
        // The scan view lets go of the frame of the agent page that is closing.
        if ids.contains(&self.shown_page())
            && let Some(view) = self.tabs.iter_mut().find(|tab| tab.kind == TabKind::Scan)
            && let Some(frame) = view.frame.take()
        {
            frame.release(window);
        }
        for index in scan_tabs_to_drop(&self.tabs, ids) {
            self.drop_tab(index, window, cx);
        }
        match self.tabs.iter().position(|tab| Some(tab.id) == shown) {
            Some(index) => self.active = index,
            None => {
                let index = front_web_tab(&self.tabs, 0).unwrap_or(0);
                self.select_tab(index, window, cx);
                self.hold_find_keys(window, cx);
            }
        }
        cx.notify();
    }

    /// Drop the icon of a site the tab at `index` has left. Asked at each end of the
    /// change: the page's address and its missing icon come in either order.
    fn drop_stale_icon(&mut self, index: usize, window: &mut Window) {
        let tab = &mut self.tabs[index];
        if tab.icon_is_stale(self.engine.has_icon(tab.id))
            && let Some(icon) = tab.favicon.take()
        {
            let _ = window.drop_image(icon);
        }
    }

    /// Take the tab at `index` out of the list and end its page.
    fn drop_tab(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        // An agent waiting for this tab learns it closed; its approval is denied.
        self.handoffs.closed(self.tabs[index].id);
        let mut tab = take_tab(
            &mut self.tabs,
            index,
            &self
                .tool_context
                .state::<rever_tools_browser::explore_share::ExploreShare>(),
            &mut self.discoveries,
            &self.scan_feed,
            &self.feed_start,
            |image| {
                let _ = window.drop_image(image);
            },
        );
        if tab.kind.is_scan() {
            // Start can be followed by Close before the pump shows the watch page.
            if self.scan_view_due.take() == Some(TabKind::Scan) {
                tab.kind = TabKind::Scan;
            }
            self.clear_scan_setup(cx);
        }
        rever_tools_browser::gestures::tab_closed(&self.tool_context, redteam::slot_of(tab.id));
        drop_thumbs(&mut self.scan_thumbs, |id| id == tab.id);
        // Closing the Scan tab leaves its view: a panel it folded opens again now, not
        // when the scan has written its report.
        if tab.kind == TabKind::Scan && self.chat_fold.leave(self.chat_collapsed, false) {
            self.set_chat_folded(false);
        }
        // The scan stops and writes what it found; the wake brings its pump.
        if stop_scan_with(
            &tab,
            self.scan.as_mut(),
            &mut self.scan_summary,
            [
                &mut self.scan_source,
                self.scan_ahead.step(),
                &mut self.scan_analysts,
            ],
        ) {
            let _ = self.wake.unbounded_send(());
            // No rail is drawn any more: its pictures go back to their pages.
            for id in drop_thumbs(&mut self.scan_thumbs, |_| true) {
                self.engine.forget_shown(id);
            }
        }
        self.engine.close(tab.id);
        // An agent's tab never comes back as the user's with "reopen closed tab".
        if is_web_url(&tab.url) && tab.control.opened_by != TabOwner::Agent {
            remember_closed(&mut self.closed_tabs, tab.url.clone());
        }
        if let Some(frame) = tab.frame {
            frame.release(window);
        }
        if let Some(favicon) = tab.favicon {
            let _ = window.drop_image(favicon);
        }
    }

    /// A new tab from a menu, which has no window at hand: opened through the tools'
    /// command, then shown.
    pub(crate) fn open_tab_from_menu(&mut self, url: &str, cx: &mut Context<Self>) {
        let (answer, opened) = oneshot::channel();
        let _ =
            self.tool_tx
                .unbounded_send(bridge::Command::OpenTab(url.to_owned(), false, answer));
        let _ = self.wake.unbounded_send(());
        cx.spawn(async move |this, cx| {
            if let Ok(Ok((_, id))) = opened.await {
                let _ = this.update(cx, |this, _| {
                    this.menu_tab_due = Some(id);
                    let _ = this.wake.unbounded_send(());
                });
            }
        })
        .detach();
    }

    /// The first-run guide closed: the import offer, which waited for it, looks again.
    pub(crate) fn setup_changed(&mut self, cx: &mut Context<Self>) {
        self.browser_import.update(cx, |_, cx| cx.notify());
        cx.notify();
    }

    /// The menu's "Import from your browser".
    pub fn open_browser_import(&mut self, cx: &mut Context<Self>) {
        self.browser_import.update(cx, |modal, cx| modal.open(cx));
    }

    /// Cmd+Shift+T: open the most recently closed tab again.
    pub fn reopen_closed_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(url) = self.closed_tabs.pop().and_then(|url| Url::parse(&url).ok()) {
            self.open_tab(url, window, cx);
        }
    }

    pub fn toggle_panel(&mut self, panel: &'static str, cx: &mut Context<Self>) {
        let next = (self.open_panel != Some(panel)).then_some(panel);
        self.panel_overflow_open = false;
        self.set_open_panel(next, cx);
    }

    /// Open or close the chip bar's overflow menu (the "»" at the right end).
    pub(crate) fn set_panel_overflow(&mut self, open: bool, cx: &mut Context<Self>) {
        self.panel_overflow_open = open;
        cx.notify();
    }

    /// Open, switch or close the bottom panel. Opening and closing slide; switching
    /// from one panel to another does not.
    pub fn set_open_panel(&mut self, panel: Option<&'static str>, cx: &mut Context<Self>) {
        if self.open_panel.is_some() != panel.is_some() {
            self.panel_slide = Some((Instant::now(), self.panel_drawn));
        }
        self.open_panel = panel;
        cx.notify();
    }

    /// The star in the address bar: bookmark the active page, or remove its bookmark.
    pub fn toggle_bookmark(&mut self, cx: &mut Context<Self>) {
        let tab = &self.tabs[self.active];
        if !is_web_url(&tab.url) {
            return;
        }
        let (url, title) = (tab.url.clone(), tab.title.to_string());
        self.stores.bookmarks.update(cx, |bookmarks, cx| {
            if bookmarks.bookmarks().iter().any(|mark| mark.url == url) {
                bookmarks.remove_by_url(&url);
            } else {
                bookmarks.add(&url, &title);
            }
            cx.notify();
        });
        cx.notify();
    }

    /// How many entries the panel holds, for its chip and its header.
    pub fn panel_count(&self, panel: &str, cx: &App) -> usize {
        let store = self.stores.traffic.lock().unwrap();
        let list = self.stores.traffic_state.read(cx);
        match panel {
            "traffic" => list.order.len(),
            "apimap" => self.views.apimap.read(cx).endpoint_count(),
            "console" => store.console_count(),
            "exceptions" => store.exception_count(),
            "websocket" => store.web_socket_count(),
            "wasm" => self.views.wasm.read(cx).modules().len(),
            "history" => self.stores.history.read(cx).entries().len(),
            _ => 0,
        }
    }

    fn cycle_layout(&mut self, cx: &mut Context<Self>) {
        self.layout = self.layout.next();
        if let Err(error) = self.stores.storage.set(LAYOUT_KEY, self.layout.name()) {
            eprintln!("rever: the layout choice was not saved: {error}");
        }
        place_popups(
            self.layout,
            &self.proxy_button,
            self.profile_menu.as_ref(),
            cx,
        );
        cx.notify();
    }

    fn cycle_theme(&mut self, cx: &mut Context<Self>) {
        self.theme_mode = next_theme(self.theme_mode);
        let stored = theme_to_stored(self.theme_mode);
        if let Err(error) = self
            .app_theme
            .set_mode(self.stores.storage.as_ref(), stored)
        {
            eprintln!("rever: the theme choice was not saved: {error}");
        }
        self.rebuild_views(cx);
    }

    fn cycle_page_theme(&mut self, cx: &mut Context<Self>) {
        self.page_theme = self.page_theme.next();
        let key = crate::page_settings::PAGE_THEME_KEY;
        if let Err(error) = self.stores.storage.set(key, self.page_theme.name()) {
            eprintln!("rever: {key} was not saved: {error}");
        }
        cx.notify();
    }

    fn toggle_notifications(&mut self, cx: &mut Context<Self>) {
        self.notifications = !self.notifications;
        self.engine.set_notifications(self.notifications);
        let key = crate::page_settings::NOTIFICATIONS_KEY;
        let value = if self.notifications { "on" } else { "off" };
        if let Err(error) = self.stores.storage.set(key, value) {
            eprintln!("rever: {key} was not saved: {error}");
        }
        cx.notify();
    }

    /// Show or hide the memory/FPS readout (menu item and Cmd+Shift+M). The sampler
    /// starts when it is shown and stops itself when it is hidden.
    pub(crate) fn toggle_show_memory(&mut self, cx: &mut Context<Self>) {
        self.show_memory = !self.show_memory;
        let key = crate::page_settings::SHOW_MEMORY_KEY;
        let value = if self.show_memory { "on" } else { "off" };
        if let Err(error) = self.stores.storage.set(key, value) {
            eprintln!("rever: {key} was not saved: {error}");
        }
        self.start_memory_sampling(cx);
        cx.notify();
    }

    /// Show or hide the bookmark bar (menu item and Cmd+Shift+B). It is shown by default.
    pub(crate) fn toggle_show_bookmarks(&mut self, cx: &mut Context<Self>) {
        self.show_bookmarks = !self.show_bookmarks;
        let key = crate::page_settings::SHOW_BOOKMARKS_KEY;
        let value = if self.show_bookmarks { "on" } else { "off" };
        if let Err(error) = self.stores.storage.set(key, value) {
            eprintln!("rever: {key} was not saved: {error}");
        }
        cx.notify();
    }

    /// Open or close the chip bar's "+" tools menu.
    pub(crate) fn set_tools_menu(&mut self, open: bool, cx: &mut Context<Self>) {
        self.tools_menu_open = open;
        cx.notify();
    }

    /// Open the command palette (Cmd+K), or close it if it is already open.
    pub(crate) fn open_palette(&mut self, cx: &mut Context<Self>) {
        if self.palette.is_some() {
            self.close_palette(cx);
            return;
        }
        // The palette draws over the normal view, not the spaces grid.
        self.spaces_open = false;
        let placeholder = self.lang.t("palette.placeholder");
        let query = cx.new(|cx| TextInput::new(placeholder, cx));
        // Typing filters the list; reset the selection to the top on each change.
        cx.observe(&query, |this, _, cx| {
            if let Some(palette) = this.palette.as_mut() {
                palette.selected = 0;
            }
            cx.notify();
        })
        .detach();
        // Enter runs the selected row.
        cx.subscribe(&query, |this, _, _: &Submitted, cx| {
            this.palette_confirm(cx)
        })
        .detach();
        self.pending_focus = Some(query.focus_handle(cx));
        self.palette = Some(crate::shell::palette::Palette { query, selected: 0 });
        cx.notify();
    }

    pub(crate) fn close_palette(&mut self, cx: &mut Context<Self>) {
        self.palette = None;
        cx.notify();
    }

    /// Move the palette selection up or down, wrapping at the ends.
    pub(crate) fn palette_move(&mut self, down: bool, cx: &mut Context<Self>) {
        let count = self.palette_filtered(cx).len();
        if count == 0 {
            return;
        }
        if let Some(palette) = self.palette.as_mut() {
            palette.selected = if down {
                (palette.selected + 1) % count
            } else {
                (palette.selected + count - 1) % count
            };
        }
        cx.notify();
    }

    /// Run the highlighted palette row.
    pub(crate) fn palette_confirm(&mut self, cx: &mut Context<Self>) {
        let items = self.palette_filtered(cx);
        if items.is_empty() {
            return;
        }
        let selected = self
            .palette
            .as_ref()
            .map_or(0, |palette| palette.selected)
            .min(items.len() - 1);
        let action = items[selected].action;
        self.run_palette(action, cx);
    }

    /// Carry out a palette action, closing the palette first.
    pub(crate) fn run_palette(
        &mut self,
        action: crate::shell::palette::PaletteAction,
        cx: &mut Context<Self>,
    ) {
        use crate::shell::palette::PaletteAction::*;
        self.palette = None;
        match action {
            OpenPanel(panel) => self.set_open_panel(Some(panel), cx),
            OpenDecoder => self.open_decoder(cx),
            OpenScope => self.open_scope_editor(cx),
            OpenMatchReplace => self.open_match_replace(cx),
            OpenComparer => self.open_comparer(cx),
            OpenIntruder => self.open_intruder(cx),
            OpenSequencer => self.open_sequencer(cx),
            OpenCollaborator => self.open_collaborator(cx),
            ToggleScopeFilter => self.toggle_scope_filter(cx),
            OpenScan => self.open_scan_tab(cx),
            OpenClient => self.open_client(cx),
        }
    }

    /// Open the Client tab. The menu and the palette have no window at hand, so the
    /// pump does it (as it opens the grid view for a scan).
    pub(crate) fn open_client(&mut self, cx: &mut Context<Self>) {
        self.client_tab_due = true;
        let _ = self.wake.unbounded_send(());
        cx.notify();
    }

    fn show_scan_tab(&mut self, kind: TabKind, window: &mut Window, cx: &mut Context<Self>) {
        if self.spaces_open {
            self.close_spaces(window, cx);
        }
        self.set_open_panel(None, cx);
        let count = self.tabs.len();
        let index = scan_tab(&mut self.tabs, self.space, kind, || self.engine.reserve());
        self.select_tab(index, window, cx);
        if index == count && kind == TabKind::ScanSetup && self.scan.is_none() {
            self.scan_banner_started = Some(Instant::now());
        }
    }

    /// Show the Client tab: the one that is open, in whichever space, or a new one at
    /// the end of this space's tabs. The pages keep running in their own tabs, so
    /// their API calls still reach the shelf.
    fn show_client_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let open = self.tabs.iter().position(|tab| tab.kind == TabKind::Client);
        let index = open.unwrap_or_else(|| {
            self.tabs
                .push(Tab::client(self.engine.reserve(), self.space));
            self.tabs.len() - 1
        });
        self.select_tab(index, window, cx);
    }

    /// Flip the Traffic panel's "in-scope only" filter and bring the panel up.
    pub(crate) fn toggle_scope_filter(&mut self, cx: &mut Context<Self>) {
        self.views
            .traffic
            .update(cx, |list, cx| list.toggle_scope_only(cx));
        self.set_open_panel(Some("traffic"), cx);
    }

    /// Float the bottom panel over the page (default) or dock it so it takes height
    /// from the page. Switching never changes the webview in overlay mode.
    pub(crate) fn toggle_panel_dock(&mut self, cx: &mut Context<Self>) {
        self.panel_docked = !self.panel_docked;
        let key = crate::page_settings::PANEL_DOCK_KEY;
        let value = if self.panel_docked { "on" } else { "off" };
        if let Err(error) = self.stores.storage.set(key, value) {
            eprintln!("rever: {key} was not saved: {error}");
        }
        cx.notify();
    }

    /// Start the once-a-second memory/FPS sampler if the readout is shown and none runs.
    fn start_memory_sampling(&mut self, cx: &mut Context<Self>) {
        if self.memory_sampling || !self.show_memory {
            return;
        }
        self.memory_sampling = true;
        Self::spawn_memory_sampling(cx);
    }

    /// The sampler loop: record memory and frame rate each second, and stop once the
    /// readout is hidden.
    fn spawn_memory_sampling(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                let keep = this.update(cx, |this, cx| {
                    if !this.show_memory {
                        this.memory_sampling = false;
                        return false;
                    }
                    if let Some(bytes) = crate::memory::footprint() {
                        this.memory.record(bytes);
                        this.fps = std::mem::take(&mut this.frames);
                        cx.notify();
                    }
                    true
                });
                if !matches!(keep, Ok(true)) {
                    break;
                }
                cx.background_executor().timer(Duration::from_secs(1)).await;
            }
        })
        .detach();
    }

    /// Desktop or mobile: the user agent and the page's width change, and the page is
    /// asked again so the site serves the other layout.
    pub(crate) fn set_viewport(
        &mut self,
        mobile: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.mobile = mobile;
        self.engine.set_mobile_user_agent(mobile);
        self.fit_page(window, cx);
        self.engine.user_acts(self.active_id());
        self.engine.reload(self.active_id());
        cx.notify();
    }

    /// The menu's "View page source": the page's HTML as the server sent it, in a new
    /// tab. When the response was not captured, the page's current DOM instead.
    fn view_source(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let url = self.tabs[self.active].url.clone();
        let tab_key = self.engine.webview_u64(self.active_id());
        let captured = {
            let store = self.stores.traffic.lock().unwrap();
            let filter = rever_core::traffic::ListFilter {
                tab_id: tab_key,
                limit: Some(500),
                ..Default::default()
            };
            store
                .list(&filter)
                .into_iter()
                .find(|entry| {
                    entry.url == url
                        && entry.response_body_base64 != Some(true)
                        && entry.response_body.is_some()
                })
                .and_then(|entry| entry.response_body.clone())
        };
        if let Some(source) = captured {
            return self.open_source_tab(&url, &source, window, cx);
        }
        let (answer, answered) = oneshot::channel();
        let script = "document.documentElement ? document.documentElement.outerHTML : ''";
        self.engine
            .evaluate(self.active_id(), script.to_owned(), move |result| {
                let _ = answer.send(result);
            });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(JSValue::String(source))) = answered.await {
                let _ = this.update_in(cx, |this, window, cx| {
                    this.open_source_tab(&url, &source, window, cx)
                });
            }
        })
        .detach();
    }

    fn open_source_tab(
        &mut self,
        url: &str,
        source: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let file = std::env::temp_dir().join(format!("rever-view-source-{}.html", now_ms()));
        let page = crate::page_settings::view_source_page(url, source);
        if let Err(error) = std::fs::write(&file, page) {
            eprintln!("rever: the page source was not written: {error}");
            return;
        }
        if let Ok(file_url) = Url::from_file_path(&file) {
            self.open_tab(file_url, window, cx);
        }
    }

    fn toggle_lang(&mut self, cx: &mut Context<Self>) {
        self.lang = match self.lang {
            Lang::En => Lang::Ko,
            Lang::Ko => Lang::En,
        };
        let (key, name) = (
            crate::page_settings::LANG_KEY,
            crate::page_settings::lang_name(self.lang),
        );
        if let Err(error) = self.stores.storage.set(key, name) {
            eprintln!("rever: {key} was not saved: {error}");
        }
        // It was written in the other language.
        self.scan_export_notice = None;
        self.rebuild_views(cx);
    }

    /// The panels take language and theme when they are made, so a change makes them
    /// again. Keep the text of the address bar, the scan's fields, the composer, the queue
    /// editor and the console.
    fn rebuild_views(&mut self, cx: &mut Context<Self>) {
        let address = self.views.address.read(cx).text().to_owned();
        let target = self.views.redteam_target.read(cx).text().to_owned();
        let draft = self.views.composer.read(cx).text().to_owned();
        let queued = self.views.queue_editor.read(cx).text().to_owned();
        let pages = self.views.redteam_pages.read(cx).text().to_owned();
        let console = self.views.console.clone();
        self.views = Views::new(
            &self.stores,
            self.lang,
            self.theme_mode,
            self.storage_browser.clone(),
            self.tool_context.clone(),
            cx,
        );
        self.views
            .address
            .update(cx, |input, cx| input.set_text(address, cx));
        self.views
            .redteam_target
            .update(cx, |input, cx| input.set_text(target, cx));
        self.views
            .redteam_pages
            .update(cx, |input, cx| input.set_text(pages, cx));
        self.views
            .console
            .update(cx, |panel, cx| panel.take_over(&console, cx));
        self.refresh_pages_placeholder(cx);
        self.views
            .composer
            .update(cx, |input, cx| input.set_text(draft, cx));
        self.views
            .queue_editor
            .update(cx, |input, cx| input.set_text(queued, cx));
        cx.notify();
    }

    /// Run what was typed in the console panel in the active tab; `pump` hands the
    /// answer back to the panel.
    pub fn evaluate_console(&mut self, expression: &str) {
        let results = self.eval_results.clone();
        self.engine.user_acts(self.active_id());
        self.engine
            .evaluate(self.active_id(), expression.to_owned(), move |result| {
                results.borrow_mut().push(result)
            });
        // A closed tab answers at once: make sure a pump follows to deliver it.
        let _ = self.wake.unbounded_send(());
    }

    /// Answer what tools asked of the page since the last pump.
    /// A page opened a dialog or a picker. The agent's armed answer wins; a dialog
    /// that opens while the agent drives the page is accepted so its tools do not
    /// hang on it; anything else is the user's and gets the system's own window.
    fn answer_control(
        &mut self,
        tab: TabId,
        control: EmbedderControl,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // A dialog or picker on a tab the user holds is theirs to answer.
        let held = self.user_holds(tab);
        let now = Instant::now();
        let call = tab_control::call_in(&self.tabs, tab, now).filter(|_| !held);
        // What a page of a scan opens late is not the user's either.
        let of_scan = self.redteam_running
            && !held
            && (self.scan_slot_ids.values().any(|id| *id == tab)
                || self.scan_tab_ids.contains(&tab));
        let agent_acting = call.is_some() || of_scan;
        match control {
            EmbedderControl::SimpleDialog(dialog) => {
                let kind = match dialog {
                    SimpleDialog::Alert(_) => "alert",
                    SimpleDialog::Confirm(_) => "confirm",
                    SimpleDialog::Prompt(_) => "prompt",
                };
                // shortcut: the history keeps the last 200; raise it with the tool's limit.
                if self.dialog_log.len() >= 200 {
                    self.dialog_log.remove(0);
                }
                let record = dialog_record(&self.tabs, tab, kind, dialog.message(), held);
                let opener = self.tabs.iter().find(|open| open.id == tab);
                self.dialog_log.push(tab_control::LoggedDialog {
                    record,
                    control: opener.map(|open| open.control.clone()),
                    answered_for: None,
                });
                let opened = self.dialog_log.len() - 1;
                let answered = |by: &str, accept| {
                    Some(DialogAnswer {
                        by: by.to_owned(),
                        accept,
                        at: now_ms(),
                    })
                };
                let auto = agent_acting && self.dialog_auto_dismiss;
                let armed = (!held)
                    .then(|| self.dialog_answers.take(&self.tabs, tab, now))
                    .flatten();
                // Who armed the answer meant this dialog, else whose call opened it.
                let by = armed
                    .as_ref()
                    .map(|armed| armed.by)
                    .or(call.map(|call| call.by));
                let armed = armed.map(|armed| (armed.accept, armed.text));
                // Nobody in a scan confirms what cannot be undone, whatever was armed for it.
                let for_good = of_scan
                    && self.scan.as_ref().is_some_and(|scan| scan.explores())
                    && rever_tools_browser::no_way_back::says_no_way_back(dialog.message());
                let armed = match for_good {
                    true => {
                        let slot = self.scan_slot_ids.iter().find(|(_, id)| **id == tab);
                        if let Some((slot, _)) = slot {
                            let share =
                                self.tool_context
                                    .state::<rever_tools_browser::explore_share::ExploreShare>();
                            share.declined(*slot);
                        }
                        Some((kind == "alert", None))
                    }
                    false => armed,
                };
                let external = call.is_some_and(|call| call.by.outside.is_some());
                if let Some((accept, text)) = agent_dialog_answer(armed, auto, external, kind) {
                    let logged = &mut self.dialog_log[opened];
                    logged.record.answer = answered("agent", accept);
                    logged.answered_for = by;
                    return answer_dialog(dialog, accept, text.as_deref());
                }
                // prompt() needs a text field the system dialog doesn't give: open
                // a GPUI input overlay instead (alert/confirm keep the native buttons).
                if let SimpleDialog::Prompt(prompt) = &dialog {
                    let initial = prompt.current_value().to_owned();
                    let input = cx.new(|cx| TextInput::new("", cx));
                    input.update(cx, |input, cx| input.set_text(initial, cx));
                    cx.subscribe(&input, |this, _, _: &Submitted, cx| {
                        this.confirm_prompt(true, cx)
                    })
                    .detach();
                    self.prompt = Some(PromptOverlay {
                        message: self.dialog_log[opened].record.message.clone(),
                        ts: self.dialog_log[opened].record.ts,
                        dialog,
                        input,
                    });
                    cx.notify();
                    return;
                }
                let mut buttons = vec![PromptButton::ok(self.lang.t("common.ok"))];
                if !matches!(dialog, SimpleDialog::Alert(_)) {
                    buttons.push(PromptButton::cancel(self.lang.t("common.cancel")));
                }
                // shortcut: the system prompt has no text field, so the user's
                // prompt() answers its default value; give it a text input when needed.
                let chosen = window.prompt(PromptLevel::Info, dialog.message(), None, &buttons, cx);
                let ts = self.dialog_log[opened].record.ts;
                cx.spawn(async move |this, cx| {
                    let accept = chosen.await == Ok(0);
                    answer_dialog(dialog, accept, None);
                    let _ = this.update(cx, |this, _| {
                        // Found again by its time: the log may have been cleared or trimmed.
                        let mut log = this.dialog_log.iter_mut().rev();
                        if let Some(logged) = log.find(|logged| logged.record.ts == ts) {
                            logged.record.answer = answered("user", accept);
                        }
                    });
                })
                .detach();
            }
            EmbedderControl::FilePicker(mut picker) => {
                // A picker on a tab the user holds (or stopped) is theirs alone.
                let origin = picker.origin();
                let now = Instant::now();
                let armed = upload_arm::take_for(&mut self.upload_arms, tab.0, &origin, held, now);
                if let Some((upload, paths)) = armed {
                    self.upload_taken.push(upload);
                    picker.select(&paths);
                    return picker.submit();
                }
                if agent_acting {
                    let slot = self.scan_slot_ids.iter().find(|(_, id)| **id == tab);
                    let slot = slot.map(|(slot, _)| *slot);
                    let scan = self
                        .scan
                        .as_ref()
                        .filter(|scan| of_scan && scan.explores() && scan.gives_files(slot));
                    let kinds: Vec<&str> = picker
                        .filter_patterns()
                        .iter()
                        .map(|pattern| pattern.0.as_str())
                        .collect();
                    let file = scan
                        .filter(|_| !picker.select_directory())
                        .and_then(|scan| scan.file_for(&kinds, &data_dir()));
                    let Some(file) = file else {
                        return picker.dismiss();
                    };
                    picker.select(&[file]);
                    return picker.submit();
                }
                let chosen = cx.prompt_for_paths(PathPromptOptions {
                    files: true,
                    directories: false,
                    multiple: picker.allow_select_multiple(),
                    prompt: None,
                });
                cx.spawn(async move |_, _| match chosen.await {
                    Ok(Ok(Some(paths))) => {
                        picker.select(&paths);
                        picker.submit();
                    }
                    _ => picker.dismiss(),
                })
                .detach();
            }
            // The agent picks options with browser_select_option; a list its click
            // opened would only sit over the page.
            EmbedderControl::SelectElement(select) if !agent_acting => {
                self.select = Some(select);
                cx.notify();
            }
            // The agent doesn't right-click; a menu would only sit over the page.
            EmbedderControl::ContextMenu(menu) if !agent_acting => {
                self.context_menu = Some(menu);
                cx.notify();
            }
            EmbedderControl::ColorPicker(picker) if !agent_acting => {
                let hex = rgb_to_hex(picker.current_color().unwrap_or(RgbColor {
                    red: 0,
                    green: 0,
                    blue: 0,
                }));
                let input = cx.new(|cx| TextInput::new("#rrggbb", cx));
                input.update(cx, |input, cx| input.set_text(hex, cx));
                cx.subscribe(&input, |this, _, _: &Submitted, cx| {
                    this.submit_color(true, cx)
                })
                .detach();
                self.color_picker = Some(ColorOverlay { picker, input });
                cx.notify();
            }
            // Dropped, which dismisses it: the input method has no interface yet.
            _ => {}
        }
    }

    /// Close the prompt overlay: confirm with the typed text, or dismiss it.
    pub fn confirm_prompt(&mut self, accept: bool, cx: &mut Context<Self>) {
        let Some(overlay) = self.prompt.take() else {
            return;
        };
        let text = overlay.input.read(cx).text().to_owned();
        answer_dialog(overlay.dialog, accept, accept.then_some(text.as_str()));
        if let Some(logged) = self
            .dialog_log
            .iter_mut()
            .rev()
            .find(|logged| logged.record.ts == overlay.ts)
        {
            logged.record.answer = Some(DialogAnswer {
                by: "user".to_owned(),
                accept,
                at: now_ms(),
            });
        }
        cx.notify();
    }

    /// Close the color picker: on accept, set the typed `#rrggbb` (if it parses)
    /// before submitting; on cancel, submit the color unchanged.
    pub fn submit_color(&mut self, accept: bool, cx: &mut Context<Self>) {
        let Some(mut overlay) = self.color_picker.take() else {
            return;
        };
        if accept && let Some(color) = hex_to_rgb(overlay.input.read(cx).text()) {
            overlay.picker.select(Some(color));
        }
        overlay.picker.submit();
        cx.notify();
    }

    /// Resize the open panel while its top edge is dragged (dragging up, so a
    /// smaller y, makes it taller).
    pub fn on_panel_drag(&mut self, y: f32, window: &Window, cx: &mut Context<Self>) {
        if let Some((start_y, start_height)) = self.panel_drag {
            let window = window.viewport_size().height.into();
            self.panel_height = crate::shell::panel_height_in(window, start_height + (start_y - y));
            cx.notify();
        }
    }

    /// Close the context menu: run the action the user picked, or dismiss it.
    pub fn choose_context(&mut self, action: Option<ContextMenuAction>, cx: &mut Context<Self>) {
        let Some(menu) = self.context_menu.take() else {
            return;
        };
        match action {
            Some(action) => {
                if matches!(action, ContextMenuAction::Paste) {
                    self.engine.pasted(self.active_id());
                }
                menu.select(action);
            }
            None => menu.dismiss(),
        }
        cx.notify();
    }

    /// Close the open `<select>` list: with the option the user picked, or with
    /// none, which leaves the page's choice as it was.
    pub fn choose_option(&mut self, id: Option<usize>, cx: &mut Context<Self>) {
        let Some(mut select) = self.select.take() else {
            return;
        };
        match id {
            // `<select multiple>`: a click toggles the option and keeps the list
            // open; the outside press (id None) submits the accumulated set.
            Some(id) if select.allow_select_multiple() => {
                let mut chosen = select.selected_options();
                match chosen.iter().position(|&c| c == id) {
                    Some(at) => {
                        chosen.remove(at);
                    }
                    None => chosen.push(id),
                }
                select.select(chosen);
                self.select = Some(select);
            }
            Some(id) => {
                select.select(vec![id]);
                select.submit();
            }
            // Single select: an outside press leaves the page's choice as it was.
            // Multiple: it confirms what was toggled.
            None if select.allow_select_multiple() => select.submit(),
            None => {}
        }
        cx.notify();
    }

    /// Whether any command ran.
    fn run_tool_commands(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        use bridge::Command;
        let scale = f64::from(window.scale_factor());
        let mut ran = false;
        let mut work_tabs = tab_control::WorkTabs::default();
        let mut agents_tabs = Vec::new();
        while let Ok(command) = self.tool_commands.try_recv() {
            ran = true;
            let by_agent = matches!(command, Command::ByAgent(..));
            let sender = match &command {
                Command::ByAgent(_, Some(agent), _) => self.sender(agent),
                _ => tab_control::Sender::default(),
            };
            let caller = sender.outside;
            let external = caller.is_some();
            let agent = match &command {
                Command::ByAgent(_, agent, _) => agent.clone(),
                _ => None,
            };
            // The app's own panels send commands too; only an agent's leave a mark.
            let call = by_agent.then(|| tab_control::AgentCall {
                at: Instant::now(),
                by: sender,
            });
            let command = match command {
                Command::ByAgent(command, _, acting) => {
                    if let Some(error) = self.public_refusal(&command) {
                        command.refuse(error);
                        continue;
                    }
                    if let Some(error) = self
                        .held_refusal(&command)
                        .filter(|_| external)
                        .or_else(|| self.agent_refusal(caller, &command, acting))
                        .or_else(|| {
                            tab_control::no_page_refusal(self.tabs[self.active].kind, &command)
                        })
                    {
                        command.refuse(error);
                        continue;
                    }
                    if let Some(call) = call {
                        let held_from = match &*command {
                            Command::Decide(request, ..) => self.held_from(request),
                            _ => None,
                        };
                        tab_control::mark_call(
                            &mut self.tabs,
                            self.active,
                            &command,
                            held_from,
                            call,
                        );
                    }
                    tab_control::mark_actor(
                        &mut self.tabs,
                        self.active,
                        &command,
                        acting,
                        agent.as_ref(),
                    );
                    let (driven, acts) = tab_control::command_reach(&command);
                    let acts = acts || acting;
                    if let Some(index) = driven.and_then(|target| self.target_index(target)) {
                        let now = Instant::now();
                        self.tabs[index].agent_acted = Some(now);
                        let id = self.tabs[index].id;
                        work_tabs.works_in(&self.engine, id, &command, agent.as_ref());
                        if acts {
                            self.tabs[index].agent_did = Some(now);
                            tab_control::mark_action(&mut self.tabs[index], sender, now);
                        }
                        if tab_control::sets_off(&command, acting) {
                            self.engine.agent_acts(id, agent.as_ref());
                            agents_tabs.push((id, agent.clone()));
                        }
                        self.watch_agent_marks(cx);
                    }
                    *command
                }
                command => {
                    tab_control::mark_actor(&mut self.tabs, self.active, &command, false, None);
                    command
                }
            };
            let tab = self.active_id();
            match command {
                Command::Page(target, answer) => {
                    let page = self.target_index(target).map(|index| {
                        let page = &self.tabs[index.min(self.tabs.len() - 1)];
                        PageInfo {
                            url: page.url.clone(),
                            title: page.title.to_string(),
                        }
                    });
                    let _ = answer.send(page.ok_or_else(|| bridge::TAB_GONE.to_owned()));
                }
                Command::Navigate(target, url, answer) => {
                    let loaded = Url::parse(&normalize_address(&url))
                        .map_err(|error| format!("invalid URL: {error}"))
                        .and_then(|url| tab_control::outside_url_refusal(&url, external))
                        .and_then(|url| {
                            let index = self
                                .target_index(target)
                                .ok_or_else(|| bridge::TAB_GONE.to_owned())?;
                            if self.tabs[index].asleep {
                                // Its page opens at the new address. A load sent right after
                                // it opened at the old one would be dropped.
                                self.tabs[index].went_to(url.to_string());
                                self.wake_tab(index);
                            } else {
                                self.wake_tab(index);
                                self.engine.load(self.tabs[index].id, url);
                            }
                            Ok(())
                        });
                    let _ = answer.send(loaded);
                }
                Command::NavigateTab(id, url, answer) => {
                    let ids: Vec<TabId> = self.tabs.iter().map(|tab| tab.id).collect();
                    let loaded = redteam::tab_position(&ids, id).and_then(|index| {
                        let url = Url::parse(&normalize_address(&url))
                            .map_err(|error| format!("invalid URL: {error}"))?;
                        self.wake_tab(index);
                        self.engine.load(id, url);
                        Ok(())
                    });
                    let _ = answer.send(loaded);
                }
                Command::Back(target, answer) => {
                    let moved = self
                        .named_or_active(target, tab)
                        .map(|id| self.engine.back(id));
                    let _ = answer.send(moved.ok_or_else(|| bridge::TAB_GONE.to_owned()));
                }
                Command::Forward(target, answer) => {
                    let moved = self
                        .named_or_active(target, tab)
                        .map(|id| self.engine.forward(id));
                    let _ = answer.send(moved.ok_or_else(|| bridge::TAB_GONE.to_owned()));
                }
                Command::Reload(answer) => {
                    self.engine.reload(tab);
                    let _ = answer.send(Ok(()));
                }
                Command::EvaluateTab(id, script, answer) => {
                    let ids: Vec<TabId> = self.tabs.iter().map(|tab| tab.id).collect();
                    match redteam::tab_position(&ids, id) {
                        Ok(index) => {
                            self.wake_tab(index);
                            self.engine.evaluate(id, script, move |result| {
                                let _ = answer.send(result.map(|value| bridge::js_to_json(&value)));
                            });
                        }
                        Err(error) => {
                            let _ = answer.send(Err(error));
                        }
                    }
                }
                Command::Screenshot(target, answer) => {
                    let Some(tab) = self.resolve_tab(target) else {
                        let _ = answer.send(Err(bridge::TAB_GONE.to_owned()));
                        continue;
                    };
                    if self.engine.painting(tab) {
                        let _ = answer.send(self.png_of(tab));
                    } else {
                        self.engine.set_painting(tab, true);
                        self.waiting_shots.push((tab, answer, Instant::now()));
                        // A page that paints nothing new still gets its answer.
                        cx.spawn(async move |this, cx| {
                            cx.background_executor().timer(SHOT_WAIT).await;
                            let _ = this.update(cx, |_, cx| cx.notify());
                        })
                        .detach();
                    }
                }
                Command::Input(target, input, answer) => {
                    // A key reaches a hidden tab; a pointer event finds nothing there,
                    // since Servo hit tests only the webviews it paints.
                    let Some(tab) = self.named_or_active(target, tab) else {
                        let _ = answer.send(Err(bridge::TAB_GONE.to_owned()));
                        continue;
                    };
                    let events = bridge::input_events(&input, scale);
                    let queued = self.waiting_inputs.iter().any(|waiting| waiting.0 == tab);
                    if input_waits_for_frame(&events, self.engine.hit_testable(tab), queued) {
                        // A covered window paints no tab an agent left alone: paint it
                        // and send the events with its next frame.
                        self.engine.set_painting(tab, true);
                        self.waiting_inputs
                            .push((tab, events, answer, Instant::now()));
                        cx.spawn(async move |this, cx| {
                            cx.background_executor().timer(SHOT_WAIT).await;
                            let _ = this.update(cx, |_, cx| cx.notify());
                        })
                        .detach();
                        continue;
                    }
                    self.engine.tool_input(tab, events);
                    let _ = answer.send(Ok(()));
                }
                Command::InterfaceAsk(op, payload, answer) => {
                    let _ = answer.send(self.answer_interface_ask(&op, payload, cx));
                }
                Command::Viewport(answer) => {
                    let size = self.engine.size(tab).map(|size| {
                        (
                            (f64::from(size.width) / scale).round() as u32,
                            (f64::from(size.height) / scale).round() as u32,
                        )
                    });
                    let _ = answer.send(size.ok_or_else(|| "the tab is closed".to_owned()));
                }
                Command::Tabs(answer) => {
                    // A public exploration's agents see the owner's tabs as blanks: the
                    // indexes stay, and a tool given one finds nothing captured in it.
                    let blank = by_agent && self.public_exploring();
                    let held = sender.worker.and_then(|slot| {
                        tab_control::held_tab(&self.tabs, slot, Some(&self.scan_tab_ids))
                    });
                    let tabs = self.tabs.iter().enumerate().map(|(index, tab)| {
                        if blank && !self.scan_tab_ids.contains(&tab.id) {
                            return TabInfo {
                                active: index == self.active,
                                ..TabInfo::default()
                            };
                        }
                        TabInfo {
                            url: handoff::shown_url(tab, external),
                            title: handoff::shown_title(tab, external),
                            active: index == self.active,
                            id: self.engine.webview_u64(tab.id).unwrap_or(0),
                            number: tab.id.0,
                            opened_by: tab.control.opened_by,
                            popup_at: tab.control.popup_at,
                            control: tab.control.state.clone(),
                            agent: self.agents.tag(&tab.control, sender.slot()),
                            held: held == Some(index),
                            in_scan: self.scan_tab_ids.contains(&tab.id),
                            user_did: tab.user_did,
                        }
                    });
                    let _ = answer.send(Ok(tabs.collect()));
                }
                Command::SelectTab(index, answer) => {
                    let refusal = self
                        .tabs
                        .get(index)
                        .filter(|_| by_agent)
                        .and_then(agent_pick_refusal);
                    let selected = if let Some(refusal) = refusal {
                        Err(refusal)
                    } else if index < self.tabs.len() {
                        self.select_tab(index, window, cx);
                        self.hold_find_keys(window, cx);
                        Ok(())
                    } else {
                        Err("could not select that tab".to_owned())
                    };
                    let _ = answer.send(selected);
                }
                Command::OpenTab(url, scan_tab, answer) => {
                    if let Err(refusal) = tab_control::open_check(&self.tabs, &self.agents, caller)
                    {
                        let _ = answer.send(Err(refusal));
                        continue;
                    }
                    // The user's page in front sets the size: the scan view has none.
                    let size = front_web_tab(&self.tabs, self.active)
                        .and_then(|index| self.engine.size(self.tabs[index].id))
                        .unwrap_or(PhysicalSize::new(800, 600));
                    let opened = Url::parse(&normalize_address(&url))
                        .map_err(|error| format!("invalid URL: {error}"))
                        .and_then(|url| tab_control::outside_url_refusal(&url, external))
                        .and_then(|url| {
                            let address = url.to_string();
                            let id = match redteam::session_source(scan_tab, self.scan_start_tab) {
                                Some(start) => {
                                    if self.engine.webview_u64(start).is_none() {
                                        eprintln!(
                                            "[scan] the tab the scan was started from is closed or asleep: \
                                            this scan tab opens without its session storage"
                                        );
                                    }
                                    self.engine.open_with_session_of(url, size, start)
                                }
                                None => self.engine.open(url, size),
                            }?;
                            // A tab the scan asked for is the scan's and closes with it.
                            // One an agent opens on its own stays with the user's tabs.
                            let space = if scan_tab { SCAN_SPACE } else { self.space };
                            // Not selected: the agent reads it by index while it loads.
                            let mut tab = Tab::new(id, space, address, "".into());
                            tab.control = tab_control::TabControl::opened(caller);
                            tab.agent_call = call;
                            // From the start: its first request may be out already.
                            tab.actors.acts(agent.as_ref(), 0);
                            self.tabs.push(tab);
                            // Enrolled before Servo runs again: a window it opens and
                            // its first request already count as the scan's.
                            if scan_tab {
                                let roots = rever_inject::closed_roots::CLOSED_ROOTS;
                                self.engine.add_init_script(id, roots.to_owned());
                                self.scan_tab_ids.push(id);
                                if let Some(scan) = &self.scan
                                    && let Some(key) = self.engine.webview_u64(id)
                                {
                                    scan.capture.lock().unwrap().tabs.insert(key);
                                }
                                self.engine.enrol_scan_tab(id, None);
                            } else if by_agent {
                                work_tabs.opened(id, agent.as_ref());
                                agents_tabs.push((id, agent.clone()));
                            }
                            Ok((self.tabs.len() - 1, id))
                        });
                    let _ = answer.send(opened);
                    cx.notify();
                }
                Command::Cookies(url, answer) => {
                    let cookies = Url::parse(&url)
                        .map_err(|error| format!("invalid URL: {error}"))
                        .map(|url| {
                            let cookies = self.engine.cookies(url);
                            cookies.iter().map(bridge::from_engine_cookie).collect()
                        });
                    let _ = answer.send(cookies);
                }
                Command::SetCookie(url, cookie, answer) => {
                    let stored = Url::parse(&url)
                        .map_err(|error| format!("invalid URL: {error}"))
                        .map(|url| {
                            self.engine
                                .set_cookie(url, bridge::to_engine_cookie(&cookie))
                        });
                    let _ = answer.send(stored);
                }
                Command::ClearOriginStorage(origin, which, answer) => {
                    let held = Url::parse(&origin)
                        .map_err(|error| format!("invalid URL: {error}"))
                        .and_then(|url| {
                            self.engine
                                .clear_origin_storage(&url, which.local, which.session)
                        })
                        .map(|(local, session)| OriginStorage { local, session });
                    let _ = answer.send(held);
                }
                Command::DialogHistory(limit, agent, answer) => {
                    // An outside agent hears of its own tabs' dialogs and the user's.
                    let by = agent.map(|agent| self.sender(&agent)).unwrap_or_default();
                    let shown = tab_control::dialogs_for(&self.dialog_log, by);
                    let from = shown.len().saturating_sub(limit);
                    let _ = answer.send(Ok((self.dialog_auto_dismiss, shown[from..].to_vec())));
                }
                Command::ClearDialogs(answer) => {
                    self.dialog_log.clear();
                    let _ = answer.send(Ok(()));
                }
                Command::SetDialogAutoDismiss(enabled, answer) => {
                    self.dialog_auto_dismiss = enabled;
                    let _ = answer.send(Ok(()));
                }
                Command::ArmDialog(accept, text, answer) => {
                    self.dialog_answers.arm(tab_control::ArmedAnswer {
                        accept,
                        text,
                        by: sender,
                        at: Instant::now(),
                        held: tab_control::user_held_tabs(&self.tabs),
                    });
                    let _ = answer.send(Ok(()));
                }
                Command::ArmFiles(upload, paths, target, answer) => {
                    let taken = upload_arm::arm(
                        &mut self.upload_arms,
                        &mut self.upload_taken,
                        upload,
                        paths,
                        target,
                        Instant::now(),
                    );
                    let _ = answer.send(Ok(taken));
                }
                Command::AddInitScript(source, answer) => {
                    let added = self.engine.add_init_script(tab, source);
                    let _ = answer.send(added.ok_or_else(|| "the tab is closed".to_owned()));
                }
                Command::SetPageScripts(sources, answer) => {
                    self.engine.set_page_scripts(sources);
                    let _ = answer.send(Ok(()));
                }
                Command::RemoveInitScript(id, answer) => {
                    let removed = self.engine.remove_init_script(&id);
                    let _ = answer.send(
                        removed
                            .then_some(())
                            .ok_or_else(|| format!("no init script with id {id}")),
                    );
                }
                Command::Decide(request_id, decision, answer) => {
                    let decided = self
                        .decide_held(&request_id, decision)
                        .then_some(())
                        .ok_or_else(|| format!("no paused request {request_id}"));
                    let _ = answer.send(decided);
                }
                Command::DropKeptPages(answer) => {
                    self.engine.drop_kept_documents();
                    let _ = answer.send(Ok(()));
                }
                Command::SetViewport(mobile, answer) => {
                    self.set_viewport(mobile, window, cx);
                    let _ = answer.send(Ok(()));
                }
                Command::WriteClipboard(text, answer) => {
                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                    let _ = answer.send(Ok(()));
                }
                Command::DownloadEnded(download) => {
                    self.note_who_started(&download);
                    let tab = download.tab.and_then(|key| self.engine.tab_of(key));
                    let told = self.arriving.is_told(&download.row);
                    let hears = || tab.is_none_or(|tab| self.hears_of_downloads(tab));
                    if told.unwrap_or_else(hears) {
                        self.page_toast.update(cx, |toast, cx| {
                            toast.page_event(download_notice(download), cx)
                        });
                    }
                }
                Command::ShowWindow(url, answer) => {
                    // Any program of the user can send this, so an agent could too: it gets
                    // no other page than through its own tools.
                    let url = url.map(|url| {
                        let url = Url::parse(&url).map_err(|error| error.to_string())?;
                        tab_control::outside_url_refusal(&url, true)
                    });
                    let shown = url.transpose().and_then(|url| {
                        if url.is_none_or(|url| self.open_tab(url, window, cx)) {
                            Ok(())
                        } else {
                            Err("the page engine opened no tab".to_owned())
                        }
                    });
                    if shown.is_ok() {
                        window.activate_window();
                        cx.activate(true);
                    }
                    let _ = answer.send(shown);
                }
                Command::Toast(event) => {
                    self.page_toast
                        .update(cx, |toast, cx| toast.page_event(event, cx));
                }
                Command::EvaluateIn(target, frame, script, answer) => {
                    let Some(tab) = self.resolve_tab(target) else {
                        let _ = answer.send(Err(bridge::TAB_GONE.to_owned()));
                        continue;
                    };
                    self.engine.evaluate_in(tab, frame, script, move |result| {
                        let _ = answer.send(result);
                    })
                }
                Command::FrameOf(target, parent, element, answer) => {
                    let Some(tab) = self.resolve_tab(target) else {
                        let _ = answer.send(Err(bridge::TAB_GONE.to_owned()));
                        continue;
                    };
                    self.engine.frame_of(tab, parent, element, move |result| {
                        let _ = answer.send(result);
                    })
                }
                Command::CloseTab(number, answer) => {
                    let _ = answer.send(self.close_numbered_tab(number, caller, window, cx));
                    cx.notify();
                }
                Command::HandOff(number, reason, answer) => {
                    let _ = answer.send(self.hand_off(number, &reason, cx));
                }
                Command::WaitForUser(number, answer) => self.wait_for_user(number, answer),
                Command::AskApproval(number, detail, timeout, answer) => {
                    self.ask_approval(number, detail, timeout, answer, cx);
                }
                Command::TakePopups(agent, named, answer) => {
                    let _ = answer.send(Ok(self.take_popups(agent.as_ref(), named)));
                }
                // Unwrapped above; a mark is never nested.
                Command::ByAgent(..) => {}
            }
        }
        work_tabs.enrol(&self.engine);
        // A tab a command woke or opened has its page only now.
        for (id, agent) in agents_tabs {
            self.engine.agent_acts(id, agent.as_ref());
        }
        ran
    }

    fn write_self_check(&self, dir: &str) {
        let _ = std::fs::create_dir_all(dir);
        let frame = self.last_rgba.as_ref();
        if let Some(frame) = frame {
            let _ = frame.save(format!("{dir}/frame.png"));
        }
        let store = self.stores.traffic.lock().unwrap();
        let requests: Vec<_> = store.list(&ListFilter {
            limit: Some(500),
            ..Default::default()
        });
        let tab = &self.tabs[self.active];
        let state = serde_json::json!({
            "title": tab.title.to_string(),
            "url": tab.url,
            "tabs": self.tabs.len(),
            "frame": frame.map(|f| [f.width(), f.height()]),
            // A blank frame has one color; a rendered page has several.
            "frameColors": frame.map(|f| {
                f.pixels().step_by(16).map(|p| p.0).collect::<std::collections::HashSet<_>>().len()
            }),
            "requests": requests,
            "controlSocket": self.control.as_ref().map(|control| control.url.as_str()),
            "chat": self.chat.iter().filter(|line| line.tool.is_none()).map(|line| serde_json::json!({ "fromUser": line.from_user, "text": line.text })).collect::<Vec<_>>(),
        });
        let _ = std::fs::write(format!("{dir}/state.json"), state.to_string());
    }
}

/// The "⋮" menu, as App.tsx fills it.
fn menu_props(browser: &WeakEntity<Browser>, cx: &App) -> AppMenuProps {
    let (theme_mode, lang, layout) = browser
        .read_with(cx, |this, _| (this.theme_mode, this.lang, this.layout))
        .unwrap_or((ThemeMode::Light, Lang::En, Layout::default()));
    let (page_theme, notifications, mobile) = browser
        .read_with(cx, |this, _| {
            (this.page_theme, this.notifications, this.mobile)
        })
        .unwrap_or_default();
    let show_memory = browser
        .read_with(cx, |this, _| this.show_memory)
        .unwrap_or(false);
    let show_bookmarks = browser
        .read_with(cx, |this, _| this.show_bookmarks)
        .unwrap_or(true);
    let panel_docked = browser
        .read_with(cx, |this, _| this.panel_docked)
        .unwrap_or(false);
    // An action that needs the window (to lay the page out or open a tab).
    let act_in = |action: fn(&mut Browser, &mut Window, &mut Context<Browser>)| {
        let browser = browser.clone();
        move |window: &mut Window, cx: &mut App| {
            let _ = browser.update(cx, |this, cx| action(this, window, cx));
        }
    };
    let t = |key| lang.t(key);
    let act = |action: fn(&mut Browser, &mut Context<Browser>)| {
        let browser = browser.clone();
        move |_: &mut Window, cx: &mut App| {
            let _ = browser.update(cx, action);
        }
    };
    AppMenuProps {
        title: t("menu.title").into(),
        footer: Some(format!("Rever Browser v{}", env!("CARGO_PKG_VERSION")).into()),
        items: vec![
            AppMenuItem::new(t("menu.theme"), act(Browser::cycle_theme)).hint(t(
                match theme_mode {
                    ThemeMode::System => "menu.theme.system",
                    ThemeMode::Light => "menu.theme.light",
                    ThemeMode::Dark => "menu.theme.dark",
                },
            )),
            AppMenuItem::new(t("menu.layout"), act(Browser::cycle_layout)).hint(t(match layout {
                Layout::TabsOnTop => "menu.layout.top",
                Layout::TabsOnSide => "menu.layout.side",
                Layout::Sidebar => "menu.layout.sidebar",
            })),
            AppMenuItem::new(t("menu.pageTheme"), act(Browser::cycle_page_theme))
                .hint(t(page_theme.label_key())),
            AppMenuItem::new(t("lang.label"), act(Browser::toggle_lang)).hint(match lang {
                Lang::En => "English",
                Lang::Ko => "한국어",
            }),
            AppMenuItem::new(t("menu.notifications"), act(Browser::toggle_notifications))
                .hint(t(if notifications { "menu.on" } else { "menu.off" })),
            AppMenuItem::new(t("menu.memory"), act(Browser::toggle_show_memory))
                .hint(t(if show_memory { "menu.on" } else { "menu.off" })),
            AppMenuItem::new(t("menu.bookmarks"), act(Browser::toggle_show_bookmarks)).hint(t(
                if show_bookmarks {
                    "menu.on"
                } else {
                    "menu.off"
                },
            )),
            AppMenuItem::new(t("menu.panelDock"), act(Browser::toggle_panel_dock)).hint(t(
                if panel_docked {
                    "menu.panelDock.docked"
                } else {
                    "menu.panelDock.overlay"
                },
            )),
            AppMenuItem::new(
                t("menu.viewport"),
                act_in(|this, window, cx| this.set_viewport(!this.mobile, window, cx)),
            )
            .hint(t(if mobile {
                "toolbar.viewport.mobile"
            } else {
                "toolbar.viewport.desktop"
            }))
            .sep(),
            AppMenuItem::new(t("menu.viewSource"), act_in(Browser::view_source))
                .title(t("toolbar.viewSource"))
                .sep(),
            AppMenuItem::new(t("import.title"), act(Browser::open_browser_import)),
        ],
    }
}

/// The answer the app gives a page dialog by itself, or `None` to leave it to the
/// user. An answer the agent armed with browser_handle_dialog wins. Otherwise,
/// while an agent drives the page (`auto`), the dialog is answered so its tools do
/// not hang on it: OK for the app's own agents, but an outside agent's confirm or
/// prompt is cancelled. The tool result tells that agent, which asks the user and
/// arms an OK before it repeats the action.
fn agent_dialog_answer(
    armed: Option<(bool, Option<String>)>,
    auto: bool,
    external: bool,
    kind: &str,
) -> Option<(bool, Option<String>)> {
    armed.or_else(|| auto.then(|| (!external || kind == "alert", None)))
}

fn answer_dialog(dialog: SimpleDialog, accept: bool, text: Option<&str>) {
    match dialog {
        SimpleDialog::Prompt(mut prompt) if accept => {
            if let Some(text) = text {
                prompt.set_current_value(text);
            }
            prompt.confirm();
        }
        dialog if accept => dialog.confirm(),
        dialog => dialog.dismiss(),
    }
}

/// Where the page is drawn inside the area the interface gave it: all of it, or
/// in mobile mode a phone-wide column in the middle.
///
/// shortcut: mobile mode keeps the window's height and pixel density, where the
/// TypeScript emulated 390x844 at 3x; add those when a site needs the exact device.
/// The fixed capture viewport from `REVER_SELFCHECK_VIEWPORT="WIDTHxHEIGHT"`, if set and valid.
fn fixed_viewport() -> Option<PhysicalSize<u32>> {
    let raw = std::env::var("REVER_SELFCHECK_VIEWPORT").ok()?;
    let (w, h) = raw.split_once(['x', 'X'])?;
    Some(PhysicalSize::new(
        w.trim().parse().ok()?,
        h.trim().parse().ok()?,
    ))
}

pub fn page_area(bounds: Bounds<Pixels>, mobile: bool) -> Bounds<Pixels> {
    if !mobile {
        return bounds;
    }
    let width = bounds.size.width.min(gpui::px(crate::engine::MOBILE_WIDTH));
    let mut area = bounds;
    area.origin.x += (bounds.size.width - width) / 2.0;
    area.size.width = width;
    area
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::agent::AgentEvent;
    use rever_chat_core::provider_notice::Refusal;

    use chat::{
        EARLIER_LIMIT, QueueEdit, apply_agent_event, draft_text, keep_newest_line,
        leave_conversation, lines_to_messages, note_refusal, queue_cancel_edit, queue_end_edit,
        queue_next, queue_push, queue_reorder, queue_start_edit, queue_take, reveal_step,
        with_earlier,
    };

    const LONG: Duration = Duration::from_secs(3600);
    const AFTER: Duration = TAB_SLEEP_AFTER;

    /// A confirm an outside agent's click raised is never accepted for it: it is
    /// cancelled unless the agent armed an answer. The app's own agents keep OK.
    #[test]
    fn an_outside_agent_never_gets_a_confirm_accepted_by_itself() {
        let ok = Some((true, None));
        let cancel = Some((false, None));
        for kind in ["confirm", "prompt"] {
            assert_eq!(
                agent_dialog_answer(None, true, true, kind),
                cancel,
                "{kind}"
            );
            assert_eq!(agent_dialog_answer(None, true, false, kind), ok, "{kind}");
        }
        assert_eq!(agent_dialog_answer(None, true, true, "alert"), ok);
        // Armed with browser_handle_dialog: that answer, for either caller.
        let armed = Some((true, Some("x".to_owned())));
        assert_eq!(
            agent_dialog_answer(armed.clone(), true, true, "prompt"),
            armed
        );
        assert_eq!(
            agent_dialog_answer(armed.clone(), false, true, "prompt"),
            armed
        );
        // No agent acting, or auto answers off: the user's.
        assert_eq!(agent_dialog_answer(None, false, true, "confirm"), None);
        assert_eq!(agent_dialog_answer(None, false, false, "confirm"), None);
    }

    /// clear_site_data's approval detail reads whole on the pill in both languages:
    /// the cookies of the host on every port, how many its parent domain shares,
    /// then the storage of the exact origin, each within the pill's line limit.
    #[test]
    fn clear_site_data_detail_fits_the_pill_lines() {
        use rever_tools_api::tool::Cookie;
        use rever_ui_menus::handoff_pill::detail_lines;
        let host = "accounts.example.co.kr";
        let cookie = |domain: &str| Cookie {
            domain: domain.to_owned(),
            ..Cookie::default()
        };
        let cookies = [
            cookie(host),
            cookie("example.co.kr"),
            cookie(".example.co.kr"),
        ];
        let all = OriginStorage {
            local: true,
            session: true,
        };
        let detail = rever_tools_page::site_data::approval_detail(
            "https://accounts.example.co.kr:8443",
            host,
            Some(&cookies),
            all,
        );
        assert_eq!(
            detail_lines(Lang::En, &detail),
            [
                "3 cookies of accounts.example.co.kr (all ports)",
                "2 of them are shared with all of example.co.kr",
                "https://accounts.example.co.kr:8443: local and session storage"
            ]
        );
        assert_eq!(
            detail_lines(Lang::Ko, &detail),
            [
                "쿠키: 3개 (accounts.example.co.kr 모든 포트)",
                "공유 쿠키: 2개 (example.co.kr 전체)",
                "스토리지: https://accounts.example.co.kr:8443 (로컬과 세션)"
            ]
        );
        let storage_only = rever_tools_page::site_data::approval_detail(
            "http://127.0.0.1:8099",
            "127.0.0.1",
            None,
            all,
        );
        assert_eq!(
            detail_lines(Lang::En, &storage_only),
            ["http://127.0.0.1:8099: local and session storage"]
        );
        assert_eq!(
            detail_lines(Lang::Ko, &storage_only),
            ["스토리지: http://127.0.0.1:8099 (로컬과 세션)"]
        );
        // A long origin is cut in the middle: its scheme stays on screen.
        let long = rever_tools_page::site_data::approval_detail(
            "http://customer-accounts.service.example.co.kr:8443",
            "customer-accounts.service.example.co.kr",
            None,
            all,
        );
        let lines = detail_lines(Lang::En, &long);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("http://customer"), "{}", lines[0]);
        assert!(lines[0].ends_with("session storage"), "{}", lines[0]);
        assert!(lines[0].chars().count() <= 64, "{}", lines[0]);
    }

    /// Fails when a tool is added without saying whether an external agent may
    /// run it. Add the name to READ_TOOLS, DRIVE_TOOLS, APPROVAL_TOOLS, SEND_TOOLS,
    /// WRITE_TOOLS or USER_ALLOWS_TOOLS in rever-tool-profile/src/external_access.rs.
    #[test]
    fn every_registered_tool_has_an_external_access_class() {
        use rever_tool_profile::external_access::{
            APPROVAL_TOOLS, DRIVE_TOOLS, READ_TOOLS, SEND_TOOLS, USER_ALLOWS_TOOLS, WRITE_TOOLS,
            is_classified,
        };
        let mut names: Vec<String> = tool_registry()
            .defs()
            .into_iter()
            .map(|def| def.name)
            .collect();
        // The control server adds these two itself.
        names.extend(["tool_result_more".to_owned(), "tool_profile_set".to_owned()]);
        let missing: Vec<&String> = names.iter().filter(|name| !is_classified(name)).collect();
        assert!(missing.is_empty(), "no access class: {missing:?}");
        let stale: Vec<&&str> = READ_TOOLS
            .iter()
            .chain(DRIVE_TOOLS)
            .chain(APPROVAL_TOOLS)
            .chain(SEND_TOOLS)
            .chain(WRITE_TOOLS)
            .chain(USER_ALLOWS_TOOLS)
            .filter(|name| !names.iter().any(|known| known == *name))
            .collect();
        assert!(stale.is_empty(), "classified but not registered: {stale:?}");
    }

    #[gpui::test]
    fn mixed_feed_scrolls_to_first_row_and_follows_new_picture_after_resize_and_filter(
        cx: &mut gpui::TestAppContext,
    ) {
        use gpui::{ScrollDelta, ScrollEvent, div, list, point, prelude::*, px, size};
        struct Feed(gpui::ListState);
        impl Render for Feed {
            fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
                list(self.0.clone(), |i, _, _| {
                    div()
                        .h(px(if i % 6 == 0 { 137. } else { 17. }))
                        .w_full()
                        .into_any_element()
                })
                .size_full()
            }
        }
        let cx = cx.add_empty_window();
        let state = new_scan_feed();
        let view = cx.update(|_, cx| cx.new(|_| Feed(state.clone())));
        let draw = |cx: &mut gpui::VisualTestContext, width| {
            cx.draw(point(px(0.), px(0.)), size(px(width), px(200.)), |_, _| {
                view.clone().into_any_element()
            });
        };
        state.reset(180);
        state.set_follow_mode(gpui::FollowMode::Tail);
        draw(cx, 720.);
        for count in [180, 90] {
            if count == 90 {
                // Switching the agent filter resets the list at the same width.
                state.reset(count);
                state.set_follow_mode(gpui::FollowMode::Tail);
            }
            draw(cx, 480.);
            assert!(state.logical_scroll_top().item_ix > 0);
            for delta in [110., -110.] {
                for _ in 0..count / 2 {
                    cx.simulate_event(ScrollEvent {
                        position: point(px(50.), px(100.)),
                        delta: ScrollDelta::Pixels(point(px(0.), px(delta))),
                        ..Default::default()
                    });
                    draw(cx, 480.);
                }
                if delta > 0. {
                    assert_eq!(state.logical_scroll_top().item_ix, 0);
                    assert_eq!(state.bounds_for_item(0).unwrap().top(), px(0.));
                }
            }
            state.splice(count..count, 1);
            draw(cx, 480.);
            let picture = state.bounds_for_item(count).unwrap();
            assert_eq!(picture.size.height, px(137.));
            assert_eq!(picture.bottom(), px(200.));
        }
    }

    fn web_tab(id: u32, url: &str) -> Tab {
        Tab::new(TabId(id), SpaceId(1), url.to_owned(), "".into())
    }

    #[test]
    fn only_what_the_user_opens_or_holds_enters_the_history() {
        use rever_tools_api::handoff::ControlState;
        let visit = |tab: &mut Tab, url: &str| {
            tab.shows(url.to_owned());
            tab.takes_visit()
        };
        let mut users = web_tab(1, "about:blank");
        assert!(visit(&mut users, "https://a.test/"));
        assert!(!users.takes_visit(), "one page is one visit");
        assert!(visit(&mut users, "https://a.test/next"));
        // Asleep and back: a visit only once the tab leaves the page, however often its
        // address is reported.
        users.no_visit = true;
        assert!(!visit(&mut users, "https://a.test/next"));
        assert!(!visit(&mut users, "https://a.test/next"));
        assert!(visit(&mut users, "https://a.test/login"));
        // An agent sends a sleeping tab elsewhere: listed when the page is there.
        users.no_visit = true;
        users.went_to("https://a.test/moved".to_owned());
        assert!(!users.takes_visit());
        assert!(visit(&mut users, "https://a.test/moved/on"));
        // A file that came is no page, however often its address is reported.
        users.shows_file("https://a.test/report.pdf".to_owned());
        assert!(!users.takes_visit());
        assert!(!visit(&mut users, "https://a.test/report.pdf"));
        assert!(visit(&mut users, "https://a.test/moved/on"));

        let mut scans = web_tab(2, "about:blank");
        scans.space = SCAN_SPACE;
        assert!(!visit(&mut scans, "https://a.test/"), "a scan's tab");

        let mut agents = web_tab(3, "about:blank");
        agents.control = tab_control::TabControl::opened(Some(1));
        agents.control.state = Some(ControlState::Agent);
        assert!(!visit(&mut agents, "https://a.test/"), "an agent's tab");
        // One page the user asks for there is theirs, the next one of the agent is not.
        agents.asked = true;
        assert!(visit(&mut agents, "https://a.test/typed"));
        assert!(!visit(&mut agents, "https://a.test/agent"));
        // Taken over: the page on the screen counts, the ones before it do not.
        agents.control.state = Some(ControlState::UserTookOver);
        assert!(agents.takes_visit());
        assert!(!agents.takes_visit());
        assert!(visit(&mut agents, "https://a.test/next"));
    }

    /// Called by the one test that starts Servo.
    pub(crate) fn a_tab_that_wakes_has_its_zoom_and_is_no_new_visit(
        page: &mut crate::engine::tests::Headless,
    ) {
        use crate::engine::tests::answers;
        const NARROW: &str = "String(innerWidth < 300)";
        // The visits of the tab until its page is there and a while longer.
        let visits = |page: &mut crate::engine::tests::Headless, tab: &mut Tab| {
            let (started, mut visits, mut shown) = (Instant::now(), 0, None);
            while shown.is_none_or(|at: Instant| at.elapsed() < Duration::from_millis(500)) {
                assert!(started.elapsed() < Duration::from_secs(10), "no address");
                for event in page.engine.pump() {
                    if let EngineEvent::Url(id, url) = event
                        && id == tab.id
                    {
                        tab.shows(url);
                        visits += usize::from(tab.takes_visit());
                        shown = Some(Instant::now());
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            visits
        };
        // Servo reports the address again for the state and for the frame.
        page.open(
            "<!doctype html><iframe srcdoc=frame></iframe>\
            <script>history.replaceState(1, '')</script>",
        );
        let mut tab = web_tab(page.tab.0, "");
        assert!(visits(page, &mut tab) > 1);
        answers(page, NARROW, "false").unwrap();
        page.engine.set_page_zoom(tab.id, 1.5);
        answers(page, NARROW, "true").unwrap();
        let script = "window.own = 'own'".to_owned();
        page.engine.add_init_script(tab.id, script).unwrap();

        tab.sleep(&mut page.engine);
        assert!(tab.asleep);
        assert!(tab.wake(&mut page.engine, PhysicalSize::new(400, 300)));
        let again = visits(page, &mut tab);
        assert_eq!((again, page.engine.page_zoom(tab.id)), (0, 1.5));
        answers(page, NARROW, "true").unwrap();
        answers(page, "String(window.own)", "own").unwrap();

        let next = Url::parse(&format!("{}?next", tab.url)).unwrap();
        page.engine.load(tab.id, next);
        assert!(visits(page, &mut tab) > 0);
        page.engine.close(tab.id);
    }

    /// Called by the one test that starts Servo, with the tab that stays on the file at `url`.
    pub(crate) fn a_tab_on_a_file_wakes_without_it(
        page: &mut crate::engine::tests::Headless,
        url: &str,
    ) {
        let mut tabs = [web_tab(page.tab.0, url)];
        assert!(tabs[0].finds_file(&page.engine));
        assert!(!tabs[0].finds_file(&page.engine), "found twice");
        let saved = session_json(&tabs, 0);
        assert!(
            !saved.contains("/file") && saved.contains(NEW_TAB_URL),
            "{saved}"
        );
        let [tab] = &mut tabs;
        assert_eq!(tab.url, url, "awake it says what it shows");
        tab.sleep(&mut page.engine);
        assert!(tab.wake(&mut page.engine, PhysicalSize::new(400, 300)));
        assert_eq!((tab.url.as_str(), tab.on_file), (NEW_TAB_URL, false));
    }

    #[test]
    fn a_tab_drops_the_icon_of_a_site_it_left_for_a_page_without_one() {
        let mut tab = web_tab(1, "https://a.test/shop");
        assert!(!tab.icon_is_stale(false));
        let icon = RenderImage::new(vec![Frame::new(RgbaImage::new(1, 1))]);
        tab.favicon = Some(Arc::new(icon));
        tab.favicon_from = "https://a.test/".to_owned();
        for (url, stale) in [
            // The next page of the site has not loaded its icon yet.
            ("https://a.test/cart?id=1", false),
            ("https://b.test/", true),
            // Another app on this computer is another site.
            ("https://a.test:8443/", true),
            ("about:blank", true),
        ] {
            tab.url = url.to_owned();
            assert_eq!(tab.icon_is_stale(false), stale, "{url}");
        }
        // Back to a page that brings its icon before its address: it stays there, and
        // goes when the tab leaves again.
        tab.favicon_from = "https://b.test/".to_owned();
        tab.url = "https://a.test/".to_owned();
        assert!(!tab.icon_is_stale(true));
        tab.url = "https://b.test/".to_owned();
        assert!(!tab.icon_is_stale(true));
        assert!(tab.icon_is_stale(false));
    }

    #[test]
    fn scan_setup_focus_start_and_results_share_one_tab() {
        let mut tabs = vec![web_tab(1, "https://shop.test/")];
        let index = scan_tab(&mut tabs, SpaceId(1), TabKind::ScanSetup, || TabId(2));
        assert_eq!(index, 1);
        for kind in [
            TabKind::for_scan(false),
            TabKind::for_scan(true),
            TabKind::for_scan(false),
        ] {
            let picked = scan_tab(&mut tabs, SpaceId(2), kind, || panic!("duplicate scan tab"));
            assert_eq!(picked, index);
            assert_eq!(tabs.len(), 2);
            let tab = &tabs[picked];
            assert_eq!((tab.id, tab.space, tab.kind), (TabId(2), SpaceId(1), kind));
            assert_eq!(tab.title.as_ref(), "Scan");
            assert!(tab.dormant());
        }
    }

    #[gpui::test]
    fn scan_target_explicit_open_replaces_an_old_pin_but_switching_does_not(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(|cx| {
            let field = cx.new(|cx| TextInput::new("", cx));
            let site = web_tab(1, "https://shop.test/");
            let mut setup = Tab::scan(TabId(2), SpaceId(1));
            setup.kind = TabKind::ScanSetup;
            let mut page = web_tab(3, "http://127.0.0.1:3000/cart?q=1#items");
            page.space = SpaceId(2);
            for source in [redteam::TargetSource::Typed, redteam::TargetSource::Launch] {
                let mut target = redteam::ScanTarget::new(&site);
                target.source = source;
                field.update(cx, |input, cx| input.set_text("pinned", cx));
                target.ask = Some("pinned".to_owned());
                for tab in [&page, &setup] {
                    target.sync(tab, tab.id, true, false, &field, cx);
                }
                target.open_from(&setup, false, &field, cx);
                target.open_from(&web_tab(4, "file:///report.html"), false, &field, cx);
                target.open_from(&page, true, &field, cx);
                assert_eq!(field.read(cx).text(), "pinned");
                assert_eq!(target.ask.as_deref(), Some("pinned"));
                target.open_from(&page, false, &field, cx);
                assert_eq!(field.read(cx).text(), page.url);
                assert!(target.ask.is_none());
                target.sync(&site, site.id, true, false, &field, cx);
                assert_eq!(field.read(cx).text(), site.url);
            }
        });
    }

    #[gpui::test]
    fn scan_target_open_before_the_first_url_follows_only_that_popup(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(|cx| {
            let field = cx.new(|cx| TextInput::new("", cx));
            let site = web_tab(1, "https://shop.test/");
            let mut popup = web_tab(2, "");
            let setup = TabId(3);
            let mut target = redteam::ScanTarget::new(&site);
            target.open_from(&popup, false, &field, cx);
            popup.url = "about:blank".into();
            target.sync(&popup, setup, true, false, &field, cx);
            let other = web_tab(4, "https://other.test/");
            target.sync(&other, setup, true, false, &field, cx);
            assert_eq!(field.read(cx).text(), site.url);
            target.ask = Some(site.url.clone());
            popup.url = "https://new.test/".into();
            target.sync(&popup, setup, true, false, &field, cx);
            assert_eq!(field.read(cx).text(), popup.url);
            assert!(target.ask.is_none());
            assert_eq!(target.session_tab(&[site, popup], 0), Some(TabId(2)));
        });
    }

    #[gpui::test]
    fn scan_target_late_url_respects_newer_input_and_page_choices(cx: &mut gpui::TestAppContext) {
        cx.update(|cx| {
            let field = cx.new(|cx| TextInput::new("", cx));
            let blank = web_tab(1, "about:blank");
            let loaded = web_tab(1, "https://late.test/");
            let page = web_tab(2, "https://other.test/");
            let setup = TabId(3);
            let mut target = redteam::ScanTarget::new(&blank);
            target.source = redteam::TargetSource::Launch;
            field.update(cx, |input, cx| input.set_text("external", cx));
            target.open_from(&blank, false, &field, cx);
            assert_eq!(field.read(cx).text(), "external");
            target.sync(&loaded, setup, true, false, &field, cx);
            assert_eq!(field.read(cx).text(), loaded.url);

            let mut target = redteam::ScanTarget::new(&page);
            target.open_from(&blank, false, &field, cx);
            field.update(cx, |input, cx| input.set_text("manual", cx));
            target.edited("manual");
            target.sync(&loaded, setup, true, false, &field, cx);
            assert_eq!(field.read(cx).text(), "manual");
            target.open_from(&page, false, &field, cx);
            target.open_from(&blank, false, &field, cx);
            target.sync(&page, page.id, true, false, &field, cx);
            target.sync(&loaded, setup, true, false, &field, cx);
            assert_eq!(field.read(cx).text(), page.url);
        });
    }

    #[gpui::test]
    fn scan_setup_redirect_updates_only_the_followed_page_and_cancels_the_ask(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(|cx| {
            let field = cx.new(|cx| TextInput::new("", cx));
            let mut site = web_tab(1, "https://shop.test/");
            let other = web_tab(2, "https://other.test/");
            let setup = TabId(3);
            let mut target = redteam::ScanTarget::new(&site);
            target.sync(&site, site.id, true, false, &field, cx);
            target.ask = Some(site.url.clone());
            target.sync(&other, setup, true, false, &field, cx);
            assert_eq!(target.ask.as_deref(), Some(site.url.as_str()));
            site.url.push_str("redirect");
            target.sync(&site, setup, true, false, &field, cx);
            assert_eq!(field.read(cx).text(), site.url);
            assert!(target.ask.is_none());

            for (source, running) in [
                (redteam::TargetSource::Typed, false),
                (redteam::TargetSource::Launch, false),
                (redteam::TargetSource::Page, true),
            ] {
                target.source = source;
                field.update(cx, |input, cx| input.set_text("pinned", cx));
                target.ask = Some("pinned".to_string());
                target.sync(&site, setup, true, running, &field, cx);
                target.sync(&other, other.id, true, running, &field, cx);
                assert_eq!(field.read(cx).text(), "pinned");
                assert_eq!(target.ask.as_deref(), Some("pinned"));
                target.sync(&site, site.id, true, running, &field, cx);
            }
        });
    }

    #[test]
    fn scan_setup_falls_back_to_the_front_web_page_only_after_the_source_closes() {
        let mut tabs = vec![
            web_tab(1, "https://shop.test/a"),
            web_tab(2, "https://shop.test/b"),
            Tab::scan(TabId(3), SpaceId(1)),
        ];
        let target = redteam::ScanTarget::new(&tabs[1]);
        assert_eq!(target.session_tab(&tabs, 0), Some(TabId(2)));
        tabs.remove(1);
        assert_eq!(target.session_tab(&tabs, 1), Some(TabId(1)));
        tabs.push(web_tab(4, "file:///tmp/report.html"));
        assert_eq!(target.session_tab(&tabs, 2), None);
        assert_eq!(target.session_tab(&tabs, 1), None);
    }

    #[gpui::test]
    fn scan_setup_reopening_from_the_html_report_uses_the_site_session(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(|cx| {
            let field = cx.new(|cx| TextInput::new("", cx));
            let mut tabs = vec![
                web_tab(1, "https://shop.test/"),
                web_tab(2, "file:///tmp/report.html"),
            ];
            let mut target = redteam::ScanTarget::new(&tabs[0]);
            let watch = scan_tab(&mut tabs, SpaceId(1), TabKind::Scan, || TabId(3));
            target.sync(&tabs[1], tabs[1].id, true, false, &field, cx);
            let setup = scan_tab(&mut tabs, SpaceId(1), TabKind::for_scan(false), || panic!());
            assert_eq!(watch, setup);
            assert_eq!(front_web_tab(&tabs, setup), Some(1));
            assert_eq!(field.read(cx).text(), tabs[0].url);
            assert_eq!(target.session_tab(&tabs, setup), Some(tabs[0].id));
            assert_eq!(target.session_tab(&tabs[1..], setup - 1), None);
        });
    }

    #[gpui::test]
    fn scan_setup_reselecting_the_tab_focuses_only_a_visible_ask(cx: &mut gpui::TestAppContext) {
        use crate::scan::ScanPurpose;
        cx.add_empty_window().update(|window, cx| {
            let root = cx.focus_handle();
            let ask = cx.focus_handle();
            let mut target = redteam::ScanTarget::new(&web_tab(1, "https://shop.test/"));
            target.ask = Some("https://shop.test/".to_owned());
            for kind in [TabKind::Client, TabKind::ScanSetup, TabKind::ScanSetup] {
                focus_internal_tab(
                    kind,
                    &root,
                    &ask,
                    target.visible_ask(ScanPurpose::ApiScan),
                    window,
                    cx,
                );
                assert_eq!(ask.is_focused(window), kind == TabKind::ScanSetup);
            }
            focus_internal_tab(
                TabKind::ScanSetup,
                &root,
                &ask,
                target.visible_ask(ScanPurpose::RedTeam),
                window,
                cx,
            );
            assert!(root.is_focused(window));
        });
    }

    #[test]
    fn scan_setup_is_never_restored() {
        let mut tabs = vec![web_tab(1, "https://shop.test/")];
        let index = scan_tab(&mut tabs, SpaceId(1), TabKind::ScanSetup, || TabId(2));
        let (pages, active) = start_pages(None, Some(&session_json(&tabs, index)));
        assert_eq!((pages.len(), active), (1, 0));
        assert_eq!(pages[0].0.as_str(), "https://shop.test/");
    }

    #[test]
    fn scan_target_follows_switches_and_navigation_until_edited() {
        let mut source = redteam::TargetSource::Page;
        let a = web_tab(1, "http://localhost:3000/");
        let mut b = web_tab(2, "https://b.test/");
        assert_eq!(source.page(&a, false), Some("http://localhost:3000/"));
        assert_eq!(source.page(&b, false), Some("https://b.test/"));
        b.url.push_str("next");
        assert_eq!(source.page(&b, false), Some("https://b.test/next"));
        // Even an edit that restores the original address pins the field.
        source.edited(&b.url);
        assert_eq!(source.page(&a, false), None);
        source.edited("");
        assert_eq!(source.page(&a, false), Some(a.url.as_str()));
    }

    #[test]
    fn scan_target_follows_the_neighbour_and_a_popup_as_its_url_changes() {
        let source = redteam::TargetSource::Page;
        let tabs = [web_tab(1, "https://a.test/"), web_tab(2, "https://b.test/")];
        let next =
            space_rules::neighbour_after_close(&tabs.each_ref().map(|t| t.space), 0).unwrap();
        assert_eq!(source.page(&tabs[next], false), Some("https://b.test/"));

        let (space, shown) = popup_place(Some(tabs[next].space), SpaceId(2));
        assert!(shown);
        let mut popup = Tab::new(TabId(3), space, String::new(), "".into());
        assert_eq!(source.page(&popup, false), None);
        // An initial load, a redirect, replaceState, back and forward reuse the same tab.
        for url in [
            "https://a.test/",
            "https://b.test/",
            "https://b.test/new",
            "https://a.test/",
            "https://b.test/new",
        ] {
            popup.url = url.to_owned();
            assert_eq!(source.page(&popup, false), Some(url));
        }
    }

    #[test]
    fn scan_target_catches_up_at_scan_end_only_when_following() {
        let mut tab = web_tab(1, "https://a.test/");
        let mut typed = redteam::TargetSource::Page;
        typed.edited("manual");
        let page = redteam::TargetSource::Page;
        assert_eq!(page.page(&tab, false), Some("https://a.test/"));
        tab.url = "https://b.test/".to_owned();
        assert_eq!(page.page(&tab, true), None);
        assert_eq!(page.page(&tab, false), Some("https://b.test/"));
        assert_eq!(typed.page(&tab, false), None);
        assert_eq!(redteam::TargetSource::Launch.page(&tab, false), None);
    }

    #[test]
    fn scan_target_keeps_the_site_when_the_finished_scan_opens_its_report() {
        let source = redteam::TargetSource::Page;
        let site = web_tab(1, "http://127.0.0.1:3000/");
        let report = web_tab(2, "file:///Users/example/Downloads/apiscan-127.0.0.1.html");
        let target = source.page(&site, false).unwrap();
        assert_eq!(source.page(&report, false).unwrap_or(target), site.url);
    }

    #[test]
    fn scan_target_ignores_non_pages_and_running_or_external_scans() {
        let source = redteam::TargetSource::Page;
        for tab in [
            Tab::scan(TabId(1), SpaceId(1)),
            Tab::client(TabId(2), SpaceId(1)),
            web_tab(3, ""),
            web_tab(4, "about:blank"),
            web_tab(5, "rever://settings"),
            web_tab(6, "file:///tmp/report.html"),
            Tab {
                space: SCAN_SPACE,
                ..web_tab(7, "https://worker.test/")
            },
        ] {
            assert_eq!(source.page(&tab, false), None);
        }
        let tab = web_tab(8, "https://a.test/");
        assert_eq!(source.page(&tab, false), Some(tab.url.as_str()));
        assert_eq!(source.page(&tab, true), None);
        let mut launch = redteam::TargetSource::Launch;
        launch.edited("");
        assert_eq!(launch.page(&tab, false), None);
    }

    /// A page tab, the Client tab, a page tab: the first page tab was used last.
    fn tabs_around_the_client_tab() -> Vec<Tab> {
        let mut tabs = vec![
            web_tab(1, "https://a.test/"),
            Tab::client(TabId(2), SpaceId(1)),
            web_tab(3, "https://b.test/"),
        ];
        tabs[0].used += Duration::from_secs(5);
        tabs
    }

    #[test]
    fn client_tab_has_no_page_to_wake_paint_or_put_to_sleep() {
        let tab = Tab::client(TabId(7), SpaceId(1));
        assert_eq!(
            (tab.kind, tab.url.as_str(), tab.title.as_ref()),
            (TabKind::Client, "", "Client")
        );
        // Not asleep (a sleeping tab is drawn faint and woken when picked), yet it is
        // skipped wherever a page is closed, painted or measured.
        assert!(!tab.asleep);
        assert!(tab.dormant());
        assert!(!sleeps(
            false,
            tab.dormant(),
            LONG,
            false,
            Duration::from_secs(1),
            false,
            false
        ));
        assert!(!web_tab(1, "https://a.test/").dormant());
    }

    #[test]
    fn reopen_goes_back_fifty_closed_tabs_and_starts_with_the_newest() {
        let mut closed = Vec::new();
        for n in 0..CLOSED_TABS + 3 {
            remember_closed(&mut closed, format!("https://a.test/{n}"));
        }
        assert_eq!(closed.len(), CLOSED_TABS);
        assert_eq!(closed[0], "https://a.test/3");
        assert_eq!(closed.pop().unwrap(), "https://a.test/52");
    }

    #[test]
    fn client_tab_is_left_out_of_the_saved_session() {
        let tabs = tabs_around_the_client_tab();
        // The Client tab is the one shown when the session is saved.
        let saved = session_json(&tabs, 1);
        let (pages, active) = start_pages(None, Some(&saved));
        let urls: Vec<&str> = pages.iter().map(|(url, _)| url.as_str()).collect();
        assert_eq!(urls, ["https://a.test/", "https://b.test/"]);
        // The next start shows the page that was in front of it.
        assert_eq!(active, 0);
        let saved = session_json(&tabs, 2);
        assert_eq!(start_pages(None, Some(&saved)).1, 1);
    }

    #[test]
    fn page_in_front_is_the_shown_page_or_the_one_used_last() {
        let tabs = tabs_around_the_client_tab();
        assert_eq!(front_web_tab(&tabs, 2), Some(2));
        assert_eq!(front_web_tab(&tabs, 1), Some(0));
        assert_eq!(front_web_tab(&[Tab::client(TabId(1), SpaceId(1))], 0), None);
    }

    #[test]
    fn address_typed_on_the_client_tab_turns_it_into_a_page_tab() {
        let mut tab = Tab::client(TabId(7), SpaceId(1));
        tab.become_page(&Url::parse("https://a.test/x").unwrap());
        assert_eq!(
            (tab.kind, tab.url.as_str(), tab.title.as_ref()),
            (TabKind::Web, "https://a.test/x", "")
        );
        // Asleep, so that waking it opens the page.
        assert!(tab.asleep);
    }

    fn queue_of(texts: &[&str]) -> (Vec<QueuedMessage>, u64) {
        let mut queue = Vec::new();
        let mut seq = 0;
        for text in texts {
            queue_push(&mut queue, &mut seq, (*text).to_owned());
        }
        (queue, seq)
    }

    fn texts(queue: &[QueuedMessage]) -> Vec<&str> {
        queue.iter().map(|m| m.text.as_str()).collect()
    }

    #[test]
    fn queue_push_hands_out_distinct_rising_ids() {
        let (queue, seq) = queue_of(&["a", "b", "c"]);
        assert_eq!(seq, 3);
        assert_eq!(texts(&queue), ["a", "b", "c"]);
        let ids: Vec<u64> = queue.iter().map(|m| m.id).collect();
        assert_eq!(ids, [0, 1, 2]);
    }

    #[test]
    fn queue_sends_in_enqueue_order() {
        let (mut queue, _) = queue_of(&["first", "second"]);
        assert_eq!(queue_next(&mut queue, &mut None).unwrap().text, "first");
        assert_eq!(queue_next(&mut queue, &mut None).unwrap().text, "second");
        assert!(queue_next(&mut queue, &mut None).is_none());
    }

    fn edit_of(message: &QueuedMessage) -> Option<QueueEdit> {
        Some(QueueEdit {
            id: message.id,
            held: false,
        })
    }

    #[test]
    fn a_queued_message_waits_for_the_end_of_its_edit() {
        let (mut queue, _) = queue_of(&["old text", "second"]);
        let mut edit = edit_of(&queue[0]);
        // A turn ended: neither the old text goes out nor the message behind it.
        assert!(queue_next(&mut queue, &mut edit).is_none());
        assert_eq!(texts(&queue), ["old text", "second"]);
        assert!(queue_end_edit(&mut queue, &mut edit, " new text "));
        assert_eq!(edit, None);
        assert_eq!(queue_next(&mut queue, &mut edit).unwrap().text, "new text");
    }

    #[test]
    fn a_held_message_that_is_cleared_lets_the_next_one_go() {
        let (mut queue, _) = queue_of(&["first", "second"]);
        let mut edit = edit_of(&queue[0]);
        assert!(queue_next(&mut queue, &mut edit).is_none());
        assert!(queue_end_edit(&mut queue, &mut edit, " "));
        assert_eq!(queue_next(&mut queue, &mut edit).unwrap().text, "second");
    }

    #[test]
    fn a_queued_message_keeps_its_words_when_the_edit_is_cancelled() {
        let (mut queue, _) = queue_of(&["old text", "second"]);
        let mut edit = edit_of(&queue[0]);
        assert!(!queue_cancel_edit(&mut edit));
        edit = edit_of(&queue[0]);
        assert!(queue_next(&mut queue, &mut edit).is_none());
        // The turn that ended meanwhile waits for the row: it goes out as it was.
        assert!(queue_cancel_edit(&mut edit));
        assert_eq!(queue_next(&mut queue, &mut edit).unwrap().text, "old text");
    }

    #[test]
    fn a_row_that_is_opened_is_not_sent_when_the_edit_before_it_ends() {
        let (mut queue, _) = queue_of(&["first", "second"]);
        let (first, second) = (queue[0].id, queue[1].id);
        let mut edit = None;
        let opened = queue_start_edit(&mut queue, &mut edit, "", first);
        assert_eq!(opened, (Some("first".to_owned()), false));
        assert!(queue_next(&mut queue, &mut edit).is_none());
        // The first row is cleared, and the pencil opens the second.
        let opened = queue_start_edit(&mut queue, &mut edit, "", second);
        assert_eq!(opened, (Some("second".to_owned()), true));
        assert!(queue_next(&mut queue, &mut edit).is_none());
        assert!(queue_end_edit(&mut queue, &mut edit, "changed"));
        assert_eq!(texts(&queue), ["changed"]);
    }

    #[test]
    fn an_edit_further_down_holds_nothing() {
        let (mut queue, _) = queue_of(&["first", "second"]);
        let mut edit = edit_of(&queue[1]);
        assert_eq!(queue_next(&mut queue, &mut edit).unwrap().text, "first");
        // Nothing waited for it, so the end of the edit starts no turn.
        assert!(!queue_end_edit(&mut queue, &mut edit, "changed"));
        assert_eq!(texts(&queue), ["changed"]);
    }

    #[test]
    fn send_now_takes_the_named_item_and_leaves_order() {
        let (mut queue, _) = queue_of(&["a", "b", "c"]);
        let b = queue[1].id;
        assert_eq!(queue_take(&mut queue, b).unwrap().text, "b");
        assert_eq!(texts(&queue), ["a", "c"]);
        // A second take of the same id finds nothing.
        assert!(queue_take(&mut queue, b).is_none());
    }

    #[test]
    fn reorder_moves_an_item_down_keeping_the_rest() {
        let (mut queue, _) = queue_of(&["a", "b", "c", "d"]);
        let (a, c) = (queue[0].id, queue[2].id);
        queue_reorder(&mut queue, a, c);
        assert_eq!(texts(&queue), ["b", "c", "a", "d"]);
    }

    #[test]
    fn reorder_moves_an_item_up_keeping_the_rest() {
        let (mut queue, _) = queue_of(&["a", "b", "c", "d"]);
        let (b, d) = (queue[1].id, queue[3].id);
        queue_reorder(&mut queue, d, b);
        assert_eq!(texts(&queue), ["a", "d", "b", "c"]);
    }

    #[test]
    fn reorder_is_a_no_op_for_missing_or_equal_ids() {
        let (mut queue, _) = queue_of(&["a", "b"]);
        let a = queue[0].id;
        queue_reorder(&mut queue, a, a);
        queue_reorder(&mut queue, a, 999);
        assert_eq!(texts(&queue), ["a", "b"]);
    }

    #[test]
    fn tool_descriptions_do_not_mention_electron() {
        // The Electron app is gone, so a description that explains itself by
        // Electron's behaviour can only mislead the agent reading it.
        let defs = tool_registry().defs();
        assert!(defs.len() > 150, "only {} tools registered", defs.len());
        for def in defs {
            assert!(!def.description.contains("Electron"), "{}", def.name);
            assert!(!def.description.contains("webContents"), "{}", def.name);
        }
    }

    /// What a profile offers leads an agent to nothing no profile offers: such a call is
    /// refused or answers that this build cannot do it.
    #[test]
    fn an_offered_tool_names_none_that_is_hidden() {
        use rever_tool_profile::tool_profile::{TOOL_BUCKETS, tool_bucket};
        let hidden: Vec<&str> = TOOL_BUCKETS
            .iter()
            .filter(|(_, bucket)| bucket.is_hidden())
            .map(|(name, _)| *name)
            // Every breakpoint tool is hidden.
            .chain(["breakpoint"])
            .collect();
        for def in tool_registry().defs() {
            if tool_bucket(&def.name).is_none_or(|bucket| bucket.is_hidden()) {
                continue;
            }
            let text = format!("{} {}", def.description, def.input_schema);
            for name in &hidden {
                assert!(!text.contains(name), "{} names {name}", def.name);
            }
        }
    }

    #[test]
    fn background_tab_sleeps_after_long_idle() {
        assert!(sleeps(false, false, LONG, false, AFTER, false, false));
    }

    #[test]
    fn viewed_tab_does_not_sleep_even_after_long_idle() {
        assert!(!sleeps(true, false, LONG, false, AFTER, false, false));
    }

    #[test]
    fn recently_used_tab_does_not_sleep() {
        let idle = TAB_SLEEP_AFTER - Duration::from_secs(1);
        assert!(!sleeps(false, false, idle, false, AFTER, false, false));
    }

    #[test]
    fn no_tab_sleeps_while_agent_or_scan_is_working() {
        assert!(!sleeps(false, false, LONG, true, AFTER, false, false));
    }

    #[test]
    fn tab_just_touched_by_tool_is_under_agent_work() {
        let now = Instant::now();
        assert!(agent_on_tab(Some(now), None, false, now));
    }

    #[test]
    fn tab_touched_long_ago_or_never_is_not_under_work() {
        let now = Instant::now();
        assert!(!agent_on_tab(None, None, false, now));
        assert!(!agent_on_tab(Some(now), None, false, now + AGENT_RECENT));
    }

    #[test]
    fn tab_touched_this_turn_stays_under_work_while_chat_turn_runs() {
        let turn = Instant::now();
        let touched = turn + Duration::from_secs(1);
        let later = touched + Duration::from_secs(600);
        assert!(agent_on_tab(Some(touched), Some(turn), false, later));
        // 지난 턴에 건드린 탭은 이번 턴의 것이 아니다.
        assert!(!agent_on_tab(Some(turn), Some(touched), false, later));
    }

    #[test]
    fn tab_owned_by_scan_worker_is_under_work_even_untouched() {
        assert!(agent_on_tab(None, None, true, Instant::now()));
    }

    fn idle(seconds: u64) -> TabState {
        TabState {
            shown: false,
            asleep: false,
            agent: false,
            idle: Duration::from_secs(seconds),
            typed: false,
            held: false,
        }
    }

    const MB: u64 = 1024 * 1024;

    #[test]
    fn a_tab_left_within_a_minute_stays_awake_over_budget() {
        let tabs = [idle(5), idle(59)];
        assert_eq!(over_budget_victim(&tabs, 3_000 * MB, 1_536 * MB), None);
    }

    #[test]
    fn puts_no_tab_to_sleep_within_budget() {
        let tabs = [idle(600), idle(30)];
        assert_eq!(over_budget_victim(&tabs, 1_000 * MB, 1_536 * MB), None);
    }

    #[test]
    fn over_budget_puts_longest_idle_background_tab_to_sleep() {
        let tabs = [idle(30), idle(600), idle(120)];
        assert_eq!(over_budget_victim(&tabs, 2_000 * MB, 1_536 * MB), Some(1));
    }

    #[test]
    fn shown_agent_and_asleep_tabs_not_put_to_sleep_even_over_budget() {
        let tabs = [
            TabState {
                shown: true,
                ..idle(900)
            },
            TabState {
                agent: true,
                ..idle(800)
            },
            TabState {
                asleep: true,
                ..idle(700)
            },
            idle(90),
        ];
        assert_eq!(over_budget_victim(&tabs, 3_000 * MB, 1_536 * MB), Some(3));
        assert_eq!(over_budget_victim(&tabs[..3], 3_000 * MB, 1_536 * MB), None);
    }

    #[test]
    fn a_tab_with_typed_text_is_the_last_memory_victim() {
        let typed = |seconds| TabState {
            typed: true,
            ..idle(seconds)
        };
        let victim = |tabs: &[TabState]| over_budget_victim(tabs, 3_000 * MB, 1_536 * MB);
        assert_eq!(victim(&[typed(900), idle(90), typed(600)]), Some(1));
        // The other tab is free in a moment: the text is not lost for that.
        assert_eq!(victim(&[typed(900), idle(5)]), None);
        // Nobody can take the others, so the longest idle one with text goes.
        let shown = TabState {
            shown: true,
            ..idle(0)
        };
        let asleep = TabState {
            asleep: true,
            ..idle(700)
        };
        let agent = TabState {
            agent: true,
            ..idle(800)
        };
        let left = [typed(90), shown, typed(600), asleep, agent];
        assert_eq!(victim(&left), Some(2));
        assert_eq!(victim(&[typed(5), shown]), None);
    }

    #[test]
    fn a_tab_the_user_holds_is_taken_for_memory_after_all_others() {
        let held = |seconds| TabState {
            held: true,
            ..idle(seconds)
        };
        let typed = TabState {
            typed: true,
            ..idle(90)
        };
        let victim = |tabs: &[TabState]| over_budget_victim(tabs, 3_000 * MB, 1_536 * MB);
        assert_eq!(victim(&[held(900), idle(90), typed]), Some(1));
        assert_eq!(victim(&[held(900), typed]), Some(1));
        assert_eq!(victim(&[held(900), idle(5)]), None);
        assert_eq!(victim(&[held(90), held(900)]), Some(1));
        assert_eq!(
            critical_victims(vec![held(900), typed, idle(90)], &[], false),
            [2]
        );
    }

    #[test]
    fn critical_pressure_takes_typed_text_only_when_no_other_tab_can_sleep() {
        let typed = |seconds| TabState {
            typed: true,
            ..idle(seconds)
        };
        let critical_victims = |tabs| critical_victims(tabs, &[], false);
        assert_eq!(critical_victims(vec![idle(90), idle(5), idle(600)]), [2, 0]);
        assert_eq!(
            critical_victims(vec![typed(900), idle(90), idle(600)]),
            [2, 1]
        );
        assert_eq!(critical_victims(vec![typed(90), typed(900)]), [1]);
        assert!(critical_victims(vec![typed(900), idle(5)]).is_empty());
        // One that is asked for its text now waits for the answer, and goes with the next look.
        let asked = [typed(90), typed(900)];
        assert!(super::critical_victims(asked.to_vec(), &[0, 1], false).is_empty());
        assert_eq!(super::critical_victims(asked.to_vec(), &[], false), [1]);
        // It has text, and others went at the first look: their memory may be enough.
        assert!(super::critical_victims(vec![typed(900)], &[], true).is_empty());
        let answered = vec![typed(900), idle(90)];
        assert_eq!(super::critical_victims(answered, &[], true), [1]);
    }

    #[test]
    fn pointer_input_waits_for_a_frame_of_a_tab_that_does_not_paint() {
        use rever_tools_api::tool::Input;
        let wheel = bridge::input_events(
            &Input::Wheel {
                x: 10.0,
                y: 10.0,
                dx: 0.0,
                dy: 100.0,
            },
            1.0,
        );
        let key = bridge::input_events(
            &Input::Key {
                key: "Enter".to_owned(),
            },
            1.0,
        );
        // Servo would drop the wheel: the hidden webview is not hit tested.
        assert!(input_waits_for_frame(&wheel, false, false));
        assert!(!input_waits_for_frame(&wheel, true, false));
        // A key reaches a hidden page, unless input before it still waits.
        assert!(!input_waits_for_frame(&key, false, false));
        assert!(input_waits_for_frame(&key, true, true));
    }

    #[test]
    fn slows_only_tabs_no_agent_drives_in_a_window_without_focus() {
        let shown = TabState {
            shown: true,
            ..idle(0)
        };
        let agent = TabState {
            agent: true,
            ..shown
        };
        assert!(slows(&shown, false, false));
        assert!(!slows(&shown, true, false));
        assert!(!slows(&agent, false, false));
        assert!(!slows(&shown, false, true), "its input waits for a frame");
    }

    #[test]
    fn paints_only_shown_tabs_and_agent_tabs() {
        let shown = TabState {
            shown: true,
            ..idle(0)
        };
        let agent = TabState {
            agent: true,
            ..idle(0)
        };
        assert!(paints(&shown, false));
        assert!(paints(&agent, false));
        assert!(!paints(&idle(0), false));
        // A covered window: only the agent's tab keeps painting.
        assert!(!paints(&shown, true));
        assert!(paints(&agent, true));
    }

    #[test]
    fn budget_can_be_set_by_env_var_and_invalid_value_is_default() {
        assert_eq!(memory_budget(None), DEFAULT_MEMORY_BUDGET);
        assert_eq!(memory_budget(Some("2048")), 2_048 * MB);
        assert_eq!(memory_budget(Some("lots")), DEFAULT_MEMORY_BUDGET);
        assert_eq!(memory_budget(Some("0")), DEFAULT_MEMORY_BUDGET);
    }

    #[test]
    fn unpainted_tab_screenshot_answers_on_new_frame_or_timeout() {
        assert!(!shot_ready(false, Duration::from_millis(100)));
        assert!(shot_ready(true, Duration::from_millis(100)));
        assert!(shot_ready(false, SHOT_WAIT));
    }

    #[test]
    fn a_tab_the_user_holds_does_not_sleep() {
        assert!(!sleeps(false, false, LONG, false, AFTER, true, false));
    }

    #[test]
    fn a_tab_with_typed_text_does_not_sleep_when_idle() {
        let asleep = |typed| sleeps(false, false, LONG, false, AFTER, false, typed);
        assert!(!asleep(true));
        assert!(asleep(false));
    }

    #[test]
    fn does_not_put_already_asleep_tab_to_sleep_again() {
        assert!(!sleeps(false, true, LONG, false, AFTER, false, false));
    }

    #[test]
    fn startup_reopens_last_tabs_and_opens_url_arg_beside_them() {
        let saved = r#"{"tabs":[{"url":"https://a.test/","title":"A"},{"url":"not a url"},{"url":"https://c.test/x","title":"C"}],"activeIndex":2}"#;
        let urls = |pages: &[(Url, String)]| -> Vec<String> {
            pages.iter().map(|(url, _)| url.to_string()).collect()
        };
        // 지난번 탭: 읽을 수 없는 주소는 빼고, 보던 탭을 그대로 고른다.
        let (pages, active) = start_pages(None, Some(saved));
        assert_eq!(urls(&pages), ["https://a.test/", "https://c.test/x"]);
        assert_eq!((active, pages[1].1.as_str()), (1, "C"));
        // The address opens beside them and is shown. Alone it took their place, also in
        // what is saved.
        let asked = Url::parse("https://asked.test/").unwrap();
        let (pages, active) = start_pages(Some(asked.clone()), Some(saved));
        assert_eq!(
            urls(&pages),
            ["https://a.test/", "https://c.test/x", "https://asked.test/"]
        );
        assert_eq!(active, 2);
        let (pages, active) = start_pages(Some(asked), None);
        assert_eq!(
            (urls(&pages), active),
            (vec!["https://asked.test/".to_owned()], 0)
        );
        // 저장된 것이 없거나 쓸 수 없으면 빈 탭이다.
        for nothing in [None, Some("{}"), Some(r#"{"tabs":[{"url":"??"}]}"#)] {
            let (pages, active) = start_pages(None, nothing);
            assert_eq!((urls(&pages), active), (vec!["about:blank".to_owned()], 0));
        }
        // 보던 탭 번호가 범위를 넘으면 마지막 탭이다.
        let far =
            r#"{"tabs":[{"url":"https://a.test/"},{"url":"https://b.test/"}],"activeIndex":9}"#;
        assert_eq!(start_pages(None, Some(far)).1, 1);
    }

    #[test]
    fn the_url_arg_leaves_the_saved_spaces_whole() {
        let saved = r#"{"names":["one","two"],"of":[0,1,1],"current":1}"#;
        let spaces = start_spaces(Some(saved), 4, true);
        assert_eq!(spaces.names, ["one", "two"]);
        assert_eq!((spaces.of, spaces.current), (vec![0, 1, 1, 1], 1));
        // Nothing was saved.
        assert_eq!(start_spaces(None, 1, true).of, [0]);
        assert_eq!(start_spaces(Some(saved), 3, false).of, [0, 1, 1]);
    }

    // The first save took the place of a list that was never read.
    #[test]
    fn a_saved_list_that_cannot_be_read_is_kept() {
        use rever_ui_state::Storage as _;
        let storage = rever_ui_state::MemoryStorage::new();
        let unread = || storage.get(UNREAD_TABS_KEY);
        assert_eq!(saved_tabs(&storage), None);
        let empty = session_json(&[], 0);
        for readable in ["", &empty, r#"{"tabs":[{"url":"https://a.test/"}]}"#] {
            storage.set(TABS_KEY, readable).unwrap();
            saved_tabs(&storage);
            assert_eq!(unread(), None, "{readable}");
        }
        for unreadable in [
            r#"{"windows":[{"tabs":[{"url":"https://a.test/"}]}]}"#,
            r#"{"tabs":[{"url":"https://a.test/"},{"url":"no address"}]}"#,
        ] {
            storage.set(TABS_KEY, unreadable).unwrap();
            let pages = start_pages(None, saved_tabs(&storage).as_deref()).0;
            assert_eq!(pages.len(), 1);
            storage.set(TABS_KEY, &empty).unwrap();
            assert_eq!(unread().as_deref(), Some(unreadable));
        }
    }

    #[test]
    fn inline_scripts_of_a_page_become_script_entries() {
        let html =
            "<head>\n<script>const A = 1;</script>\n<script src=\"/a.js\"></script>\n</head>";
        let patches = inline_script_patches("7", "http://h.test/#top", 200, html);
        assert_eq!(patches.len(), 1);
        let script = &patches[0];
        assert_eq!(script.request_id, "7.inline-1");
        assert_eq!(
            script.url.as_deref(),
            Some("http://h.test/#inline-script-1-L2")
        );
        assert_eq!(script.resource_type.as_deref(), Some("Script"));
        assert_eq!(script.response_body.as_deref(), Some("const A = 1;"));
    }

    #[test]
    fn a_page_keeps_at_most_its_first_inline_scripts() {
        let html = "<script>a()</script>\n".repeat(MAX_INLINE_SCRIPTS + 5);
        let patches = inline_script_patches("7", "http://h.test/", 200, &html);
        assert_eq!(patches.len(), MAX_INLINE_SCRIPTS);
    }

    fn tap_request(id: &str, tab: Option<u64>) -> NetworkTapEvent {
        NetworkTapEvent::Request {
            id: id.to_owned(),
            url: "http://127.0.0.1:8099/login".parse().unwrap(),
            method: http::Method::POST,
            headers: http::HeaderMap::new(),
            body: b"code=1".to_vec(),
            body_truncated: false,
            destination: String::new(),
            webview_id: tab,
        }
    }

    #[test]
    fn a_binary_upload_is_recorded_byte_for_byte() {
        let store = Mutex::new(TrafficStore::default());
        let sent = b"--b\r\nname=\"f\"\r\n\r\n\x89PNG\0\xff\xfe\r\n--b--".to_vec();
        let mut request = tap_request("up", Some(7));
        if let NetworkTapEvent::Request { body, .. } = &mut request {
            *body = sent.clone();
        }
        let held = handoff::HeldTabs::default();
        record(&store, &held, &DownloadState::default(), request);
        let store = store.lock().unwrap();
        let row = store.get("up").unwrap();
        assert_eq!(row.request_bytes().as_deref(), Some(sent.as_slice()));
        assert_eq!(row.check_body_is_whole(), Ok(()));
    }

    #[test]
    fn a_text_the_engine_cut_inside_a_character_stays_text() {
        let store = Mutex::new(TrafficStore::default());
        let mut request = tap_request("cut", Some(7));
        if let NetworkTapEvent::Request {
            body,
            body_truncated,
            ..
        } = &mut request
        {
            // The first two bytes of a Korean syllable.
            *body = b"{\"name\":\"\xed\x95".to_vec();
            *body_truncated = true;
        }
        let held = handoff::HeldTabs::default();
        record(&store, &held, &DownloadState::default(), request);
        let store = store.lock().unwrap();
        let row = store.get("cut").unwrap();
        assert_eq!(row.request_post_data.as_deref(), Some("{\"name\":\""));
        assert_eq!(row.request_post_data_base64, None);
        assert!(row.check_body_is_whole().is_err());
    }

    /// A request a rule held and let go has one row, before and after the engine sends it:
    /// the list, the map and the agent know it by that id.
    #[test]
    fn a_request_a_rule_let_go_is_recorded_in_its_own_row() {
        let store = Mutex::new(TrafficStore::default());
        let (held, downloads) = (handoff::HeldTabs::default(), DownloadState::default());
        held.lock().unwrap().insert(7);
        let noted = RequestPatch {
            request_id: "servo-1".to_owned(),
            url: Some("http://127.0.0.1:8099/login".to_owned()),
            method: Some("POST".to_owned()),
            tab_id: Some(7),
            ..RequestPatch::default()
        };
        note_answered(&store, &held, noted);
        // The user gave the tab back. What they typed stays theirs.
        held.lock().unwrap().clear();
        let went = RequestPatch {
            request_id: "servo-1".to_owned(),
            let_go: Some(traffic::LetGo::OnItsWay(now_ms())),
            ..RequestPatch::default()
        };
        store.lock().unwrap().upsert(went, 1);
        record(&store, &held, &downloads, tap_request("40", Some(7)));
        let answer = binary_answer("40", "application/json", b"{}".to_vec());
        record(&store, &held, &downloads, answer);
        let store = store.lock().unwrap();
        assert_eq!(store.len(), 1);
        let row = store.get("servo-1").unwrap();
        assert_eq!(row.request_post_data.as_deref(), Some("code=1"));
        assert_eq!((row.status, row.user_held), (Some(200), true));
        assert!(!row.kept_back());
    }

    /// An answer of `body` as `kind` to the request `id`.
    fn binary_answer(id: &str, kind: &'static str, body: Vec<u8>) -> NetworkTapEvent {
        let mut headers = http::HeaderMap::new();
        headers.insert("Content-Type", http::HeaderValue::from_static(kind));
        NetworkTapEvent::Response {
            id: id.to_owned(),
            url: "http://127.0.0.1:8099/login".parse().unwrap(),
            status: 200,
            headers,
            body,
        }
    }

    #[test]
    fn a_binary_answer_over_the_limit_is_marked_as_cut() {
        let store = Mutex::new(TrafficStore::default());
        let held = handoff::HeldTabs::default();
        let downloads = DownloadState::default();
        for (id, bytes) in [("fits", 0), ("cut", 1)] {
            let body = vec![0; traffic::MAX_BINARY_BODY_BYTES + bytes];
            record(&store, &held, &downloads, tap_request(id, Some(7)));
            let answer = binary_answer(id, "application/wasm", body);
            record(&store, &held, &downloads, answer);
        }
        let store = store.lock().unwrap();
        let mark = |id: &str| store.get(id).unwrap().response_body_truncated;
        assert_eq!((mark("fits"), mark("cut")), (None, Some(true)));
        let whole = Some(traffic::MAX_BINARY_BODY_BYTES as u64 + 1);
        assert_eq!(store.get("cut").unwrap().encoded_data_length, whole);
    }

    #[test]
    fn an_answer_to_a_cleared_request_makes_no_row() {
        let store = Mutex::new(TrafficStore::default());
        let held = handoff::HeldTabs::default();
        let downloads = DownloadState::default();
        record(&store, &held, &downloads, tap_request("slow", Some(7)));
        store.lock().unwrap().clear();
        let answer = || binary_answer("slow", "application/json", b"{}".to_vec());
        record(&store, &held, &downloads, answer());
        assert!(store.lock().unwrap().is_empty());
        // The answer to a request that is there finds it.
        record(&store, &held, &downloads, tap_request("slow", Some(7)));
        record(&store, &held, &downloads, answer());
        let store = store.lock().unwrap();
        let row = store.get("slow").unwrap();
        assert_eq!((row.method.as_str(), row.status), ("POST", Some(200)));
    }

    #[test]
    fn a_held_tabs_capture_is_stored_already_marked() {
        // Marked under the lock it is stored with, so no reader sees it unmarked.
        let store = Mutex::new(TrafficStore::default());
        let held = handoff::HeldTabs::default();
        held.lock().unwrap().insert(7);
        let downloads = DownloadState::default();
        record(&store, &held, &downloads, tap_request("held", Some(7)));
        record(&store, &held, &downloads, tap_request("other", Some(8)));
        // Sent by no tab while one is held: it may be the user's, so it is marked.
        record(&store, &held, &downloads, tap_request("beacon", None));
        let opened = NetworkTapEvent::WebSocketOpened {
            id: "ws".to_owned(),
            url: "ws://127.0.0.1:8099/ws".parse().unwrap(),
            webview_id: Some(7),
        };
        record_ws(&store, &held, opened);
        let store = store.lock().unwrap();
        let marked = |id: &str| store.get(id).unwrap().user_held;
        assert!(marked("held"));
        assert!(marked("ws"));
        assert!(marked("beacon"));
        assert!(!marked("other"));
    }

    #[test]
    fn a_dialog_names_the_tab_that_opened_it_and_not_the_shown_one() {
        // The user holds the shown tab; an agent tab behind it opens an alert.
        let shown = Tab::new(
            TabId(1),
            SpaceId(0),
            "https://bank.test/verify?code=MARKER".to_owned(),
            "".into(),
        );
        let agent = Tab::new(
            TabId(2),
            SpaceId(0),
            "https://shop.test/".to_owned(),
            "".into(),
        );
        let record = dialog_record(&[shown, agent], TabId(2), "alert", "Saved", false);
        assert_eq!(record.url, "https://shop.test/");
        assert!(!serde_json::to_string(&record).unwrap().contains("MARKER"));
    }

    #[test]
    fn a_request_an_intercept_rule_answered_on_a_held_tab_is_marked() {
        let store = Mutex::new(TrafficStore::default());
        let held = handoff::HeldTabs::default();
        held.lock().unwrap().insert(7);
        let answered = |id: &str, tab| RequestPatch {
            request_id: id.to_owned(),
            url: Some("http://127.0.0.1:8099/login?code=1".to_owned()),
            tab_id: tab,
            ..RequestPatch::default()
        };
        note_answered(&store, &held, answered("servo-1", Some(7)));
        note_answered(&store, &held, answered("servo-2", Some(8)));
        let store = store.lock().unwrap();
        assert!(store.get("servo-1").unwrap().user_held);
        assert!(!store.get("servo-2").unwrap().user_held);
    }

    /// A top-level page load of tab 7 and its answer, an attachment or a page with
    /// an inline script.
    fn page_load(id: &str, attachment: bool) -> (NetworkTapEvent, NetworkTapEvent) {
        let url = "http://127.0.0.1:8099/statement?code=1";
        let request = NetworkTapEvent::Request {
            id: id.to_owned(),
            url: url.parse().unwrap(),
            method: http::Method::GET,
            headers: http::HeaderMap::new(),
            body: Vec::new(),
            body_truncated: false,
            destination: "Document".to_owned(),
            webview_id: Some(7),
        };
        let mut headers = http::HeaderMap::new();
        let (kind, body) = if attachment {
            headers.insert(
                "Content-Disposition",
                http::HeaderValue::from_static("attachment; filename=\"s.pdf\""),
            );
            ("application/pdf", b"%PDF".to_vec())
        } else {
            ("text/html", b"<script>var otp = 1;</script>".to_vec())
        };
        headers.insert("Content-Type", http::HeaderValue::from_static(kind));
        let response = NetworkTapEvent::Response {
            id: id.to_owned(),
            url: url.parse().unwrap(),
            status: 200,
            headers,
            body,
        };
        (request, response)
    }

    #[test]
    fn a_download_or_inline_script_answered_after_continue_keeps_the_mark() {
        let store = Mutex::new(TrafficStore::default());
        let held = handoff::HeldTabs::default();
        let downloads = DownloadState::default();
        // Nothing is written to the Downloads folder.
        downloads.set_ask_where_to_save(true);
        let (file, file_answer) = page_load("file", true);
        let (page, page_answer) = page_load("page", false);
        held.lock().unwrap().insert(7);
        record(&store, &held, &downloads, file);
        record(&store, &held, &downloads, page);
        // The user presses Continue before the answers land.
        held.lock().unwrap().clear();
        record(&store, &held, &downloads, file_answer);
        record(&store, &held, &downloads, page_answer);
        assert!(downloads.list(10)[0].user_held);
        let store = store.lock().unwrap();
        assert!(store.get("page.inline-1").unwrap().user_held);
    }

    #[test]
    fn a_download_sends_one_toast() {
        let dir = std::env::temp_dir().join(format!("rever-toast-{}", std::process::id()));
        for state in ["completed", "interrupted"] {
            let _ = std::fs::remove_dir_all(&dir);
            let saved = state == "completed";
            if !saved {
                // A file where the folder should be: nothing can be saved.
                std::fs::write(&dir, "").unwrap();
            }
            let downloads = DownloadState::in_dir(dir.clone());
            let (commands, mut queue) = futures::channel::mpsc::unbounded();
            let (wake, _woken) = futures::channel::mpsc::unbounded();
            let loads = crate::page_loads::PageLoads::default();
            let browser = Arc::new(bridge::AppBrowser::new(commands, wake, loads));
            announce_downloads(&downloads, browser);

            let store = Mutex::new(TrafficStore::default());
            let held = handoff::HeldTabs::default();
            for (id, attachment) in [("file", true), ("unchanged", true), ("page", false)] {
                let (request, mut answer) = page_load(id, attachment);
                if let NetworkTapEvent::Response { status, body, .. } = &mut answer
                    && id == "unchanged"
                {
                    // The file is in the cache: the server sends its headers alone.
                    *status = 304;
                    body.clear();
                }
                record(&store, &held, &downloads, request);
                record(&store, &held, &downloads, answer);
            }
            let Ok(bridge::Command::DownloadEnded(ended)) = queue.try_recv() else {
                panic!("no toast for a download that was {state}");
            };
            assert_eq!(ended.tab, Some(7));
            let file = dir.join("s.pdf");
            let save_path = if saved {
                file.to_string_lossy().into_owned()
            } else {
                String::new()
            };
            let download = Download {
                id: 1,
                filename: "s.pdf".to_owned(),
                state: state.to_owned(),
                save_path,
            };
            assert_eq!(download_notice(ended), PageEvent::Download { download });
            assert!(queue.try_recv().is_err(), "a second toast");
            // What the button of the toast shows.
            assert_eq!(downloads.saved_file(1), saved.then_some(file));
        }
        std::fs::remove_file(&dir).unwrap();
    }

    #[test]
    fn the_user_hears_of_downloads_no_agent_or_scan_started() {
        use rever_tools_api::handoff::ControlState;
        let start = Instant::now();
        let at = |seconds| Some(start + Duration::from_secs(seconds));
        let mut tab = web_tab(1, "https://a.test/");
        assert!(tells_of_downloads(&tab));
        // An agent reads the page, in a turn that goes on.
        tab.agent_acted = at(9);
        assert!(tells_of_downloads(&tab), "the user clicked while it read");
        tab.agent_did = at(3);
        assert!(!tells_of_downloads(&tab), "an agent clicked");
        tab.user_did = at(5);
        assert!(tells_of_downloads(&tab), "the user clicked after it");
        tab.agent_did = at(600);
        assert!(!tells_of_downloads(&tab), "the agent again");
        tab.user_did = at(700);
        tab.space = SCAN_SPACE;
        assert!(!tells_of_downloads(&tab), "a scan's tab");
        let mut agents = web_tab(2, "https://a.test/");
        agents.control = tab_control::TabControl::opened(Some(1));
        assert!(!tells_of_downloads(&agents), "an outside agent's tab");
        // The window a click of the agent opened, in a tab of the user's.
        tab.space = SpaceId(1);
        tab.agent_did = at(900);
        let mut window = web_tab(3, "https://a.test/file");
        window.comes_from(&tab);
        assert!(!tells_of_downloads(&window), "the agent opened it");
        assert_eq!(window.control.popup_from, 1);
        // Handed over, it is the user who downloads there.
        agents.control.state = Some(ControlState::UserTookOver);
        assert!(tells_of_downloads(&agents));
    }

    fn sent_as(id: &str, method: &str, path: &str, destination: &str) -> NetworkTapEvent {
        let method: http::Method = method.parse().unwrap();
        let reads = only_reads(method.as_str());
        NetworkTapEvent::Request {
            id: id.to_owned(),
            url: format!("http://127.0.0.1:8099{path}").parse().unwrap(),
            method,
            headers: http::HeaderMap::new(),
            body: if reads {
                Vec::new()
            } else {
                b"note=x".to_vec()
            },
            body_truncated: false,
            destination: destination.to_owned(),
            webview_id: Some(1),
        }
    }

    /// An answer as the engine reports it: `first` is where its redirects began.
    fn answered_at(id: &str, status: u16, first: &str) -> NetworkTapEvent {
        NetworkTapEvent::Response {
            id: id.to_owned(),
            url: format!("http://127.0.0.1:8099{first}").parse().unwrap(),
            status,
            headers: http::HeaderMap::new(),
            body: Vec::new(),
        }
    }

    /// `METHOD path status` of every row of a tab that sent and got `events`, by id.
    fn rows_after(events: Vec<NetworkTapEvent>) -> Vec<(String, String)> {
        let store = Mutex::new(TrafficStore::default());
        let held = handoff::HeldTabs::default();
        for event in events {
            record(&store, &held, &DownloadState::default(), event);
        }
        let store = store.lock().unwrap();
        let mut rows: Vec<_> = store
            .live_snapshot()
            .iter()
            .map(|row| {
                let path = row.url.trim_start_matches("http://127.0.0.1:8099");
                let status = row.status.unwrap_or_default();
                let sent = row.request_post_data.as_deref().unwrap_or_default();
                let line = format!("{} {path} {status} {sent}", row.method);
                (row.request_id.clone(), line.trim_end().to_owned())
            })
            .collect();
        rows.sort();
        rows
    }

    /// The row of a chain of reads keeps the address of its link, and who answered is known.
    #[test]
    fn a_row_knows_where_its_redirects_ended() {
        for (kind, second) in [("None", "7"), ("Document", "8")] {
            let sent = |id, path| sent_as(id, "GET", path, kind);
            // The answer that leads on can be read to its end after the next request left.
            for late in [false, true] {
                let mut events = vec![sent("7", "/auth"), sent(second, "/sign-in")];
                events.insert(if late { 2 } else { 1 }, answered_at("7", 302, "/auth"));
                events.push(answered_at(second, 429, "/auth"));
                let store = Mutex::new(TrafficStore::default());
                for event in events {
                    record(
                        &store,
                        &handoff::HeldTabs::default(),
                        &DownloadState::default(),
                        event,
                    );
                }
                let store = store.lock().unwrap();
                let row = store.get(second).unwrap();
                let at = |path: &str| format!("http://127.0.0.1:8099{path}");
                assert_eq!((row.status, &row.url), (Some(429), &at("/auth")), "{kind}");
                assert_eq!(row.went_to, Some(at("/sign-in")), "{kind} {late}");
            }
        }
    }

    fn row(id: &str, line: &str) -> (String, String) {
        (id.to_owned(), line.to_owned())
    }

    #[test]
    fn a_post_keeps_its_row_when_its_answer_leads_elsewhere() {
        // The hops of a fetch share one id. An answer may be read to its end before or
        // after the next hop is asked for.
        assert_eq!(
            rows_after(vec![
                sent_as("7", "POST", "/notes", "None"),
                sent_as("7", "GET", "/notes/12", "None"),
                answered_at("7", 200, "/notes"),
                answered_at("7", 303, "/notes"),
            ]),
            [
                row("7", "POST /notes 303 note=x"),
                row("7.hop2", "GET /notes/12 200")
            ]
        );
        // A chain of three, and one that leads back to its own address.
        assert_eq!(
            rows_after(vec![
                sent_as("7", "POST", "/a", "None"),
                answered_at("7", 307, "/a"),
                sent_as("7", "POST", "/b", "None"),
                answered_at("7", 303, "/a"),
                sent_as("7", "GET", "/a", "None"),
                answered_at("7", 200, "/a"),
            ]),
            [
                row("7", "POST /a 307 note=x"),
                row("7.hop2", "POST /b 303 note=x"),
                row("7.hop3", "GET /a 200")
            ]
        );
    }

    #[test]
    fn the_page_behind_a_form_post_keeps_its_own_address() {
        // Each hop of a page load has an id of its own.
        assert_eq!(
            rows_after(vec![
                sent_as("7", "POST", "/desk", "Document"),
                answered_at("7", 303, "/desk"),
                sent_as("8", "GET", "/desk/export.csv", "Document"),
                answered_at("8", 200, "/desk"),
            ]),
            [
                row("7", "POST /desk 303 note=x"),
                row("8", "GET /desk/export.csv 200")
            ]
        );
        // A form whose address moved is sent again to the new one.
        assert_eq!(
            rows_after(vec![
                sent_as("7", "POST", "/old", "Document"),
                answered_at("7", 308, "/old"),
                sent_as("8", "POST", "/new", "Document"),
                answered_at("8", 200, "/old"),
            ]),
            [
                row("7", "POST /old 308 note=x"),
                row("8", "POST /new 200 note=x")
            ]
        );
    }

    #[test]
    fn a_link_that_was_posted_to_before_stays_at_its_own_address() {
        let before = |kind: &str| {
            vec![
                sent_as("1", "POST", "/files/7", kind),
                answered_at("1", 303, "/files/7"),
            ]
        };
        let mut page = before("Document");
        page.extend([
            sent_as("7", "GET", "/files/7", "Document"),
            answered_at("7", 302, "/files/7"),
            sent_as("8", "GET", "/store/ab12", "Document"),
            answered_at("8", 200, "/files/7"),
        ]);
        assert_eq!(rows_after(page)[2], row("8", "GET /files/7 200"));
        let mut script = before("None");
        script.extend([
            sent_as("7", "GET", "/files/7", "None"),
            answered_at("7", 302, "/files/7"),
            sent_as("7", "GET", "/store/ab12", "None"),
            answered_at("7", 200, "/files/7"),
        ]);
        assert_eq!(rows_after(script)[1], row("7", "GET /files/7 200"));
    }

    #[test]
    fn a_page_or_a_file_that_moved_stays_at_the_address_of_its_link() {
        assert_eq!(
            rows_after(vec![
                sent_as("7", "GET", "/files/7", "Document"),
                answered_at("7", 302, "/files/7"),
                sent_as("8", "GET", "/store/ab12", "Document"),
                answered_at("8", 200, "/files/7"),
            ]),
            [row("7", "GET /files/7 302"), row("8", "GET /files/7 200")]
        );
        assert_eq!(
            rows_after(vec![
                sent_as("7", "GET", "/old", "None"),
                answered_at("7", 302, "/old"),
                sent_as("7", "GET", "/new", "None"),
                answered_at("7", 200, "/old"),
            ]),
            [row("7", "GET /old 200")]
        );
    }

    #[test]
    fn what_a_held_post_leads_to_is_the_users_too() {
        let store = Mutex::new(TrafficStore::default());
        let held = handoff::HeldTabs::default();
        held.lock().unwrap().insert(1);
        let downloads = DownloadState::default();
        record(
            &store,
            &held,
            &downloads,
            sent_as("7", "POST", "/a", "None"),
        );
        held.lock().unwrap().clear();
        record(&store, &held, &downloads, sent_as("7", "GET", "/b", "None"));
        assert!(store.lock().unwrap().get("7.hop2").unwrap().user_held);
    }

    #[test]
    fn a_request_of_no_tab_is_left_unmarked_while_no_tab_is_held() {
        let store = Mutex::new(TrafficStore::default());
        let held = handoff::HeldTabs::default();
        record(
            &store,
            &held,
            &DownloadState::default(),
            tap_request("beacon", None),
        );
        assert!(!store.lock().unwrap().get("beacon").unwrap().user_held);
    }

    #[test]
    fn records_websocket_events_as_connection_entry_with_frames() {
        let store = Mutex::new(TrafficStore::default());
        record_ws(
            &store,
            &handoff::HeldTabs::default(),
            NetworkTapEvent::WebSocketOpened {
                id: "ws-1".to_owned(),
                url: "ws://127.0.0.1:8779/ws".parse().unwrap(),
                webview_id: Some(7),
            },
        );
        let entry = {
            let store = store.lock().unwrap();
            let list = store.list(&ListFilter::default());
            (list.len(), list[0].resource_type.clone())
        };
        assert_eq!(entry, (1, "WebSocket".to_owned()));

        record_ws(
            &store,
            &handoff::HeldTabs::default(),
            NetworkTapEvent::WebSocketFrame {
                id: "ws-1".to_owned(),
                outgoing: true,
                binary: false,
                payload: b"hello".to_vec(),
            },
        );
        record_ws(
            &store,
            &handoff::HeldTabs::default(),
            NetworkTapEvent::WebSocketFrame {
                id: "ws-1".to_owned(),
                outgoing: false,
                binary: true,
                payload: vec![1, 2, 0xff],
            },
        );
        let frames = store
            .lock()
            .unwrap()
            .ws_frames("ws-1", None)
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(frames.len(), 2);
        assert_eq!(
            (
                frames[0].direction,
                frames[0].opcode,
                frames[0].payload_data.as_str()
            ),
            (WsDirection::Sent, 1, "hello")
        );
        assert_eq!(
            (frames[1].direction, frames[1].opcode),
            (WsDirection::Received, 2)
        );
        // 0xff is no UTF-8: a resend must give the server the same bytes.
        assert_eq!(BASE64.decode(&frames[1].payload_data), Ok(vec![1, 2, 0xff]));
    }

    #[test]
    fn keeps_the_handshake_headers_of_a_websocket_connection() {
        // The tap reports a handshake twice: as a request whose destination is
        // WebSocket and then as WebSocketOpened. Both land on one entry, so the
        // websocket_probe reads the Cookie the browser really sent.
        let store = Mutex::new(TrafficStore::default());
        let mut headers = http::HeaderMap::new();
        headers.insert("Cookie", http::HeaderValue::from_static("labsess=abc123"));
        headers.insert(
            "Origin",
            http::HeaderValue::from_static("http://127.0.0.1:8099"),
        );
        record(
            &store,
            &handoff::HeldTabs::default(),
            &DownloadState::default(),
            NetworkTapEvent::Request {
                id: "ws-2".to_owned(),
                url: "http://127.0.0.1:8099/ws".parse().unwrap(),
                method: http::Method::GET,
                headers,
                body: Vec::new(),
                body_truncated: false,
                destination: "WebSocket".to_owned(),
                webview_id: Some(7),
            },
        );
        record_ws(
            &store,
            &handoff::HeldTabs::default(),
            NetworkTapEvent::WebSocketOpened {
                id: "ws-2".to_owned(),
                url: "ws://127.0.0.1:8099/ws".parse().unwrap(),
                webview_id: Some(7),
            },
        );
        let store = store.lock().unwrap();
        let entry = store.get("ws-2").expect("the handshake is one entry");
        assert_eq!(
            (entry.status, entry.url.as_str()),
            (Some(101), "ws://127.0.0.1:8099/ws")
        );
        let cookie = entry
            .request_headers
            .iter()
            .flat_map(|headers| headers.iter())
            .find(|(name, _)| name.eq_ignore_ascii_case("cookie"));
        assert_eq!(
            cookie.map(|(_, value)| value.as_str()),
            Some("labsess=abc123")
        );
    }

    #[test]
    fn layout_cycles_top_side_sidebar_and_round_trips_stored_value() {
        assert_eq!(Layout::TabsOnTop.next(), Layout::TabsOnSide);
        assert_eq!(Layout::TabsOnSide.next(), Layout::Sidebar);
        assert_eq!(Layout::Sidebar.next(), Layout::TabsOnTop);
        for layout in [Layout::TabsOnTop, Layout::TabsOnSide, Layout::Sidebar] {
            assert_eq!(Layout::from_name(Some(layout.name())), layout);
        }
    }

    #[test]
    fn missing_or_unknown_stored_layout_puts_tabs_on_top() {
        assert_eq!(Layout::from_name(None), Layout::TabsOnTop);
        assert_eq!(Layout::from_name(Some("floating")), Layout::TabsOnTop);
    }

    #[test]
    fn only_tabs_on_top_has_no_sidebar() {
        assert!(!Layout::TabsOnTop.has_sidebar());
        assert!(Layout::TabsOnSide.has_sidebar());
        assert!(Layout::Sidebar.has_sidebar());
    }

    #[test]
    fn theme_cycles_system_light_dark_and_round_trips_stored_value() {
        assert_eq!(next_theme(ThemeMode::System), ThemeMode::Light);
        assert_eq!(next_theme(ThemeMode::Light), ThemeMode::Dark);
        assert_eq!(next_theme(ThemeMode::Dark), ThemeMode::System);
        for mode in [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark] {
            assert_eq!(theme_from_stored(theme_to_stored(mode)), mode);
        }
    }

    #[test]
    fn only_http_and_https_urls_can_be_bookmarked() {
        assert!(is_web_url("https://example.com/"));
        assert!(is_web_url("HTTP://EXAMPLE.COM"));
        assert!(!is_web_url("about:blank"));
        assert!(!is_web_url("view-source:https://example.com/"));
        assert!(!is_web_url(""));
    }

    #[test]
    fn chat_links_open_in_tab_only_for_http_and_https() {
        assert_eq!(
            link_target("https://example.com/a?b=1").map(String::from),
            Some("https://example.com/a?b=1".to_owned())
        );
        assert!(link_target("http://127.0.0.1:8777/").is_some());
        assert!(link_target("/relative").is_none());
        assert!(link_target("javascript:alert(1)").is_none());
        assert!(link_target("file:///etc/passwd").is_none());
        assert!(link_target("mailto:dev@example.com").is_none());
    }

    #[test]
    fn empty_input_gets_draft_as_is_including_newlines() {
        assert_eq!(
            draft_text("", "Analyze this:\n\nQuestion: "),
            "Analyze this:\n\nQuestion: "
        );
    }

    #[test]
    fn draft_goes_on_next_line_after_existing_text() {
        assert_eq!(draft_text("already typed", "more"), "already typed\nmore");
    }

    #[test]
    fn records_servo_warn_as_cdp_warning() {
        assert_eq!(console_kind("warn"), "warning");
        assert_eq!(console_kind("error"), "error");
        assert_eq!(console_kind("log"), "log");
    }

    #[test]
    fn tool_calls_leave_one_line_each_and_later_text_starts_new_reply() {
        let mut chat = vec![ChatLine {
            from_user: false,
            text: String::new(),
            failed: false,
            tool: None,
        }];
        let call = |name: &str| AgentEvent::ToolCall(name.into(), serde_json::Value::Null);
        apply_agent_event(&mut chat, &AgentEvent::Text("확인".into()));
        apply_agent_event(&mut chat, &AgentEvent::Text("합니다".into()));
        apply_agent_event(&mut chat, &call("list_requests"));
        apply_agent_event(&mut chat, &AgentEvent::Text("결과".into()));
        let lines: Vec<(&str, Option<bool>)> = chat
            .iter()
            .map(|line| (line.text.as_str(), line.tool))
            .collect();
        assert_eq!(
            lines,
            [
                ("확인합니다", None),
                ("list_requests", Some(false)),
                ("결과", None)
            ]
        );
        // 결과가 오면 그 도구만 끝난 것으로 바뀐다.
        apply_agent_event(&mut chat, &call("browser_click"));
        apply_agent_event(
            &mut chat,
            &AgentEvent::ToolResult("list_requests".into(), String::new()),
        );
        assert_eq!(chat[1].tool, Some(true));
        assert_eq!(chat[3].tool, Some(false));
        // 턴이 끝나면 남은 도구도 모두 끝난 것으로 본다.
        apply_agent_event(&mut chat, &AgentEvent::Done);
        assert_eq!(chat[3].tool, Some(true));
    }

    #[test]
    fn a_refused_message_leaves_one_notice_in_the_chat() {
        let user = |text: &str| ChatLine {
            from_user: true,
            text: text.into(),
            failed: false,
            tool: None,
        };
        let bare = Refusal::default();
        let named = Refusal {
            category: Some("cyber".into()),
            model: Some("claude-opus-4-8".into()),
        };
        let mut chat = vec![user("first")];
        // The CLI tells one refusal in up to three lines.
        for refusal in [&bare, &named, &bare] {
            note_refusal(&mut chat, refusal, Lang::En);
        }
        apply_agent_event(&mut chat, &AgentEvent::Text("answer".into()));
        chat.push(user("second"));
        note_refusal(&mut chat, &bare, Lang::En);
        let lines: Vec<(&str, bool)> = chat
            .iter()
            .map(|line| (line.text.as_str(), line.failed))
            .collect();
        assert_eq!(
            lines,
            [
                ("first", false),
                (
                    "⚠ Claude refused this message. The reason was cyber. \
                     claude-opus-4-8 answered from then on.",
                    true
                ),
                ("answer", false),
                ("second", false),
                ("⚠ Claude refused this message.", true),
            ]
        );
    }

    #[test]
    fn chat_is_saved_and_read_back_unchanged() {
        let line = |from_user, text: &str, failed, tool| ChatLine {
            from_user,
            text: text.into(),
            failed,
            tool,
        };
        let chat = vec![
            line(true, "요청 수 알려줘", false, None),
            line(false, "", false, None),
            line(false, "list_requests", false, Some(false)),
            line(false, "**1건**입니다", false, None),
            line(false, "⚠ 턴 실패: 끊김", true, None),
        ];
        let messages = lines_to_messages(&chat);
        // 빈 답 줄은 저장하지 않고, 첫 사용자 글이 제목이 될 수 있는 모양이다.
        assert_eq!(messages.len(), 4);
        assert_eq!(messages[0]["role"], "user");
        assert_eq!(messages[0]["parts"][0]["text"], "요청 수 알려줘");

        let restored = messages_to_lines(&messages);
        let seen: Vec<(bool, &str, bool, Option<bool>)> = restored
            .iter()
            .map(|line| (line.from_user, line.text.as_str(), line.failed, line.tool))
            .collect();
        assert_eq!(
            seen,
            [
                (true, "요청 수 알려줘", false, None),
                // 돌던 도구는 다시 켠 뒤에는 끝난 것으로 보인다.
                (false, "list_requests", false, Some(true)),
                (false, "**1건**입니다", false, None),
                (false, "⚠ 턴 실패: 끊김", true, None),
            ]
        );
    }

    #[test]
    fn new_session_gets_earlier_chat_attached() {
        let line = |from_user, text: &str, tool| ChatLine {
            from_user,
            text: text.into(),
            failed: false,
            tool,
        };
        // 앞 대화가 없으면 보낸 글 그대로다.
        assert_eq!(with_earlier(&[], "안녕"), "안녕");
        let earlier = [
            line(true, "내 이름은 태균", None),
            line(false, "list_requests", Some(true)),
            line(false, "반갑습니다", None),
        ];
        let prompt = with_earlier(&earlier, "내 이름이 뭐지?");
        assert!(prompt.contains("User: 내 이름은 태균"));
        assert!(prompt.contains("Assistant: 반갑습니다"));
        assert!(!prompt.contains("list_requests"), "도구 줄은 넣지 않는다");
        assert!(prompt.ends_with("내 이름이 뭐지?"));

        // 긴 대화는 최근 부분만 들어간다.
        let long = [
            line(true, &"가".repeat(20_000), None),
            line(false, "마지막 답", None),
        ];
        let prompt = with_earlier(&long, "질문");
        assert!(prompt.chars().count() < EARLIER_LIMIT + 200);
        assert!(prompt.contains("마지막 답"));
    }

    #[test]
    fn within_a_few_lines_of_end_counts_as_viewing_end() {
        // 내용 높이가 화면보다 600 크다: 맨 아래의 offset은 -600.
        assert!(shows_end(-600.0, 600.0));
        assert!(shows_end(-570.0, 600.0));
        assert!(
            !shows_end(-300.0, 600.0),
            "위로 올려 읽는 중이면 따라가지 않는다"
        );
        // 스크롤할 것이 없는 짧은 대화는 늘 끝이다.
        assert!(shows_end(0.0, 0.0));
    }

    /// The replies of a conversation, with the ids that the chat panel gives them.
    struct Replies(Vec<&'static str>);

    impl gpui::Render for Replies {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl gpui::IntoElement {
            use gpui::{div, prelude::*, px};
            let replies = self.0.iter().enumerate();
            div().w(px(600.0)).children(replies.map(|(index, text)| {
                let theme = rever_ui_kit::theme::Theme::light();
                let reply = rever_ui_markdown::markdown(text, &theme);
                reply.id(("chat-message", index)).selectable(true)
            }))
        }
    }

    #[gpui::test]
    fn the_selection_does_not_go_along_into_another_conversation(cx: &mut gpui::TestAppContext) {
        use gpui::{Modifiers, MouseButton, point, px};
        cx.update(crate::shell::shortcuts::bind_keys);
        let (replies, cx) = cx.add_window_view(|_, _| Replies(vec!["Done. Three findings."]));
        let copy = |cx: &mut gpui::VisualTestContext| {
            cx.simulate_keystrokes("secondary-c");
            cx.read_from_clipboard().and_then(|item| item.text())
        };
        let drag = |cx: &mut gpui::VisualTestContext| {
            let (from, to) = (point(px(1.0), px(10.0)), point(px(30.0), px(10.0)));
            cx.simulate_mouse_down(from, MouseButton::Left, Modifiers::none());
            cx.simulate_mouse_move(to, MouseButton::Left, Modifiers::none());
            cx.simulate_mouse_up(to, MouseButton::Left, Modifiers::none());
        };
        drag(cx);
        let mut queue = Vec::new();
        queue_push(&mut queue, &mut 0, "later".to_owned());
        leave_conversation(&mut queue, &mut None);
        assert!(queue.is_empty());
        // The other one begins with the same words.
        replies.update(cx, |replies, cx| {
            replies.0 = vec!["Done. Nothing else."];
            cx.notify();
        });
        cx.run_until_parked();
        assert_eq!(copy(cx), None);
        drag(cx);
        let copied = copy(cx).unwrap();
        assert!("Done. Nothing else.".starts_with(&copied), "{copied}");
    }

    /// A log 300 high with the queue and the lines of a draft below it, as in the chat panel.
    struct LogOverQueue {
        log: gpui::ScrollHandle,
        queue: Vec<QueuedMessage>,
        draft: f32,
    }

    impl gpui::Render for LogOverQueue {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl gpui::IntoElement {
            use gpui::{div, prelude::*, px};
            let lines = (0..30).map(|_| div().h(px(30.0)).flex_none());
            hold_end(&self.log);
            let rows = self.queue.iter().map(|_| div().h(px(70.0)).flex_none());
            let draft = div().h(px(self.draft)).flex_none();
            let log = div().id("log").track_scroll(&self.log).flex_1().min_h_0();
            let log = log.overflow_y_scroll().flex().flex_col().children(lines);
            let panel = div().h(px(300.0)).flex().flex_col().child(log);
            panel.children(rows).child(draft)
        }
    }

    #[gpui::test]
    fn a_longer_draft_leaves_the_reader_at_the_end_of_the_log(cx: &mut gpui::TestAppContext) {
        // At the end, and a little above it.
        for (at, then) in [(-600.0, -646.0), (-597.0, -597.0)] {
            let (panel, cx) = cx.add_window_view(|_, _| LogOverQueue {
                log: gpui::ScrollHandle::new(),
                queue: Vec::new(),
                draft: 0.0,
            });
            cx.run_until_parked();
            let log = panel.read_with(cx, |panel, _| panel.log.clone());
            log.set_offset(gpui::point(gpui::px(0.0), gpui::px(at)));
            panel.update(cx, |panel, cx| {
                panel.draft = 46.0;
                cx.notify();
            });
            cx.run_until_parked();
            assert_eq!(f32::from(log.max_offset().y), 646.0);
            assert_eq!(f32::from(log.offset().y), then);
        }
    }

    #[gpui::test]
    fn a_message_for_the_queue_leaves_the_reader_at_the_newest_line(cx: &mut gpui::TestAppContext) {
        // Where the reader is, and whether that is the newest line.
        for (at, newest) in [(-600.0, true), (-570.0, true), (-300.0, false)] {
            let (panel, cx) = cx.add_window_view(|_, _| LogOverQueue {
                log: gpui::ScrollHandle::new(),
                queue: Vec::new(),
                draft: 0.0,
            });
            cx.run_until_parked();
            let log = panel.read_with(cx, |panel, _| panel.log.clone());
            assert_eq!(f32::from(log.max_offset().y), 600.0);
            log.set_offset(gpui::point(gpui::px(0.0), gpui::px(at)));
            panel.update(cx, |panel, cx| {
                keep_newest_line(&panel.log);
                queue_push(&mut panel.queue, &mut 0, "later".to_owned());
                cx.notify();
            });
            cx.run_until_parked();
            assert_eq!(f32::from(log.max_offset().y), 670.0);
            let expected = if newest { -670.0 } else { at };
            assert_eq!(f32::from(log.offset().y), expected, "{at}");
        }
    }

    /// A log 300 high with one reply, of which a line of 30 is a character.
    struct RevealedLog {
        log: gpui::ScrollHandle,
        reveal: Cell<Reveal>,
        came: usize,
        now: Instant,
    }

    impl gpui::Render for RevealedLog {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl gpui::IntoElement {
            use gpui::{div, prelude::*, px};
            let at_end = shows_end(self.log.offset().y.into(), self.log.max_offset().y.into());
            let log = at_end.then_some(&self.log);
            let lines = reveal_frame(&self.reveal, 0, self.came, self.now, log);
            let reply = div().h(px(30.0 * lines as f32)).flex_none();
            let log = div().id("log").track_scroll(&self.log).h(px(300.0));
            log.overflow_y_scroll().child(reply)
        }
    }

    #[gpui::test]
    fn the_last_words_of_a_burst_leave_the_reader_at_the_newest_line(
        cx: &mut gpui::TestAppContext,
    ) {
        let now = Instant::now();
        let (panel, cx) = cx.add_window_view(|_, _| RevealedLog {
            log: gpui::ScrollHandle::new(),
            reveal: Cell::new(Reveal::start(0, now)),
            came: 0,
            now,
        });
        let log = panel.read_with(cx, |panel, _| panel.log.clone());
        // Each burst comes, and a slow frame draws all of it at once.
        for came in [30, 50, 70] {
            panel.update(cx, |panel, cx| {
                panel.came = came;
                panel.now += Duration::from_secs(1);
                cx.notify();
            });
            cx.run_until_parked();
            let end = 30.0 * came as f32 - 300.0;
            assert_eq!(f32::from(log.max_offset().y), end);
            assert_eq!(f32::from(log.offset().y), -end, "{came}");
        }
        // A reader who scrolled up keeps the place.
        log.set_offset(gpui::point(gpui::px(0.0), gpui::px(-600.0)));
        panel.update(cx, |panel, cx| {
            panel.came = 90;
            panel.now += Duration::from_secs(1);
            cx.notify();
        });
        cx.run_until_parked();
        assert_eq!(f32::from(log.offset().y), -600.0);
    }

    #[test]
    fn scroll_up_detaches_and_fast_scan_cannot_re_pin() {
        // 바닥에 붙어 있다가 한 줄(20px) 위로 올리면 바로 detached.
        let mut stick = stick_after_scroll(-500.0, 500.0, 20.0, true);
        assert!(!stick, "위로 스크롤하면 즉시 떨어진다");

        // 스캔이 빠르게 줄을 쏟아내도(max만 커지고 휠 이벤트는 없음) detached 유지.
        // 펌프의 핀 조건은 running && stick 이라 stick이 false면 절대 바닥으로 안 튄다.
        let running = true;
        for max in [520.0_f32, 540.0, 800.0, 2000.0] {
            assert!(
                !(running && stick),
                "detached면 어떤 경우에도 핀 금지 (max={max})"
            );
        }
        assert!(!stick, "append만으로는 다시 붙지 않는다");

        // 바닥까지 다시 내리면 re-attach.
        stick = stick_after_scroll(-100.0, 2000.0, -4000.0, stick);
        assert!(stick, "바닥까지 내리면 다시 따라간다");
    }

    #[test]
    fn reveal_clears_a_backlog_in_about_a_quarter_second() {
        let t0 = Instant::now();
        let frame = |n: u64| t0 + Duration::from_millis(16 * n);
        let mut reveal = Reveal::start(3, t0);
        let mut frames = 0;
        while reveal.chars < 400 {
            frames += 1;
            reveal = reveal_step(reveal, 400, frame(frames));
            assert!(frames < 100, "never finished");
        }
        // 400 characters at once: done by the 17th frame of 16ms (0.27s).
        assert!(frames <= 17, "took {frames} frames");
    }

    #[test]
    fn reveal_writes_a_short_reply_at_sixty_characters_a_second() {
        let t0 = Instant::now();
        let reveal = reveal_step(Reveal::start(0, t0), 10, t0);
        // Ten characters: a sixth of a second, not a quarter.
        assert_eq!(
            reveal_step(reveal, 10, t0 + Duration::from_millis(100)).chars,
            6
        );
        assert_eq!(
            reveal_step(reveal, 10, t0 + Duration::from_millis(170)).chars,
            10
        );
        // Waiting with nothing new does not bank time for the next burst.
        let idle = reveal_step(reveal, 10, t0 + Duration::from_secs(5));
        let burst = reveal_step(idle, 410, t0 + Duration::from_secs(5));
        assert_eq!(burst.chars, 10);
    }

    #[test]
    fn history_tab_id_is_t_plus_number() {
        assert_eq!(history_tab_id(TabId(3)), "t3");
    }

    /// A page tab of the user's, the scan view tab, then two scan tabs.
    fn tabs_with_a_scan() -> Vec<Tab> {
        let scan_page = |id: u32| {
            let mut tab = web_tab(id, &format!("https://shop.test/p{id}"));
            tab.space = SCAN_SPACE;
            tab
        };
        vec![
            web_tab(1, "https://a.test/"),
            Tab::scan(TabId(2), SpaceId(1)),
            scan_page(3),
            scan_page(4),
        ]
    }

    #[test]
    fn the_scan_view_tab_has_no_page_to_wake_paint_or_put_to_sleep() {
        let tab = Tab::scan(TabId(7), SpaceId(1));
        assert_eq!(
            (
                tab.kind,
                tab.url.as_str(),
                tab.title.as_ref(),
                tab.dormant()
            ),
            (TabKind::Scan, "", "Scan", true)
        );
    }

    #[test]
    fn an_open_agent_tab_keeps_the_saved_spaces_whole() {
        let mut agent = web_tab(2, "https://agent.test/");
        agent.control.opened_by = TabOwner::Agent;
        let mut work = web_tab(3, "https://b.test/");
        work.space = SpaceId(2);
        let tabs = vec![web_tab(1, "https://a.test/"), agent, work];
        let spaces = [1, 2].map(|id| Space {
            id: SpaceId(id),
            name: format!("space {id}"),
            shown: None,
        });
        let (pages, _) = start_pages(None, Some(&session_json(&tabs, 0)));
        let urls: Vec<&str> = pages.iter().map(|(url, _)| url.as_str()).collect();
        assert_eq!(urls, ["https://a.test/", "https://b.test/"]);
        let saved = spaces_json(&tabs, &spaces, SpaceId(2));
        let restored = space_rules::parse_saved_spaces(Some(&saved), pages.len());
        assert_eq!(restored.names, ["space 1", "space 2"]);
        assert_eq!((restored.of, restored.current), (vec![0, 1], 1));
    }

    #[test]
    fn a_space_with_only_agent_tabs_is_left_out_of_the_saved_spaces() {
        let in_space = |id, url: &str, space, agent| {
            let mut tab = web_tab(id, url);
            tab.space = SpaceId(space);
            if agent {
                tab.control.opened_by = TabOwner::Agent;
            }
            tab
        };
        let tabs = vec![
            in_space(1, "https://a.test/", 1, false),
            in_space(2, "https://agent.test/", 2, true),
            in_space(3, "https://b.test/", 3, false),
        ];
        let spaces = [1, 2, 3].map(|id| Space {
            id: SpaceId(id),
            name: format!("space {id}"),
            shown: None,
        });
        let (pages, _) = start_pages(None, Some(&session_json(&tabs, 0)));
        let saved = spaces_json(&tabs, &spaces, SpaceId(3));
        let restored = space_rules::parse_saved_spaces(Some(&saved), pages.len());
        assert_eq!(restored.names, ["space 1", "space 3"]);
        assert_eq!((restored.of, restored.current), (vec![0, 1], 1));
        // The space shown at quit was the agent-only one: the first space comes back.
        let saved = spaces_json(&tabs, &spaces, SpaceId(2));
        let restored = space_rules::parse_saved_spaces(Some(&saved), pages.len());
        assert_eq!((restored.names.len(), restored.current), (2, 0));
    }

    #[test]
    fn scan_tabs_are_left_out_of_the_saved_session() {
        let saved = session_json(&tabs_with_a_scan(), 0);
        let (pages, _) = start_pages(None, Some(&saved));
        let urls: Vec<&str> = pages.iter().map(|(url, _)| url.as_str()).collect();
        assert_eq!(urls, ["https://a.test/"]);
    }

    #[test]
    fn a_scan_tab_is_never_the_page_in_front() {
        let mut tabs = tabs_with_a_scan();
        tabs[3].used += Duration::from_secs(60);
        // Under the scan view the user's page is in front: scan tabs open at its
        // size and copy its session storage.
        assert_eq!(front_web_tab(&tabs, 1), Some(0));
    }

    #[test]
    fn a_window_a_scan_tab_opened_stays_hidden_and_is_not_selected() {
        let shown = SpaceId(1);
        assert_eq!(
            (
                popup_place(Some(SCAN_SPACE), shown),
                popup_place(Some(shown), shown),
                popup_place(None, shown)
            ),
            ((SCAN_SPACE, false), (shown, true), (shown, true))
        );
    }

    #[test]
    fn a_scans_window_that_closes_itself_keeps_its_place() {
        let tabs = tabs_with_a_scan();
        // The scan gave tab 2 to a page. Tab 3 is a window that page opened.
        let slots = std::collections::HashMap::from([(2, tabs[2].id)]);
        let kept: Vec<bool> = tabs.iter().map(|tab| keeps_place(tab, &slots)).collect();
        assert_eq!(kept, [false, false, false, true]);
    }

    #[test]
    fn a_closed_tab_leaves_a_scans_window_with_its_worker() {
        let mut tabs = tabs_with_a_scan();
        let share = rever_tools_browser::explore_share::ExploreShare::default();
        share.start();
        share.add_worker(2, 2);
        share.add_window(3, 4, 2);
        let window = tabs[3].id;
        take_tab(
            &mut tabs,
            0,
            &share,
            &mut Default::default(),
            &new_scan_feed(),
            &Cell::new((0, None)),
            |_| (),
        );
        assert_eq!(tabs[2].id, window);
        // The page and its window are at 1 and 2 now, both the worker's of tab 2.
        assert_eq!(
            [1, 2, 3].map(|tab| share.owner_of(tab)),
            [Some(2), Some(2), None]
        );
    }

    #[test]
    fn picking_a_scan_tab_shows_the_scan_view_instead() {
        let tabs = tabs_with_a_scan();
        assert_eq!(
            [
                shown_tab_for(&tabs, 3),
                shown_tab_for(&tabs, 0),
                shown_tab_for(&tabs[2..], 0)
            ],
            [Some(1), Some(0), None]
        );
    }

    #[test]
    fn every_scan_tab_closes_even_with_one_space() {
        let tabs = tabs_with_a_scan();
        assert_eq!(scan_tabs_to_drop(&tabs, &[TabId(3), TabId(4)]), [3, 2]);
    }

    #[test]
    fn a_users_tab_at_a_workers_address_is_not_the_workers() {
        let tabs = tabs_with_a_scan();
        assert_eq!(
            [
                scan_worker_owns(&tabs[0], true, false),
                scan_worker_owns(&tabs[2], true, false),
                scan_worker_owns(&tabs[0], false, true),
            ],
            [false, true, true]
        );
    }

    #[test]
    fn the_scan_folds_an_open_chat_and_opens_it_again_when_its_view_is_left() {
        let mut fold = ChatFold::default();
        let folded = fold.enter(false);
        let opened = fold.leave(true, false);
        assert_eq!((folded, opened, fold), (true, true, ChatFold::Untouched));
    }

    #[test]
    fn a_chat_the_user_had_folded_is_left_folded() {
        let mut fold = ChatFold::default();
        assert_eq!((fold.enter(true), fold.leave(true, true)), (false, false));
    }

    #[test]
    fn a_chat_the_user_opens_during_the_scan_stays_open_until_it_ends() {
        let mut fold = ChatFold::default();
        fold.enter(false);
        fold.user_toggled(false);
        let left = fold.leave(false, false);
        let again = fold.enter(false);
        let ended = fold.leave(false, true);
        assert_eq!(
            (left, again, ended, fold),
            (false, false, false, ChatFold::Untouched)
        );
    }

    #[test]
    fn a_chat_question_opens_a_chat_the_scan_folded_and_keeps_it_open() {
        let mut fold = ChatFold::default();
        fold.enter(false);
        let opened = fold.ask(true);
        let left = fold.leave(false, false);
        assert_eq!((opened, left, fold), (true, false, ChatFold::KeptOpen));
    }

    #[test]
    fn a_chat_question_leaves_a_chat_the_user_folded_alone() {
        let mut fold = ChatFold::default();
        fold.enter(true);
        assert_eq!((fold.ask(true), fold), (false, ChatFold::Untouched));
    }

    #[test]
    fn the_scan_end_opens_a_chat_it_folded() {
        let mut fold = ChatFold::default();
        fold.enter(false);
        assert_eq!((fold.leave(true, true), fold), (true, ChatFold::Untouched));
    }

    #[test]
    fn a_closed_tab_drops_its_rail_picture_and_no_other() {
        let mut thumbs = vec![(TabId(3), 'a'), (TabId(4), 'b')];
        let gone = drop_thumbs(&mut thumbs, |id| id == TabId(3));
        assert_eq!((gone, thumbs), (vec![TabId(3)], vec![(TabId(4), 'b')]));
    }

    #[test]
    fn leaving_the_scan_tab_drops_every_rail_picture() {
        let mut thumbs = vec![(TabId(3), 'a'), (TabId(4), 'b')];
        let gone = drop_thumbs(&mut thumbs, |_| true);
        assert_eq!((gone, thumbs.is_empty()), (vec![TabId(3), TabId(4)], true));
    }

    #[test]
    fn a_page_that_painted_between_due_pumps_gets_its_picture_when_due() {
        let mut wanted = Vec::new();
        assert!(thumbs_to_take(&mut wanted, [TabId(3), TabId(4)], false).is_empty());
        // No frame in the due pump: the pages painted once and kept still.
        assert!(thumbs_to_take(&mut wanted, [TabId(4)], false).is_empty());
        assert_eq!(
            thumbs_to_take(&mut wanted, [], true),
            vec![(TabId(3), 0), (TabId(4), 0)]
        );
        assert!(wanted.is_empty());
    }

    /// One due pump of the rail: take what is wanted, with a surface or none.
    fn due_pump(thumbs: &mut Vec<(TabId, u8)>, wanted: &mut Vec<WantedThumb>, ready: bool) -> bool {
        let due = thumbs_to_take(wanted, [], true);
        take_thumbs(due, thumbs, wanted, |_| ready.then_some(7), |_| true)
    }

    #[test]
    fn a_picture_is_asked_for_again_until_one_arrives() {
        let (mut thumbs, mut wanted) = (Vec::new(), vec![(TabId(5), 0)]);
        // Painted, no surface yet: no redraw, still wanted.
        assert!(!due_pump(&mut thumbs, &mut wanted, false));
        assert_eq!(wanted, vec![(TabId(5), 1)]);
        // It arrives: kept, and the rail is drawn again.
        assert!(due_pump(&mut thumbs, &mut wanted, true));
        assert_eq!((thumbs, wanted), (vec![(TabId(5), 7)], vec![]));
    }

    #[test]
    fn a_page_that_keeps_giving_no_picture_is_asked_three_times() {
        let (mut thumbs, mut wanted) = (Vec::new(), vec![(TabId(5), 0)]);
        for tries in 1..THUMB_TRIES {
            assert!(!due_pump(&mut thumbs, &mut wanted, false));
            assert_eq!(wanted, vec![(TabId(5), tries)]);
        }
        assert!(!due_pump(&mut thumbs, &mut wanted, false));
        assert!(wanted.is_empty(), "no more tries, so no more wakes");
        assert_eq!(THUMB_TRIES, 3);
        // A new frame of the page asks again from the first try.
        wanted.push((TabId(5), 2));
        thumbs_to_take(&mut wanted, [TabId(5)], false);
        assert_eq!(wanted, vec![(TabId(5), 0)]);
        // So does the Scan tab shown again.
        wanted.clear();
        want_every_slot(&mut wanted, &[(1, TabId(5))].into_iter().collect());
        assert_eq!(wanted, vec![(TabId(5), 0)]);
    }

    #[test]
    fn a_page_not_painted_is_not_asked_for_again() {
        let (mut thumbs, mut wanted) = (vec![(TabId(2), 1u8)], Vec::new());
        let taken = take_thumbs(
            vec![(TabId(6), 0)],
            &mut thumbs,
            &mut wanted,
            |_| None,
            |_| false,
        );
        assert!(!taken);
        assert!(wanted.is_empty());
        // A new picture of a page replaces its old one.
        assert!(take_thumbs(
            vec![(TabId(2), 0)],
            &mut thumbs,
            &mut wanted,
            |_| Some(9),
            |_| true
        ));
        assert_eq!(thumbs, vec![(TabId(2), 9)]);
    }

    #[test]
    fn the_scan_tab_shown_again_wants_every_agent_page() {
        let slots = [(1, TabId(9)), (2, TabId(4)), (3, TabId(6))]
            .into_iter()
            .collect();
        // One still waits on its last try: it starts over, and is listed once.
        let mut wanted = vec![(TabId(6), 2)];
        want_every_slot(&mut wanted, &slots);
        wanted.sort_by_key(|(id, _)| id.0);
        assert_eq!(wanted, vec![(TabId(4), 0), (TabId(6), 0), (TabId(9), 0)]);
    }

    #[test]
    fn only_the_rail_pages_of_a_shown_scan_tab_stay_wanted() {
        let slots = [TabId(1), TabId(2), TabId(3)];
        let all = || vec![(TabId(1), 0), (TabId(2), 1), (TabId(3), 0), (TabId(8), 0)];
        // The page shown large is no card, and a tab no longer a slot is gone.
        let mut wanted = all();
        keep_wanted(&mut wanted, true, TabId(2), &slots);
        assert_eq!(wanted, vec![(TabId(1), 0), (TabId(3), 0)]);
        // The Scan tab is not shown: nothing is wanted, so nothing wakes the app.
        let mut wanted = all();
        keep_wanted(&mut wanted, false, TabId(2), &slots);
        assert!(wanted.is_empty());
    }

    #[test]
    fn the_rail_wakes_the_app_only_when_a_page_waits_and_once_at_a_time() {
        let ms = Duration::from_millis;
        assert_eq!(thumbs_wake_in(false, false, ms(100)), None);
        assert_eq!(thumbs_wake_in(true, true, ms(100)), None);
        assert_eq!(thumbs_wake_in(true, false, ms(100)), Some(ms(400)));
        assert_eq!(thumbs_wake_in(true, false, ms(900)), Some(Duration::ZERO));
    }

    #[test]
    fn rail_pictures_are_taken_twice_a_second_at_most() {
        let last = Instant::now();
        let at = |ms| last + Duration::from_millis(ms);
        assert_eq!(
            [0, 499, 500, 900].map(|ms| thumbs_due(last, at(ms))),
            [false, false, true, true]
        );
    }

    #[test]
    fn closing_the_scan_view_tab_stops_a_running_scan() {
        let tabs = tabs_with_a_scan();
        let mut scan = crate::scan::ScanRun::api_scan("https://shop.test/", 8);
        scan.since_ms = 7;
        // The sessions that read the scripts and look at the answers run until a stop.
        let mut summary = crate::scan_summary::Job::default();
        let [mut source, mut analysts] = [(); 2].map(|()| {
            let mut step = crate::scan_analysts::Step::default();
            step.start(
                7,
                |stop, _| {
                    while !stop.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                },
                || (),
            );
            step
        });
        let sessions = [&mut source, &mut analysts];
        let view = stop_scan_with(&tabs[1], Some(&mut scan), &mut summary, sessions);
        assert_eq!((view, scan.stop_asked()), (true, true));
        // As with the Stop button, no model goes on for the report.
        assert!(summary.stopped(7));
        assert!(source.ended(7).is_some() && analysts.ended(7).is_some());
    }

    #[test]
    fn a_tab_a_menu_opened_is_shown_when_one_in_front_of_it_closes_first() {
        let mut tabs = tabs_with_a_scan();
        let opened = tabs[3].id;
        tabs.remove(0);
        let mut due = Some(opened);
        assert_eq!(due_tab(&mut due, &tabs), Some(2));
        assert_eq!(due_tab(&mut due, &tabs), None, "it is shown once");
        // It closed itself: no other tab is shown for it.
        tabs.remove(2);
        assert_eq!(due_tab(&mut Some(opened), &tabs), None);
    }

    #[test]
    fn closing_any_other_tab_leaves_the_scan_running() {
        let tabs = tabs_with_a_scan();
        let mut scan = crate::scan::ScanRun::api_scan("https://shop.test/", 8);
        let (mut summary, mut source, mut analysts) = Default::default();
        let views = [0, 2, 3].map(|index| {
            let sessions = [&mut source, &mut analysts];
            stop_scan_with(&tabs[index], Some(&mut scan), &mut summary, sessions)
        });
        assert_eq!((views, scan.stop_asked()), ([false; 3], false));
        assert!(!summary.stopped(scan.since_ms));
    }

    #[test]
    fn the_scan_learns_of_each_tab_that_closes() {
        let tabs = tabs_with_a_scan();
        let mut scan = crate::scan::ScanRun::api_scan("https://shop.test/", 8);
        let page = "https://shop.test/cart";
        let slot = redteam::slot_of(tabs[2].id);
        scan.tab_opened(page, Some(slot));
        for (closed, open) in [(3, Some(slot)), (2, None)] {
            let (mut summary, mut source, mut analysts) = Default::default();
            let sessions = [&mut source, &mut analysts];
            stop_scan_with(&tabs[closed], Some(&mut scan), &mut summary, sessions);
            assert_eq!(scan.open_tab(page), open, "{closed}");
        }
    }

    #[test]
    fn a_hidden_tab_the_scan_never_enrolled_still_closes_when_it_ends() {
        let tabs = tabs_with_a_scan();
        let ids = scan_end_ids(&tabs, vec![TabId(3)]);
        assert_eq!(scan_tabs_to_drop(&tabs, &ids), [3, 2]);
    }

    #[test]
    fn a_scan_tab_the_user_took_over_stays_when_its_page_is_done() {
        use rever_tools_api::handoff::ControlState;
        let mut tabs = tabs_with_a_scan();
        let done = || vec![TabId(3), TabId(4)];
        assert_eq!(done_tabs_to_close(&tabs, done()), done());
        tabs[2].control.state = Some(ControlState::UserTookOver);
        assert_eq!(done_tabs_to_close(&tabs, done()), [TabId(4)]);
    }

    #[test]
    fn a_users_tab_never_closes_with_the_scan() {
        let tabs = tabs_with_a_scan();
        assert_eq!(scan_end_ids(&tabs, Vec::new()), [TabId(3), TabId(4)]);
    }

    #[test]
    fn an_agent_may_not_pick_a_scan_tab_and_move_the_users_view() {
        let tabs = tabs_with_a_scan();
        let refused: Vec<bool> = tabs
            .iter()
            .map(|tab| agent_pick_refusal(tab).is_some())
            .collect();
        assert_eq!(refused, [false, false, true, true]);
    }
}
