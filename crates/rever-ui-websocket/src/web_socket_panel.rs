//! Port of `src/renderer/src/components/panels/WebSocketPanel.tsx` — the WebSocket panel:
//! connections on the left, the selected connection's frames on the right, and a composer
//! that sends through the page's own socket.
//!
//! The React component reads its data over IPC. Here the connections and frames come
//! straight from the traffic store ([`list_connections`] and [`frames_since`] are the
//! `ws:list` and `ws:frames` handlers of `src/main/index.ts`), and the two calls that need
//! the page (`ws:sockets`, `ws:send`) are the host's [`WsHost`].
//!
//! Nothing of `src/renderer/src/lib/ws-sequence.ts` is ported here: the component does not
//! import it (step sequences belong to the WS Repeater panel).

use std::borrow::Cow;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use gpui::{
    AnyElement, AnyView, App, ClickEvent, Context, Div, ElementId, Entity, FollowMode,
    ListAlignment, ListState, Rgba, SharedString, Stateful, Task, Window, div, list, prelude::*,
    px, relative, rgb,
};
use rever_core::traffic::{ListFilter, MAX_ENTRIES, TrafficStore, WsDirection, WsFrame};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::tail_list;
use rever_ui_kit::text_input::Submitted;
use rever_ui_kit::theme::{Theme, ThemeMode};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::text_area::TextArea;

/// The default `limit` of `ws:frames`: one poll returns the newest 100 frames.
const FRAMES_LIMIT: usize = 100;
/// A frame row shows this many UTF-16 units of its payload, then an ellipsis.
const PAYLOAD_PREVIEW_UNITS: usize = 1024;
/// `rows={Math.min(6, …)}` of the composer.
const MAX_COMPOSER_ROWS: usize = 6;
/// Connections and frames are re-read every second, the page's open sockets every two.
const POLL: Duration = Duration::from_millis(1000);
const SOCKETS_POLL: Duration = Duration::from_millis(2000);
/// `WebSocket.OPEN`.
const READY_STATE_OPEN: u8 = 1;
/// The opcode of a binary frame.
const OPCODE_BINARY: u8 = 2;

/// `ui-monospace, monospace` and the browser's `normal` line height at 11px.
const MONO: &str = ".AppleSystemUIFontMonospaced";
const LINE_HEIGHT: f32 = 13.0;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WsConnection {
    pub request_id: String,
    pub url: String,
    pub started_at: u64,
}

/// A socket the page (or a cross-site iframe) holds, as `ws:sockets` reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveSocket {
    pub url: String,
    pub ready_state: u8,
    /// `"page"` for the top document, otherwise the frame it lives in.
    pub frame: String,
}

/// The arguments of `ws:send`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendRequest {
    pub url: String,
    pub payload: String,
    pub as_binary: bool,
    /// Reopen the socket from the page under the same URL when it is closed.
    pub reconnect: bool,
}

/// The answer of `ws:send`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SendOutcome {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub reconnected: bool,
}

/// What the panel needs from the page. Both calls may block: the panel runs them off the
/// main thread, as the Electron renderer awaits its IPC.
pub trait WsHost: Send + Sync + 'static {
    /// `window.rev.ws.sockets()`: the sockets still open in the page. An error keeps the
    /// panel's previous list.
    fn sockets(&self) -> Result<Vec<LiveSocket>, String>;
    /// `window.rev.ws.send(url, payload, asBinary, reconnect)`.
    fn send(&self, request: SendRequest) -> SendOutcome;
}

/// The `ws:list` handler: every WebSocket of the store, newest first, as the panel's chip
/// counts them.
pub fn list_connections(store: &TrafficStore) -> Vec<WsConnection> {
    let filter = ListFilter {
        method_or_type: Some("WebSocket".to_owned()),
        limit: Some(MAX_ENTRIES),
        ..ListFilter::default()
    };
    store
        .list(&filter)
        .into_iter()
        .map(|request| WsConnection {
            request_id: request.request_id.clone(),
            url: request.url.clone(),
            started_at: request.started_at,
        })
        .collect()
}

/// The `ws:frames` handler: the newest [`FRAMES_LIMIT`] frames at or after `since`.
pub fn frames_since(store: &TrafficStore, request_id: &str, since: u64) -> Vec<Arc<WsFrame>> {
    let frames = store.ws_frames(request_id, Some(since));
    let skip = frames.len().saturating_sub(FRAMES_LIMIT);
    frames.into_iter().skip(skip).cloned().collect()
}

/// host + path + query: two sockets on one host (a page and its chat widget) must stay
/// distinguishable. Anything `new URL()` rejects is shown as it is.
pub fn conn_label(url: &str) -> String {
    let Ok(parsed) = Url::parse(url) else {
        return url.to_owned();
    };
    let mut label = parsed.host_str().unwrap_or_default().to_owned();
    if let Some(port) = parsed.port() {
        label.push(':');
        label.push_str(&port.to_string());
    }
    label.push_str(parsed.path());
    // `URL.search` is empty for a bare "?".
    if let Some(query) = parsed.query().filter(|query| !query.is_empty()) {
        label.push('?');
        label.push_str(query);
    }
    label
}

/// The payload as a frame row shows it: cut after 1024 UTF-16 units, as
/// `payloadData.slice(0, 1024) + '…'` does. A surrogate pair across the cut is dropped
/// whole, where JavaScript would keep half of it.
pub fn display_payload(payload: &str) -> Cow<'_, str> {
    let mut units = 0;
    for (index, ch) in payload.char_indices() {
        units += ch.len_utf16();
        if units > PAYLOAD_PREVIEW_UNITS {
            return Cow::Owned(format!("{}…", &payload[..index]));
        }
    }
    Cow::Borrowed(payload)
}

/// How much of a binary payload is read as text, in base64: whole groups of four, and more
/// than [`display_payload`] shows of a text with three bytes to a UTF-16 unit. The next
/// character may take four, and has to be whole for the row to say that there is more.
const TEXT_PREVIEW: usize = 4 * (PAYLOAD_PREVIEW_UNITS + 2);

/// A frame as its row shows it. A binary one is base64, and shows the text it stands for
/// when it is text: many sites send their JSON as bytes.
fn frame_text(opcode: u8, payload: &str) -> Cow<'_, str> {
    if opcode == OPCODE_BINARY
        && let Some(text) = binary_text(payload)
    {
        return Cow::Owned(display_payload(&text).into_owned());
    }
    display_payload(payload)
}

fn binary_text(payload: &str) -> Option<String> {
    let head = payload.get(..payload.len().min(TEXT_PREVIEW))?;
    let mut bytes = STANDARD.decode(head).ok()?;
    if let Err(error) = std::str::from_utf8(&bytes) {
        // A character the cut went through.
        if error.error_len().is_some() || head.len() == payload.len() {
            return None;
        }
        bytes.truncate(error.valid_up_to());
    }
    let text = String::from_utf8(bytes).ok()?;
    let readable = |char: char| !char.is_control() || matches!(char, '\n' | '\r' | '\t');
    text.chars().all(readable).then_some(text)
}

/// The component's state and the rules that change it, without any interface.
#[derive(Default)]
pub struct PanelState {
    connections: Vec<WsConnection>,
    selected_id: Option<String>,
    /// A connection was selected before. When that one is gone the user picks the next:
    /// what waits in the composer was for the old one.
    has_selected: bool,
    /// The store has the frames, this only knows them: one the store drops is gone.
    frames: Vec<Weak<WsFrame>>,
    /// How many of the first frames went since the list element was told.
    gone: usize,
    /// The next poll asks for frames at or after this timestamp.
    frame_last_ts: u64,
    /// Counts the times `frames` was emptied, so a list view can tell "restarted" from "grew".
    frames_generation: u64,
    sending: bool,
    send_result: Option<String>,
    live_sockets: Vec<LiveSocket>,
}

impl PanelState {
    pub fn connections(&self) -> &[WsConnection] {
        &self.connections
    }

    pub fn selected_id(&self) -> Option<&str> {
        self.selected_id.as_deref()
    }

    /// The frames the store still has.
    pub fn frames(&self) -> Vec<Arc<WsFrame>> {
        self.frames.iter().filter_map(Weak::upgrade).collect()
    }

    pub fn frames_generation(&self) -> u64 {
        self.frames_generation
    }

    pub fn sending(&self) -> bool {
        self.sending
    }

    /// What the toolbar shows after a send. An empty error text shows nothing, as an
    /// empty string is falsy in the component.
    pub fn send_result(&self) -> Option<&str> {
        self.send_result.as_deref().filter(|text| !text.is_empty())
    }

    /// One tick of the two 1-second polls: connections, then the selected one's frames.
    /// Returns (something to redraw, frames were appended).
    pub fn refresh(&mut self, store: &TrafficStore) -> (bool, bool) {
        let generation = self.frames_generation;
        let changed = self.set_connections(list_connections(store));
        let appended = self.poll_frames(store) > 0;
        let gone = self.let_go();
        (
            changed || appended || gone || generation != self.frames_generation,
            appended,
        )
    }

    /// The connection poll. A list with the same ids in the same order changes nothing.
    pub fn set_connections(&mut self, list: Vec<WsConnection>) -> bool {
        let same = list.len() == self.connections.len()
            && list
                .iter()
                .zip(&self.connections)
                .all(|(new, old)| new.request_id == old.request_id);
        if same {
            return false;
        }
        self.connections = list;
        self.check_selection();
        true
    }

    /// The first connection there is, is selected by itself. One that is gone selects no
    /// other in its place.
    fn check_selection(&mut self) {
        if !self.has_selected {
            let first = self.connections.first().map(|c| c.request_id.clone());
            self.set_selected(first);
        } else if self.selected_url().is_none() {
            self.set_selected(None);
        }
    }

    fn set_selected(&mut self, id: Option<String>) {
        if self.selected_id == id {
            return;
        }
        self.selected_id = id;
        // Without a selection the list is not emptied here: the frames of a connection that
        // is gone go with the store.
        if self.selected_id.is_some() {
            self.has_selected = true;
            self.frame_last_ts = 0;
            self.frames.clear();
            self.frames_generation += 1;
        }
    }

    /// A click on a connection row. Clicking the selected row again keeps its frames.
    pub fn select(&mut self, request_id: &str) {
        self.set_selected(Some(request_id.to_owned()));
    }

    /// The frame poll: appends what arrived since the last one and returns how many.
    pub fn poll_frames(&mut self, store: &TrafficStore) -> usize {
        let Some(selected) = &self.selected_id else {
            return 0;
        };
        let next = frames_since(store, selected, self.frame_last_ts);
        if let Some(last) = next.last() {
            // A timestamp at the top of the range must not overflow the cursor.
            self.frame_last_ts = last.timestamp.saturating_add(1);
        }
        self.frames.extend(next.iter().map(Arc::downgrade));
        next.len()
    }

    /// Let go of the frames the store has dropped; true when any went. The store drops the
    /// oldest first, so all before a dropped one went too, also one a tool is just reading.
    fn let_go(&mut self) -> bool {
        let dropped = |frame: &Weak<WsFrame>| frame.strong_count() == 0;
        let gone = self.frames.iter().rposition(dropped).map_or(0, |at| at + 1);
        self.frames.drain(..gone);
        self.gone += gone;
        gone > 0
    }

    pub fn selected_url(&self) -> Option<&str> {
        let selected = self.selected_id.as_ref()?;
        self.connections
            .iter()
            .find(|connection| &connection.request_id == selected)
            .map(|connection| connection.url.as_str())
    }

    fn open_socket(&self, url: &str) -> Option<&LiveSocket> {
        self.live_sockets
            .iter()
            .find(|socket| socket.url == url && socket.ready_state == READY_STATE_OPEN)
    }

    /// The open page socket of the selected connection, if the page still holds one.
    pub fn live(&self) -> Option<&LiveSocket> {
        self.open_socket(self.selected_url()?)
    }

    /// The live indicator's string key; nothing without a selected connection.
    pub fn live_label_key(&self) -> Option<&'static str> {
        self.selected_url()?;
        Some(match self.live() {
            Some(socket) if socket.frame == "page" => "panel.wsSender.live",
            Some(_) => "panel.wsSender.liveFrame",
            None => "panel.wsSender.noLive",
        })
    }

    /// The send button's string key.
    pub fn send_label_key(&self) -> &'static str {
        if self.sending {
            "panel.wsSender.sending"
        } else if self.live().is_some() {
            "panel.wsSender.send"
        } else {
            "panel.wsSender.reconnectSend"
        }
    }

    /// Whether the composer may send `payload` now (the button's `disabled`, negated).
    pub fn can_send(&self, payload: &str) -> bool {
        self.selected_url().is_some() && !payload.is_empty() && !self.sending
    }

    /// Start a send on `url`. Without an open socket the page reopens the same URL first.
    pub fn begin_send(&mut self, url: &str, payload: String, as_binary: bool) -> SendRequest {
        self.sending = true;
        SendRequest {
            url: url.to_owned(),
            payload,
            as_binary,
            reconnect: self.open_socket(url).is_none(),
        }
    }

    /// The send on `url` came back.
    pub fn finish_send(
        &mut self,
        url: &str,
        outcome: &SendOutcome,
        lang: Lang,
        store: &TrafficStore,
    ) {
        self.send_result = Some(if outcome.ok {
            lang.t(if outcome.reconnected {
                "panel.wsSender.reconnectSent"
            } else {
                "panel.wsSender.sent"
            })
            .to_owned()
        } else {
            outcome
                .error
                .clone()
                .unwrap_or_else(|| lang.t("panel.wsSender.error").to_owned())
        });
        if outcome.reconnected {
            // A reconnect is a new connection (new request id): move to it so the reply
            // is visible, unless the user went to another one meanwhile. The list is newest
            // first.
            let stayed = self.selected_url().is_none_or(|selected| selected == url);
            self.connections = list_connections(store);
            let reopened = self
                .connections
                .iter()
                .find(|connection| connection.url == url)
                .filter(|_| stayed)
                .map(|connection| connection.request_id.clone());
            if reopened.is_some() {
                self.set_selected(reopened);
            }
            self.check_selection();
        }
        self.sending = false;
    }

    /// The live-socket poll. Returns whether the list changed.
    pub fn set_live_sockets(&mut self, sockets: Vec<LiveSocket>) -> bool {
        if self.live_sockets == sockets {
            return false;
        }
        self.live_sockets = sockets;
        true
    }
}

/// Tokens of `src/renderer/src/styles.css` that `Theme` does not carry yet.
struct ExtraColors {
    /// `--row-active`
    row_active: Rgba,
    /// `--status-info`
    status_info: Rgba,
    /// `--status-ok`
    status_ok: Rgba,
}

impl ExtraColors {
    fn of(theme: &Theme) -> Self {
        // `Theme` does not say which variant it is; its background does.
        if theme.bg == Theme::dark().bg {
            Self {
                row_active: rgb(0x1d2a3a),
                status_info: rgb(0x74b9ff),
                status_ok: rgb(0x6ee7b7),
            }
        } else {
            Self {
                row_active: rgb(0xe3edfa),
                status_info: rgb(0x1a5fb4),
                status_ok: rgb(0x1f7a34),
            }
        }
    }
}

/// `filter: brightness(1.1)` on a hovered primary button.
fn brighter(color: Rgba) -> Rgba {
    let up = |channel: f32| (channel * 1.1).min(1.0);
    Rgba {
        r: up(color.r),
        g: up(color.g),
        b: up(color.b),
        a: color.a,
    }
}

fn lock(store: &Mutex<TrafficStore>) -> MutexGuard<'_, TrafficStore> {
    // A panic elsewhere while the store was locked must not take the panel down with it.
    store.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a `title` attribute shows on hover.
struct Tooltip {
    text: SharedString,
    theme: Theme,
}

impl Render for Tooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .max_w(px(480.0))
            .px(px(6.0))
            .py(px(3.0))
            .rounded(px(4.0))
            .border_1()
            .border_color(self.theme.border_2)
            .bg(self.theme.surface_3)
            .text_color(self.theme.text)
            .text_size(px(11.0))
            .child(self.text.clone())
    }
}

fn tooltip(
    text: impl Into<SharedString>,
    theme: &Theme,
) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let (text, theme) = (text.into(), *theme);
    move |_, cx| {
        cx.new(|_| Tooltip {
            text: text.clone(),
            theme,
        })
        .into()
    }
}

/// `.panel-empty`
fn empty(text: &'static str, theme: &Theme) -> Div {
    div()
        .flex_none()
        .px(px(12.0))
        .py(px(24.0))
        .text_center()
        .text_color(theme.text_dim)
        .text_size(px(11.0))
        .line_height(px(LINE_HEIGHT))
        .child(text)
}

/// `button.btn-ghost.btn-icon`
fn ghost_button(
    id: impl Into<ElementId>,
    glyph: &'static str,
    title: &'static str,
    theme: &Theme,
) -> Stateful<Div> {
    let (hover, hover_text) = (theme.chrome_hover, theme.text);
    div()
        .id(id)
        .min_w(px(22.0))
        .p(px(3.0))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(4.0))
        .text_size(px(12.0))
        .line_height(px(16.0))
        .text_color(theme.text_2)
        .cursor_pointer()
        .hover(move |style| style.bg(hover).text_color(hover_text))
        .tooltip(tooltip(title, theme))
        .child(glyph)
}

/// Whether the composer still holds the base64 of the binary frame that was `before`, and
/// not a text the user put in its place: one typed or pasted over all of it starts and
/// ends differently, or has characters base64 does not know.
fn still_edits(before: &str, text: &str) -> bool {
    let base64 = |byte: u8| byte.is_ascii_alphanumeric() || b"+/=\r\n".contains(&byte);
    let (old, new) = (before.as_bytes(), text.as_bytes());
    before == text
        || (!new.is_empty()
            && (old.first() == new.first() || old.last() == new.last())
            && new.iter().copied().all(base64))
}

pub struct WebSocketPanel {
    store: Arc<Mutex<TrafficStore>>,
    host: Arc<dyn WsHost>,
    lang: Lang,
    theme_mode: ThemeMode,
    state: PanelState,
    composer: Entity<TextArea>,
    /// The composer holds a binary frame to edit: base64, which goes out as bytes. Its
    /// text as last seen, `None` for a text of the user's own.
    edits_binary: Option<String>,
    frame_list: ListState,
    /// The `frames_generation` the list element was last told about.
    listed_generation: u64,
    /// Drawn since the page was last asked for its sockets.
    drawn: bool,
    /// Off screen: the page is not asked until the panel is drawn.
    asleep: bool,
    /// The question to the page that is under way.
    sockets_read: Option<Task<()>>,
}

impl WebSocketPanel {
    pub fn new(
        store: Arc<Mutex<TrafficStore>>,
        host: Arc<dyn WsHost>,
        lang: Lang,
        theme_mode: ThemeMode,
        cx: &mut Context<Self>,
    ) -> Self {
        let composer =
            cx.new(|cx| TextArea::new(lang.t("panel.wsSender.payload"), MAX_COMPOSER_ROWS, cx));
        // Enter sends through the page's own socket (auth preserved); Shift+Enter is a line break.
        cx.subscribe(&composer, |this, _, _: &Submitted, cx| this.send(cx))
            .detach();
        // The send button is enabled by the composer's text.
        cx.observe(&composer, |this, composer, cx| {
            let text = composer.read(cx).text();
            this.edits_binary = this
                .edits_binary
                .take()
                .filter(|before| still_edits(before, text))
                .map(|_| text.to_owned());
            cx.notify();
        })
        .detach();

        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(POLL).await;
                if this.update(cx, |this, cx| this.refresh(cx)).is_err() {
                    break;
                }
            }
        })
        .detach();

        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(SOCKETS_POLL).await;
                if this.update(cx, |this, cx| this.poll_sockets(cx)).is_err() {
                    break;
                }
            }
        })
        .detach();

        let mut panel = Self {
            store,
            host,
            lang,
            theme_mode,
            state: PanelState::default(),
            composer,
            edits_binary: None,
            frame_list: ListState::new(0, ListAlignment::Top, px(200.0)),
            listed_generation: 0,
            drawn: false,
            asleep: true,
            sockets_read: None,
        };
        panel.refresh(cx);
        panel
    }

    /// Re-read connections and frames from the traffic store. The panel does this every
    /// second on its own; the host may call it as soon as it records traffic.
    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        let (changed, _) = self.state.refresh(&lock(&self.store));
        if changed {
            cx.notify();
        }
    }

    /// The timer's question to the page. It is a script in the page, which also puts a wrapper
    /// around its `WebSocket`, so it waits while nobody sees the panel.
    fn poll_sockets(&mut self, cx: &mut Context<Self>) {
        // The page still owes the last answer, and only that draws the panel again.
        if self.sockets_read.is_some() {
            return;
        }
        self.asleep = !std::mem::take(&mut self.drawn);
        if !self.asleep {
            self.read_sockets(cx);
        }
    }

    fn read_sockets(&mut self, cx: &mut Context<Self>) {
        let host = self.host.clone();
        let sockets = cx
            .background_executor()
            .spawn(async move { host.sockets() });
        self.sockets_read = Some(cx.spawn(async move |this, cx| {
            let sockets = sockets.await;
            let _ = this.update(cx, |this, cx| {
                this.sockets_read = None;
                // An error keeps the previous list.
                if let Ok(sockets) = sockets {
                    this.state.set_live_sockets(sockets);
                }
                // Drawn again in any case: that is what keeps the timer asking.
                cx.notify();
            });
        }));
    }

    /// Put `text` in the composer, as the edit button of a frame does.
    pub fn set_payload(&mut self, text: impl Into<String>, cx: &mut Context<Self>) {
        self.edits_binary = None;
        self.composer
            .update(cx, |composer, cx| composer.set_text(text, cx));
    }

    /// Tell the list element how `frames` changed. The frames of another connection start at
    /// their end.
    fn sync_frame_list(&mut self) {
        self.state.let_go();
        if self.listed_generation != self.state.frames_generation() {
            self.listed_generation = self.state.frames_generation();
            tail_list::restart(&self.frame_list);
        }
        let gone = std::mem::take(&mut self.state.gone);
        tail_list::sync(&self.frame_list, gone, self.state.frames.len());
    }

    fn select(&mut self, request_id: &str, cx: &mut Context<Self>) {
        self.state.select(request_id);
        self.state.poll_frames(&lock(&self.store));
        cx.notify();
    }

    fn send_on(&mut self, url: String, payload: String, as_binary: bool, cx: &mut Context<Self>) {
        let request = self.state.begin_send(&url, payload, as_binary);
        let host = self.host.clone();
        // Whoever sends wants to see it and what comes back.
        self.frame_list.set_follow_mode(FollowMode::Tail);
        cx.notify();
        cx.spawn(async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move { host.send(request) })
                .await;
            let _ = this.update(cx, |this, cx| {
                let generation = this.state.frames_generation();
                this.state
                    .finish_send(&url, &outcome, this.lang, &lock(&this.store));
                // Moving to the reopened connection reads its frames at once, as a
                // click does; otherwise the next poll shows what was sent.
                if generation != this.state.frames_generation() {
                    this.state.poll_frames(&lock(&this.store));
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn send(&mut self, cx: &mut Context<Self>) {
        let payload = self.composer.read(cx).text().to_owned();
        if !self.state.can_send(&payload) {
            return;
        }
        if let Some(url) = self.state.selected_url().map(str::to_owned) {
            self.send_on(url, payload, self.edits_binary.is_some(), cx);
        }
    }

    /// Resend: the same content again, through the socket of the connection it travelled on.
    /// By the frame of the row and not by its number, which moves when older frames go.
    fn resend(&mut self, frame: &Weak<WsFrame>, cx: &mut Context<Self>) {
        let Some(url) = self.state.selected_url().map(str::to_owned) else {
            return;
        };
        let Some(frame) = frame.upgrade() else {
            return;
        };
        let (payload, as_binary) = (frame.payload_data.clone(), frame.opcode == OPCODE_BINARY);
        self.send_on(url, payload, as_binary, cx);
    }

    /// Tamper: lift the payload into the composer and focus it — edit, then Send.
    fn edit_frame(&mut self, frame: &Weak<WsFrame>, window: &mut Window, cx: &mut Context<Self>) {
        let Some(frame) = frame.upgrade() else {
            return;
        };
        let payload = frame.payload_data.clone();
        self.edits_binary = (frame.opcode == OPCODE_BINARY).then(|| payload.clone());
        self.composer.update(cx, |composer, cx| {
            composer.set_text(payload, cx);
            composer.focus(window, cx);
        });
    }

    fn theme(&self, window: &Window) -> Theme {
        Theme::resolve(self.theme_mode, window.appearance())
    }

    fn connection_list(&self, theme: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let row_active = ExtraColors::of(theme).row_active;
        div()
            .id("ws-connections")
            .w(px(180.0))
            .h_full()
            .flex_none()
            .border_r_1()
            .border_color(theme.border)
            .overflow_y_scroll()
            .font_family(MONO)
            .text_size(px(11.0))
            .line_height(px(LINE_HEIGHT))
            .when(self.state.connections().is_empty(), |list| {
                list.child(empty(self.lang.t("panel.noWs"), theme))
            })
            .children(
                self.state
                    .connections()
                    .iter()
                    .enumerate()
                    .map(|(index, connection)| {
                        let selected =
                            self.state.selected_id() == Some(connection.request_id.as_str());
                        let request_id = connection.request_id.clone();
                        div()
                            // By the connection: a new one moves the rows between a press
                            // and its release.
                            .id(format!("ws-connection-{request_id}"))
                            .debug_selector(move || format!("ws-connection-{index}"))
                            .px(px(8.0))
                            .py(px(6.0))
                            .cursor_pointer()
                            .when(selected, |row| row.bg(row_active))
                            .border_b_1()
                            .border_color(theme.border)
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.select(&request_id, cx)
                            }))
                            .child(conn_label(&connection.url))
                    }),
            )
    }

    /// `.panel-toolbar`: which page socket the composer sends through.
    fn toolbar(&self, theme: &Theme) -> impl IntoElement {
        let lang = self.lang;
        let colors = ExtraColors::of(theme);
        let url: Option<SharedString> = self.state.selected_url().map(|url| url.to_owned().into());
        let target = div()
            .id("ws-target")
            .flex_1()
            .min_w_0()
            .truncate()
            .font_family(MONO)
            .child(url.clone().unwrap_or_else(|| "—".into()));
        let live_color = if self.state.live().is_some() {
            colors.status_ok
        } else {
            theme.text_dim
        };
        let result: Option<SharedString> =
            self.state.send_result().map(|text| text.to_owned().into());
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(8.0))
            .px(px(10.0))
            .py(px(6.0))
            .border_b_1()
            .border_color(theme.border)
            .text_size(px(11.0))
            .line_height(px(LINE_HEIGHT))
            .child(
                div()
                    .flex_none()
                    .text_color(theme.text_dim)
                    .child(lang.t("panel.wsSender.target")),
            )
            .child(match url {
                Some(url) => target.tooltip(tooltip(url, theme)),
                None => target,
            })
            .when_some(self.state.live_label_key(), |bar, key| {
                bar.child(
                    div()
                        .debug_selector(|| "ws-live".into())
                        .flex_none()
                        .text_color(live_color)
                        .child(lang.t(key)),
                )
            })
            .when_some(result, |bar, result| {
                bar.child(
                    div()
                        .id("ws-send-result")
                        .max_w(relative(0.35))
                        .truncate()
                        .text_color(theme.text_dim)
                        .tooltip(tooltip(result.clone(), theme))
                        .child(result),
                )
            })
    }

    fn frame_row(&self, index: usize, theme: &Theme, cx: &mut Context<Self>) -> AnyElement {
        let resent = self.state.frames.get(index).cloned().unwrap_or_default();
        let Some(frame) = resent.upgrade() else {
            return div().into_any_element();
        };
        let edited = resent.clone();
        // By the frame: a press and its release are one click only on the same frame, and its
        // number moves when older ones go in between.
        let id = Arc::as_ptr(&frame) as usize;
        let lang = self.lang;
        let colors = ExtraColors::of(theme);
        let sent = frame.direction == WsDirection::Sent;
        div()
            .w_full()
            .px(px(8.0))
            .py(px(3.0))
            .border_b_1()
            .border_color(theme.border)
            .flex()
            .items_start()
            .gap(px(6.0))
            .font_family(MONO)
            .text_size(px(11.0))
            .line_height(px(LINE_HEIGHT))
            .child(
                div()
                    .flex_none()
                    .text_size(px(10.0))
                    .text_color(if sent {
                        colors.status_info
                    } else {
                        colors.status_ok
                    })
                    .child(if sent { "↑" } else { "↓" }),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_color(theme.text)
                    .child(SharedString::from(
                        frame_text(frame.opcode, &frame.payload_data).into_owned(),
                    )),
            )
            .when(frame.opcode == OPCODE_BINARY, |row| {
                row.child(
                    div()
                        .debug_selector(move || format!("ws-is-binary-{index}"))
                        .flex_none()
                        .text_size(px(10.0))
                        .text_color(theme.text_dim)
                        .child(lang.t("panel.wsSender.binary")),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_none()
                    .gap(px(2.0))
                    .child(
                        ghost_button(
                            ("ws-resend", id),
                            "↻",
                            lang.t("panel.wsSender.resend"),
                            theme,
                        )
                        .debug_selector(move || format!("ws-resend-{index}"))
                        .on_click(
                            cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.resend(&resent, cx)
                            }),
                        ),
                    )
                    .child(
                        ghost_button(("ws-edit", id), "✎", lang.t("panel.wsSender.edit"), theme)
                            .debug_selector(move || format!("ws-edit-{index}"))
                            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                this.edit_frame(&edited, window, cx)
                            })),
                    ),
            )
            .into_any_element()
    }

    fn frames(&self, theme: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let lang = self.lang;
        let selected = self.state.selected_id().is_some();
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .font_family(MONO)
            .when(self.state.frames.is_empty() && selected, |area| {
                area.child(empty(lang.t("panel.noFrames"), theme))
            })
            .when(!selected, |area| {
                area.child(empty(lang.t("panel.selectConnection"), theme))
            })
            .child(
                // Rows differ in height and there may be thousands: only the visible
                // ones are laid out.
                list(
                    self.frame_list.clone(),
                    cx.processor(|this, index: usize, window: &mut Window, cx| {
                        let theme = this.theme(window);
                        this.frame_row(index, &theme, cx)
                    }),
                )
                .flex_1()
                .min_h_0(),
            )
    }

    /// The composer — like the Console input.
    fn composer(&self, theme: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let enabled = self.state.can_send(self.composer.read(cx).text());
        let accent = theme.accent;
        let send = div()
            .id("ws-send")
            .debug_selector(|| "ws-send".into())
            .m(px(4.0))
            .px(px(8.0))
            .py(px(3.0))
            .rounded(px(4.0))
            .bg(accent)
            .text_color(rgb(0xffffff))
            .text_size(px(12.0))
            .line_height(px(16.0))
            .child(self.lang.t(self.state.send_label_key()));
        let send = if enabled {
            send.cursor_pointer()
                .hover(move |style| style.bg(brighter(accent)))
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.send(cx)))
        } else {
            send.opacity(0.42)
        };
        div()
            .flex()
            .flex_none()
            .border_t_1()
            .border_color(theme.border)
            .bg(theme.bg)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .px(px(10.0))
                    .py(px(4.0))
                    .font_family(MONO)
                    .text_size(px(11.0))
                    .line_height(px(LINE_HEIGHT))
                    .text_color(theme.text)
                    .child(self.composer.clone()),
            )
            // `align-self: flex-end`
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_none()
                    .justify_end()
                    .items_center()
                    // What is sent is not what is read here. A click sends it as text.
                    .when(self.edits_binary.is_some(), |column| {
                        column.child(
                            div()
                                .id("ws-binary")
                                .debug_selector(|| "ws-binary".into())
                                .cursor_pointer()
                                .text_size(px(10.0))
                                .text_color(theme.text)
                                .child("base64 \u{d7}")
                                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.edits_binary = None;
                                    cx.notify();
                                })),
                        )
                    })
                    .child(send),
            )
    }
}

impl Render for WebSocketPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.drawn = true;
        // On screen, for the first time or again: the sockets it knows are from before.
        if std::mem::take(&mut self.asleep) {
            self.state.set_live_sockets(Vec::new());
            self.read_sockets(cx);
        }
        self.sync_frame_list();
        let theme = self.theme(window);
        div()
            .size_full()
            .min_h_0()
            .flex()
            .bg(theme.bg)
            .text_color(theme.text)
            .text_size(px(13.0))
            .font_family(".SystemUIFont")
            .child(self.connection_list(&theme, cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(self.toolbar(&theme))
                    .child(self.frames(&theme, cx))
                    .child(self.composer(&theme, cx)),
            )
    }
}

#[cfg(test)]
mod tests {
    use gpui::{
        Modifiers, Pixels, ScrollDelta, ScrollEvent, TestAppContext, VisualTestContext, point,
    };
    use rever_core::traffic::RequestPatch;

    use super::*;

    fn request(store: &mut TrafficStore, id: &str, url: &str, kind: &str, started_at: u64) {
        store.upsert(
            RequestPatch {
                request_id: id.to_owned(),
                url: Some(url.to_owned()),
                resource_type: Some(kind.to_owned()),
                started_at: Some(started_at),
                ..RequestPatch::default()
            },
            started_at,
        );
    }

    fn socket(store: &mut TrafficStore, id: &str, url: &str, started_at: u64) {
        request(store, id, url, "WebSocket", started_at);
    }

    fn frame(store: &mut TrafficStore, id: &str, direction: WsDirection, text: &str, ts: u64) {
        store.append_ws_frame(
            id,
            WsFrame {
                direction,
                opcode: 1,
                payload_data: text.to_owned(),
                timestamp: ts,
                mask: None,
            },
        );
    }

    fn live(url: &str, ready_state: u8, frame: &str) -> LiveSocket {
        LiveSocket {
            url: url.to_owned(),
            ready_state,
            frame: frame.to_owned(),
        }
    }

    fn connection(id: &str, url: &str) -> WsConnection {
        WsConnection {
            request_id: id.to_owned(),
            url: url.to_owned(),
            started_at: 0,
        }
    }

    fn payloads(state: &PanelState) -> Vec<String> {
        let frames = state.frames().into_iter();
        frames.map(|frame| frame.payload_data.clone()).collect()
    }

    // ── connLabel ───────────────────────────────────────────────────────────

    #[test]
    fn connection_label_is_host_path_and_query() {
        assert_eq!(
            conn_label("wss://chat.example.com/socket?room=7&v=2"),
            "chat.example.com/socket?room=7&v=2"
        );
        // 경로가 없으면 URL 이 "/" 를 채운다.
        assert_eq!(conn_label("wss://example.com"), "example.com/");
    }

    #[test]
    fn connection_label_keeps_non_default_port() {
        assert_eq!(conn_label("ws://127.0.0.1:8777/ws"), "127.0.0.1:8777/ws");
        // 스킴의 기본 포트는 URL 이 지운다.
        assert_eq!(conn_label("wss://example.com:443/ws"), "example.com/ws");
        assert_eq!(conn_label("ws://[::1]:9000/x"), "[::1]:9000/x");
    }

    #[test]
    fn two_sockets_on_same_host_differ_by_path_and_query() {
        let page = conn_label("wss://example.com/live?channel=page");
        let widget = conn_label("wss://example.com/live?channel=widget");
        assert_ne!(page, widget);
    }

    #[test]
    fn non_url_string_becomes_label_as_is() {
        assert_eq!(conn_label("not a url"), "not a url");
        assert_eq!(conn_label(""), "");
        assert_eq!(conn_label("/relative/path"), "/relative/path");
    }

    #[test]
    fn label_omits_empty_query_and_fragment() {
        assert_eq!(conn_label("wss://example.com/ws?"), "example.com/ws");
        assert_eq!(
            conn_label("wss://example.com/ws?a=1#top"),
            "example.com/ws?a=1"
        );
        assert_eq!(conn_label("wss://user:pw@example.com/ws"), "example.com/ws");
    }

    #[test]
    fn connection_label_follows_new_url_normalized_form() {
        // 기대값은 원본 connLabel 을 bun 과 node 로 돌려 얻었다.
        let cases = [
            ("WSS://EXAMPLE.com/A b?c d", "example.com/A%20b?c%20d"),
            (
                "wss://例え.jp/パス?q=値",
                "xn--r8jz45g.jp/%E3%83%91%E3%82%B9?q=%E5%80%A4",
            ),
            ("  wss://example.com/x  ", "example.com/x"),
            ("wss://example.com/a/../b/./c", "example.com/b/c"),
            ("wss://example.com?x", "example.com/?x"),
            ("wss://example.com/ws?#", "example.com/ws"),
            ("ws://example.com:80/x", "example.com/x"),
            ("ws://example.com:443/x", "example.com:443/x"),
            ("wss:example.com/x", "example.com/x"),
            ("ws://0x7f.1/x", "127.0.0.1/x"),
            ("ws://example.com/\\a\\b", "example.com//a/b"),
            ("ws://example.com/\tx\ny", "example.com/xy"),
            (
                "wss://example.com/ws?a=1&b='\"<>",
                "example.com/ws?a=1&b=%27%22%3C%3E",
            ),
            ("ws://[::ffff:1.2.3.4]/", "[::ffff:102:304]/"),
            // 호스트가 없는 스킴은 경로와 쿼리만 남는다.
            ("blob:https://example.com/uuid", "https://example.com/uuid"),
            ("data:text/plain,hi?x", "text/plain,hi?x"),
            ("file:///tmp/x?y", "/tmp/x?y"),
            ("about:blank", "blank"),
            // new URL 이 던지는 문자열은 그대로.
            ("ws://example.com:99999/", "ws://example.com:99999/"),
            ("ws://exa mple.com/", "ws://exa mple.com/"),
            ("ws://", "ws://"),
            ("ws://?x", "ws://?x"),
        ];
        for (url, label) in cases {
            assert_eq!(conn_label(url), label, "{url}");
        }
    }

    // ── frame payload preview ───────────────────────────────────────────────

    #[test]
    fn payload_up_to_1024_chars_is_shown_as_is() {
        let text = "a".repeat(1024);
        assert_eq!(display_payload(&text), text);
        assert_eq!(display_payload(""), "");
        assert!(matches!(display_payload(&text), Cow::Borrowed(_)));
    }

    #[test]
    fn payload_over_1024_chars_is_cut_with_ellipsis() {
        let text = "a".repeat(1025);
        assert_eq!(display_payload(&text), format!("{}…", "a".repeat(1024)));
        let long = "b".repeat(5000);
        assert_eq!(display_payload(&long).chars().count(), 1025);
    }

    #[test]
    fn payload_length_counts_utf16_units_not_bytes() {
        // 한글 1024자는 3072바이트지만 UTF-16 으로는 1024 단위다.
        let hangul = "가".repeat(1024);
        assert_eq!(display_payload(&hangul), hangul);
        let over = "가".repeat(1025);
        assert_eq!(display_payload(&over), format!("{}…", "가".repeat(1024)));
        // 이모지는 2 단위: 512개가 한도, 513개째부터 잘린다.
        let emoji = "😀".repeat(512);
        assert_eq!(display_payload(&emoji), emoji);
        let emoji_over = "😀".repeat(513);
        assert_eq!(
            display_payload(&emoji_over),
            format!("{}…", "😀".repeat(512))
        );
    }

    #[test]
    fn surrogate_pair_across_cut_point_is_dropped_whole() {
        // 1023 단위 + 이모지(2 단위) = 1025: JS 는 반쪽을 남기지만 여기서는 깨진 글자를 만들지 않는다.
        let text = format!("{}😀", "a".repeat(1023));
        assert_eq!(display_payload(&text), format!("{}…", "a".repeat(1023)));
    }

    // ── ws:list / ws:frames ─────────────────────────────────────────────────

    #[test]
    fn connection_list_holds_only_websockets_newest_first() {
        let mut store = TrafficStore::default();
        socket(&mut store, "1", "wss://a.example/ws", 10);
        request(&mut store, "2", "https://a.example/api", "Fetch", 20);
        socket(&mut store, "3", "wss://b.example/ws", 30);
        let list = list_connections(&store);
        assert_eq!(
            list,
            vec![
                WsConnection {
                    request_id: "3".into(),
                    url: "wss://b.example/ws".into(),
                    started_at: 30
                },
                WsConnection {
                    request_id: "1".into(),
                    url: "wss://a.example/ws".into(),
                    started_at: 10
                },
            ]
        );
    }

    #[test]
    fn a_socket_behind_many_requests_is_listed_as_the_chip_counts_it() {
        let mut store = TrafficStore::default();
        socket(&mut store, "old", "wss://old.example/ws", 1);
        for index in 0..300 {
            let id = format!("r{index}");
            request(&mut store, &id, "https://x.example/", "Fetch", 2);
        }
        socket(&mut store, "new", "wss://new.example/ws", 3);
        let listed = list_connections(&store);
        let ids: Vec<&str> = listed.iter().map(|c| c.request_id.as_str()).collect();
        assert_eq!(ids, ["new", "old"]);
        assert_eq!(ids.len(), store.web_socket_count());
    }

    #[test]
    fn frames_are_given_from_since_onward_oldest_first() {
        let mut store = TrafficStore::default();
        socket(&mut store, "1", "wss://a.test/", 1);
        for ts in [100, 200, 300] {
            frame(&mut store, "1", WsDirection::Received, &ts.to_string(), ts);
        }
        let texts = |since| -> Vec<String> {
            frames_since(&store, "1", since)
                .into_iter()
                .map(|frame| frame.payload_data.clone())
                .collect()
        };
        assert_eq!(texts(0), ["100", "200", "300"]);
        // 경계 시각은 포함된다.
        assert_eq!(texts(200), ["200", "300"]);
        assert_eq!(texts(301), Vec::<String>::new());
        assert!(frames_since(&store, "none", 0).is_empty());
    }

    #[test]
    fn frames_are_given_up_to_latest_100_at_a_time() {
        let mut store = TrafficStore::default();
        socket(&mut store, "1", "wss://a.test/", 1);
        for ts in 1..=250 {
            frame(&mut store, "1", WsDirection::Sent, &ts.to_string(), ts);
        }
        let frames = frames_since(&store, "1", 0);
        assert_eq!(frames.len(), 100);
        assert_eq!(frames.first().map(|f| f.timestamp), Some(151));
        assert_eq!(frames.last().map(|f| f.timestamp), Some(250));
    }

    // ── connection poll + auto-select ───────────────────────────────────────

    #[test]
    fn selects_first_connection_automatically_when_one_appears() {
        let mut state = PanelState::default();
        assert_eq!(state.selected_id(), None);
        assert!(state.set_connections(vec![
            connection("b", "wss://b.example/"),
            connection("a", "wss://a.example/"),
        ]));
        assert_eq!(state.selected_id(), Some("b"));
        assert_eq!(state.selected_url(), Some("wss://b.example/"));
    }

    #[test]
    fn list_with_same_id_order_changes_nothing() {
        let mut state = PanelState::default();
        state.set_connections(vec![connection("a", "wss://a.example/")]);
        // id 만 비교한다: URL 이 달라도 같은 목록으로 본다.
        assert!(!state.set_connections(vec![connection("a", "wss://changed.example/")]));
        assert_eq!(state.selected_url(), Some("wss://a.example/"));
        // 순서가 바뀌면 다른 목록이다.
        state.set_connections(vec![connection("a", "x"), connection("b", "y")]);
        assert!(state.set_connections(vec![connection("b", "y"), connection("a", "x")]));
    }

    #[test]
    fn selected_connection_stays_when_new_one_comes_first() {
        let mut state = PanelState::default();
        state.set_connections(vec![connection("a", "wss://a.example/")]);
        state.set_connections(vec![
            connection("b", "wss://b.example/"),
            connection("a", "wss://a.example/"),
        ]);
        assert_eq!(state.selected_id(), Some("a"));
    }

    #[test]
    fn a_connection_that_is_gone_selects_no_other_in_its_place() {
        let mut state = PanelState::default();
        state.set_connections(vec![connection("a", "x"), connection("b", "y")]);
        state.select("b");
        state.set_connections(vec![connection("c", "z"), connection("a", "x")]);
        assert_eq!(state.selected_id(), None);
        assert!(!state.can_send("hi"));
        // Nor does one that comes later, or an empty list in between.
        state.set_connections(Vec::new());
        state.set_connections(vec![connection("d", "w")]);
        assert_eq!(state.selected_id(), None);
        state.select("d");
        assert!(state.can_send("hi"));
    }

    #[test]
    fn a_selected_connection_stays_as_long_as_the_store_has_it() {
        let mut store = TrafficStore::default();
        socket(&mut store, "a", "wss://a.example/", 1);
        socket(&mut store, "b", "wss://b.example/", 2);
        frame(&mut store, "a", WsDirection::Received, "hello", 5);
        let mut state = PanelState::default();
        state.refresh(&store);
        state.select("a");
        state.refresh(&store);
        assert_eq!(payloads(&state), ["hello"]);
        for index in 0..300 {
            let id = format!("r{index}");
            request(&mut store, &id, "https://x.example/", "Fetch", 6);
        }
        assert_eq!(state.refresh(&store), (false, false));
        assert_eq!(state.selected_url(), Some("wss://a.example/"));
        assert_eq!(payloads(&state), ["hello"]);

        // Its frames go with it.
        store.clear();
        assert_eq!(state.refresh(&store), (true, false));
        assert_eq!(state.selected_id(), None);
        assert!(state.frames.is_empty());
        assert_eq!(state.refresh(&store), (false, false));
    }

    #[test]
    fn a_frame_is_in_memory_once_and_goes_when_the_store_drops_it() {
        const MB: usize = 1024 * 1024;
        let mut store = TrafficStore::default();
        socket(&mut store, "a", "wss://a.example/", 1);
        let mut state = PanelState::default();
        for ts in 1..=40 {
            frame(&mut store, "a", WsDirection::Received, &"x".repeat(MB), ts);
            state.refresh(&store);
        }
        let held = store.ws_frames("a", None);
        let shown = state.frames();
        assert!(shown.iter().eq(held.iter().copied()));
        assert!(shown.iter().zip(held).all(|(a, b)| Arc::ptr_eq(a, b)));
        drop(shown);
        // Nobody asks the panel here, as when it is hidden: the memory is free all the same.
        let newest = state.frames.last().unwrap().clone();
        store.release_bodies();
        assert_eq!(state.frames().len(), 4);
        store.clear();
        assert!(newest.upgrade().is_none());
        // One that somebody still reads goes too, with those after it.
        socket(&mut store, "a", "wss://a.example/", 1);
        frame(&mut store, "a", WsDirection::Received, "loaded", 50);
        frame(&mut store, "a", WsDirection::Received, "after", 51);
        state.refresh(&store);
        let loaded = state.frames()[0].clone();
        store.clear();
        state.refresh(&store);
        assert!(state.frames.is_empty());
        assert_eq!(loaded.payload_data, "loaded");
    }

    // ── selection + frame poll ──────────────────────────────────────────────

    #[test]
    fn frame_polling_appends_only_new_frames() {
        let mut store = TrafficStore::default();
        socket(&mut store, "a", "wss://a.example/", 1);
        frame(&mut store, "a", WsDirection::Sent, "one", 10);
        frame(&mut store, "a", WsDirection::Received, "two", 20);
        let mut state = PanelState::default();
        assert_eq!(state.refresh(&store), (true, true));
        assert_eq!(payloads(&state), ["one", "two"]);

        // 바뀐 것이 없으면 다시 그릴 것도 없다.
        assert_eq!(state.refresh(&store), (false, false));
        assert_eq!(payloads(&state), ["one", "two"]);

        frame(&mut store, "a", WsDirection::Received, "three", 30);
        assert_eq!(state.refresh(&store), (true, true));
        assert_eq!(payloads(&state), ["one", "two", "three"]);
    }

    #[test]
    fn skips_late_frame_in_same_millisecond_as_last_frame() {
        // 원본의 커서는 "마지막 시각 + 1" 이다.
        let mut store = TrafficStore::default();
        socket(&mut store, "a", "wss://a.example/", 1);
        frame(&mut store, "a", WsDirection::Sent, "first", 10);
        let mut state = PanelState::default();
        state.refresh(&store);
        frame(&mut store, "a", WsDirection::Received, "same-ms", 10);
        frame(&mut store, "a", WsDirection::Received, "next-ms", 11);
        assert_eq!(state.poll_frames(&store), 1);
        assert_eq!(payloads(&state), ["first", "next-ms"]);
    }

    #[test]
    fn frame_at_u64_max_time_does_not_overflow_cursor() {
        let mut store = TrafficStore::default();
        socket(&mut store, "a", "wss://a.example/", 1);
        frame(&mut store, "a", WsDirection::Received, "last", u64::MAX);
        let mut state = PanelState::default();
        state.refresh(&store);
        assert_eq!(payloads(&state), ["last"]);
        state.poll_frames(&store);
    }

    #[test]
    fn first_poll_fetches_only_latest_100() {
        let mut store = TrafficStore::default();
        socket(&mut store, "a", "wss://a.example/", 1);
        for ts in 1..=130 {
            frame(&mut store, "a", WsDirection::Received, &ts.to_string(), ts);
        }
        let mut state = PanelState::default();
        state.refresh(&store);
        assert_eq!(state.frames().len(), 100);
        assert_eq!(payloads(&state)[0], "31");
    }

    #[test]
    fn selecting_other_connection_clears_frames_and_reads_its_own() {
        let mut store = TrafficStore::default();
        socket(&mut store, "a", "wss://a.example/", 1);
        socket(&mut store, "b", "wss://b.example/", 2);
        frame(&mut store, "a", WsDirection::Sent, "from-a", 10);
        frame(&mut store, "b", WsDirection::Sent, "from-b", 5);
        let mut state = PanelState::default();
        state.refresh(&store);
        // 목록은 최신순이라 b 가 먼저 골라진다.
        assert_eq!(state.selected_id(), Some("b"));
        assert_eq!(payloads(&state), ["from-b"]);

        let generation = state.frames_generation();
        state.select("a");
        assert!(state.frames().is_empty());
        assert_eq!(state.frames_generation(), generation + 1);
        // 커서도 0 으로 돌아가서 b 의 마지막 시각보다 이른 프레임도 읽힌다.
        assert_eq!(state.poll_frames(&store), 1);
        assert_eq!(payloads(&state), ["from-a"]);
    }

    #[test]
    fn clicking_selected_connection_again_keeps_frames() {
        let mut store = TrafficStore::default();
        socket(&mut store, "a", "wss://a.example/", 1);
        frame(&mut store, "a", WsDirection::Sent, "kept", 10);
        let mut state = PanelState::default();
        state.refresh(&store);
        let generation = state.frames_generation();
        state.select("a");
        assert_eq!(payloads(&state), ["kept"]);
        assert_eq!(state.frames_generation(), generation);
        assert_eq!(state.poll_frames(&store), 0);
    }

    #[test]
    fn reads_no_frames_without_selection() {
        let mut store = TrafficStore::default();
        frame(&mut store, "a", WsDirection::Sent, "orphan", 10);
        let mut state = PanelState::default();
        assert_eq!(state.poll_frames(&store), 0);
        assert!(state.frames().is_empty());
    }

    // ── live indicator + send button ────────────────────────────────────────

    #[test]
    fn live_socket_has_same_url_and_ready_state_1() {
        let mut state = PanelState::default();
        state.set_connections(vec![connection("a", "wss://a.example/ws")]);
        assert_eq!(state.live(), None);
        assert_eq!(state.live_label_key(), Some("panel.wsSender.noLive"));

        // 닫히는 중(2)이거나 다른 URL 이면 열린 소켓이 아니다.
        state.set_live_sockets(vec![
            live("wss://a.example/ws", 2, "page"),
            live("wss://other.example/ws", 1, "page"),
        ]);
        assert_eq!(state.live(), None);
        assert_eq!(state.send_label_key(), "panel.wsSender.reconnectSend");

        state.set_live_sockets(vec![live("wss://a.example/ws", 1, "page")]);
        assert_eq!(state.live_label_key(), Some("panel.wsSender.live"));
        assert_eq!(state.send_label_key(), "panel.wsSender.send");
    }

    #[test]
    fn iframe_socket_is_shown_with_different_text() {
        let mut state = PanelState::default();
        state.set_connections(vec![connection("a", "wss://a.example/ws")]);
        state.set_live_sockets(vec![live(
            "wss://a.example/ws",
            1,
            "https://widget.example",
        )]);
        assert_eq!(state.live_label_key(), Some("panel.wsSender.liveFrame"));
    }

    #[test]
    fn no_live_socket_indicator_without_selected_connection() {
        let mut state = PanelState::default();
        state.set_live_sockets(vec![live("wss://a.example/ws", 1, "page")]);
        assert_eq!(state.live_label_key(), None);
        assert_eq!(state.live(), None);
        assert_eq!(state.send_label_key(), "panel.wsSender.reconnectSend");
    }

    #[test]
    fn reports_no_change_when_live_socket_list_is_same() {
        let mut state = PanelState::default();
        assert!(state.set_live_sockets(vec![live("wss://a.example/ws", 1, "page")]));
        assert!(!state.set_live_sockets(vec![live("wss://a.example/ws", 1, "page")]));
        assert!(state.set_live_sockets(Vec::new()));
    }

    #[test]
    fn can_send_only_with_connection_and_content_while_not_sending() {
        let mut state = PanelState::default();
        assert!(!state.can_send("hi"));
        state.set_connections(vec![connection("a", "wss://a.example/ws")]);
        assert!(state.can_send("hi"));
        assert!(!state.can_send(""));
        // 공백만 있어도 내용이다: 원본은 trim 하지 않는다.
        assert!(state.can_send(" "));
        state.begin_send("wss://a.example/ws", "hi".into(), false);
        assert!(!state.can_send("hi"));
        assert_eq!(state.send_label_key(), "panel.wsSender.sending");
    }

    // ── sendOn ──────────────────────────────────────────────────────────────

    #[test]
    fn sends_without_reconnect_when_live_socket_exists() {
        let mut state = PanelState::default();
        state.set_live_sockets(vec![live("wss://a.example/ws", 1, "page")]);
        let request = state.begin_send("wss://a.example/ws", "{\"op\":1}".into(), false);
        assert_eq!(
            request,
            SendRequest {
                url: "wss://a.example/ws".into(),
                payload: "{\"op\":1}".into(),
                as_binary: false,
                reconnect: false,
            }
        );
        assert!(state.sending());
    }

    #[test]
    fn requests_reconnect_when_no_live_socket() {
        let mut state = PanelState::default();
        state.set_live_sockets(vec![live("wss://a.example/ws", 3, "page")]);
        let request = state.begin_send("wss://a.example/ws", "AQID".into(), true);
        assert!(request.reconnect);
        assert!(request.as_binary);
    }

    #[test]
    fn successful_send_shows_sent_and_ends_sending() {
        let store = TrafficStore::default();
        let mut state = PanelState::default();
        state.begin_send("wss://a.example/ws", "x".into(), false);
        let outcome = SendOutcome {
            ok: true,
            ..SendOutcome::default()
        };
        state.finish_send("wss://a.example/ws", &outcome, Lang::En, &store);
        assert_eq!(state.send_result(), Some("Sent"));
        assert!(!state.sending());
        state.finish_send("wss://a.example/ws", &outcome, Lang::Ko, &store);
        assert_eq!(state.send_result(), Some("보냈습니다"));
    }

    #[test]
    fn failed_send_shows_error_text_as_is_or_error_when_none() {
        let store = TrafficStore::default();
        let mut state = PanelState::default();
        let failed = SendOutcome {
            ok: false,
            error: Some("no open socket for that URL".into()),
            reconnected: false,
        };
        state.begin_send("wss://a.example/ws", "x".into(), false);
        state.finish_send("wss://a.example/ws", &failed, Lang::Ko, &store);
        assert_eq!(state.send_result(), Some("no open socket for that URL"));
        assert!(!state.sending());

        state.finish_send(
            "wss://a.example/ws",
            &SendOutcome::default(),
            Lang::En,
            &store,
        );
        assert_eq!(state.send_result(), Some("error"));

        // 빈 오류 문구는 원본에서 falsy 라 표시되지 않는다.
        let blank = SendOutcome {
            ok: false,
            error: Some(String::new()),
            reconnected: false,
        };
        state.finish_send("wss://a.example/ws", &blank, Lang::En, &store);
        assert_eq!(state.send_result(), None);
    }

    #[test]
    fn moves_to_new_connection_after_reconnect_send() {
        let mut store = TrafficStore::default();
        socket(&mut store, "old", "wss://a.example/ws", 1);
        socket(&mut store, "other", "wss://b.example/ws", 2);
        frame(&mut store, "old", WsDirection::Received, "before", 5);
        let mut state = PanelState::default();
        state.refresh(&store);
        state.select("old");
        state.poll_frames(&store);
        assert_eq!(payloads(&state), ["before"]);

        // 페이지가 같은 URL 로 다시 열었다: 새 requestId.
        socket(&mut store, "new", "wss://a.example/ws", 3);
        frame(&mut store, "new", WsDirection::Sent, "after", 9);
        let request = state.begin_send("wss://a.example/ws", "after".into(), false);
        assert!(request.reconnect);
        let outcome = SendOutcome {
            ok: true,
            error: None,
            reconnected: true,
        };
        state.finish_send("wss://a.example/ws", &outcome, Lang::En, &store);
        assert_eq!(state.send_result(), Some("Reconnected and sent"));
        // 목록은 최신순이므로 같은 URL 중 새 연결이 먼저 잡힌다.
        assert_eq!(state.selected_id(), Some("new"));
        assert_eq!(state.connections().len(), 3);
        assert!(state.frames().is_empty());
        state.poll_frames(&store);
        assert_eq!(payloads(&state), ["after"]);
    }

    #[test]
    fn a_reconnect_does_not_take_the_user_back_from_another_connection() {
        let mut store = TrafficStore::default();
        socket(&mut store, "a", "wss://a.example/ws", 1);
        socket(&mut store, "b", "wss://b.example/ws", 2);
        let mut state = PanelState::default();
        state.refresh(&store);
        state.select("a");
        state.begin_send("wss://a.example/ws", "x".into(), false);
        // The page takes its time, and the user goes on to b.
        state.select("b");
        socket(&mut store, "a2", "wss://a.example/ws", 3);
        let outcome = SendOutcome {
            ok: true,
            error: None,
            reconnected: true,
        };
        state.finish_send("wss://a.example/ws", &outcome, Lang::En, &store);
        assert_eq!(state.selected_id(), Some("b"));
    }

    #[test]
    fn keeps_selection_when_reconnected_url_is_not_in_list() {
        let mut store = TrafficStore::default();
        socket(&mut store, "a", "wss://a.example/ws", 1);
        let mut state = PanelState::default();
        state.refresh(&store);
        let outcome = SendOutcome {
            ok: true,
            error: None,
            reconnected: true,
        };
        state.begin_send("wss://gone.example/ws", "x".into(), false);
        state.finish_send("wss://gone.example/ws", &outcome, Lang::En, &store);
        assert_eq!(state.selected_id(), Some("a"));
    }

    // ── the panel in a window ───────────────────────────────────────────────

    const A: &str = "wss://a.example/ws";
    const B: &str = "wss://b.example/ws";

    /// The page side: answers `sockets` and `send` from what the test put in.
    #[derive(Default)]
    struct FakePage {
        sockets: Mutex<Option<Vec<LiveSocket>>>,
        /// How often the panel asked for them.
        asked: Mutex<usize>,
        sent: Mutex<Vec<SendRequest>>,
        outcome: Mutex<SendOutcome>,
        /// What the page does to the capture while it sends (a reconnect opens a request).
        on_send: Mutex<Option<Box<dyn Fn() + Send>>>,
    }

    impl FakePage {
        fn with_open(urls: &[&str]) -> Arc<Self> {
            let page = Self::default();
            *page.sockets.lock().unwrap() =
                Some(urls.iter().map(|url| live(url, 1, "page")).collect());
            *page.outcome.lock().unwrap() = SendOutcome {
                ok: true,
                ..SendOutcome::default()
            };
            Arc::new(page)
        }

        fn sent(&self) -> Vec<SendRequest> {
            self.sent.lock().unwrap().clone()
        }
    }

    impl WsHost for FakePage {
        fn sockets(&self) -> Result<Vec<LiveSocket>, String> {
            *self.asked.lock().unwrap() += 1;
            self.sockets
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| "no page".to_owned())
        }

        fn send(&self, request: SendRequest) -> SendOutcome {
            if let Some(effect) = &*self.on_send.lock().unwrap() {
                effect();
            }
            self.sent.lock().unwrap().push(request);
            self.outcome.lock().unwrap().clone()
        }
    }

    /// Two connections; the list is newest first, so "b" is selected at the start.
    fn two_sockets() -> Arc<Mutex<TrafficStore>> {
        let mut store = TrafficStore::default();
        socket(&mut store, "a", A, 1);
        socket(&mut store, "b", B, 2);
        frame(&mut store, "a", WsDirection::Received, "from-a", 10);
        frame(&mut store, "b", WsDirection::Sent, "from-b", 20);
        Arc::new(Mutex::new(store))
    }

    fn open_panel<'a>(
        cx: &'a mut TestAppContext,
        store: &Arc<Mutex<TrafficStore>>,
        page: &Arc<FakePage>,
    ) -> (Entity<WebSocketPanel>, &'a mut VisualTestContext) {
        cx.update(rever_ui_kit::text_input::bind_keys);
        let (store, page) = (store.clone(), page.clone());
        cx.add_window_view(|_, cx| WebSocketPanel::new(store, page, Lang::En, ThemeMode::Light, cx))
    }

    fn click(cx: &mut VisualTestContext, selector: &'static str) {
        let bounds = cx
            .debug_bounds(selector)
            .unwrap_or_else(|| panic!("{selector} is not on screen"));
        cx.simulate_click(bounds.center(), Modifiers::default());
        cx.run_until_parked();
    }

    fn focus_composer(panel: &Entity<WebSocketPanel>, cx: &mut VisualTestContext) {
        panel.update_in(cx, |panel, window, cx| {
            panel
                .composer
                .update(cx, |composer, cx| composer.focus(window, cx))
        });
        cx.run_until_parked();
    }

    fn composer_text(panel: &Entity<WebSocketPanel>, cx: &mut VisualTestContext) -> String {
        panel.read_with(cx, |panel, cx| panel.composer.read(cx).text().to_owned())
    }

    fn shown(panel: &Entity<WebSocketPanel>, cx: &mut VisualTestContext) -> Vec<String> {
        panel.read_with(cx, |panel, _| payloads(&panel.state))
    }

    #[gpui::test]
    fn shows_first_connection_its_frames_and_live_socket_on_open(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        assert_eq!(shown(&panel, cx), ["from-b"]);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.state.selected_id(), Some("b"));
            assert_eq!(panel.state.live_label_key(), Some("panel.wsSender.live"));
            assert_eq!(panel.frame_list.item_count(), 1);
        });
        // 원본의 data-testid 와 같은 이름으로 찾을 수 있다.
        assert!(cx.debug_bounds("ws-live").is_some());
        assert!(cx.debug_bounds("ws-send").is_some());
        // 연결 목록은 폭 180px.
        let row = cx
            .debug_bounds("ws-connection-0")
            .expect("the first connection row");
        assert_eq!(row.size.width, px(179.0));
    }

    #[gpui::test]
    fn no_live_socket_indicator_without_connections(cx: &mut TestAppContext) {
        let store = Arc::new(Mutex::new(TrafficStore::default()));
        let page = FakePage::with_open(&[A]);
        let (panel, cx) = open_panel(cx, &store, &page);
        assert!(cx.debug_bounds("ws-live").is_none());
        assert!(cx.debug_bounds("ws-connection-0").is_none());
        // 보낼 곳이 없으면 Enter 도 버튼도 아무것도 보내지 않는다.
        focus_composer(&panel, cx);
        cx.simulate_input("ping");
        cx.simulate_keystrokes("enter");
        click(cx, "ws-send");
        assert!(page.sent().is_empty());
        assert_eq!(composer_text(&panel, cx), "ping");
    }

    #[gpui::test]
    fn clicking_connection_row_switches_to_its_frames(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        click(cx, "ws-connection-1");
        assert_eq!(shown(&panel, cx), ["from-a"]);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.state.selected_url(), Some(A));
            // a 는 페이지에 열린 소켓이 없다.
            assert_eq!(panel.state.live_label_key(), Some("panel.wsSender.noLive"));
            assert_eq!(panel.state.send_label_key(), "panel.wsSender.reconnectSend");
            assert_eq!(panel.frame_list.item_count(), 1);
        });
    }

    #[gpui::test]
    fn enter_sends_composer_content_to_selected_connection_socket(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        focus_composer(&panel, cx);
        cx.simulate_input("ping");
        cx.simulate_keystrokes("enter");
        assert_eq!(
            page.sent(),
            [SendRequest {
                url: B.into(),
                payload: "ping".into(),
                as_binary: false,
                reconnect: false,
            }]
        );
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.state.send_result(), Some("Sent"));
            assert!(!panel.state.sending());
        });
        // 원본은 보낸 뒤에도 작성란을 비우지 않는다.
        assert_eq!(composer_text(&panel, cx), "ping");
    }

    #[gpui::test]
    fn shift_enter_inserts_newline_without_sending(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        focus_composer(&panel, cx);
        cx.simulate_input("a");
        cx.simulate_keystrokes("shift-enter");
        cx.simulate_input("b");
        assert!(page.sent().is_empty());
        assert_eq!(composer_text(&panel, cx), "a\nb");
        cx.simulate_keystrokes("enter");
        assert_eq!(page.sent().len(), 1);
        assert_eq!(page.sent()[0].payload, "a\nb");
    }

    #[gpui::test]
    fn neither_enter_nor_button_sends_from_empty_composer(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        focus_composer(&panel, cx);
        cx.simulate_keystrokes("enter");
        click(cx, "ws-send");
        assert!(page.sent().is_empty());
        assert_eq!(composer_text(&panel, cx), "");
    }

    #[gpui::test]
    fn send_button_sends_and_asks_reconnect_without_live_socket(cx: &mut TestAppContext) {
        // 페이지에는 a 만 열려 있고, 고른 연결은 b 다.
        let (store, page) = (two_sockets(), FakePage::with_open(&[A]));
        let (panel, cx) = open_panel(cx, &store, &page);
        panel.update(cx, |panel, cx| panel.set_payload("{\"op\":1}", cx));
        cx.run_until_parked();
        click(cx, "ws-send");
        assert_eq!(
            page.sent(),
            [SendRequest {
                url: B.into(),
                payload: "{\"op\":1}".into(),
                as_binary: false,
                reconnect: true,
            }]
        );
    }

    #[gpui::test]
    fn button_shows_sending_and_cannot_resend_while_sending(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        panel.update(cx, |panel, cx| {
            panel.set_payload("ping", cx);
            panel.send(cx);
            // 답이 오기 전.
            assert!(panel.state.sending());
            assert_eq!(panel.state.send_label_key(), "panel.wsSender.sending");
            panel.send(cx);
        });
        cx.run_until_parked();
        assert_eq!(page.sent().len(), 1);
        panel.read_with(cx, |panel, _| {
            assert!(!panel.state.sending());
            assert_eq!(panel.state.send_label_key(), "panel.wsSender.send");
        });
    }

    #[gpui::test]
    fn failed_send_shows_error_in_toolbar(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        *page.outcome.lock().unwrap() = SendOutcome {
            ok: false,
            error: Some("socket closed".into()),
            reconnected: false,
        };
        let (panel, cx) = open_panel(cx, &store, &page);
        panel.update(cx, |panel, cx| {
            panel.set_payload("ping", cx);
            panel.send(cx);
        });
        cx.run_until_parked();
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.state.send_result(), Some("socket closed"));
            assert!(!panel.state.sending());
        });
    }

    #[gpui::test]
    fn what_waits_for_a_socket_that_is_gone_goes_to_no_other(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[A, B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        click(cx, "ws-connection-1");
        panel.update(cx, |panel, cx| panel.set_payload("for a", cx));
        {
            let mut store = store.lock().unwrap();
            store.clear();
            socket(&mut store, "b2", B, 30);
        }
        panel.update(cx, |panel, cx| {
            panel.refresh(cx);
            panel.send(cx);
        });
        cx.run_until_parked();
        assert!(page.sent().is_empty());
        assert_eq!(composer_text(&panel, cx), "for a");
        // The user picks the next one.
        click(cx, "ws-connection-0");
        panel.update(cx, |panel, cx| panel.send(cx));
        cx.run_until_parked();
        assert_eq!(page.sent()[0].url, B);
    }

    #[test]
    fn a_binary_frame_shows_its_text_where_it_is_text() {
        let binary = |bytes: &[u8]| {
            let payload = STANDARD.encode(bytes);
            (frame_text(2, &payload).into_owned(), payload)
        };
        let json = "{\"op\":\"\u{d55c}\"}\n";
        assert_eq!(binary(json.as_bytes()).0, json);
        // Bytes and a character that was cut stay base64, and so does a text that is some.
        for bytes in [&[1, 2, 3][..], &[0x7b, 0xed][..]] {
            let (shown, payload) = binary(bytes);
            assert_eq!(shown, payload);
        }
        assert_eq!(frame_text(1, "dGV4dA=="), "dGV4dA==");
        // As much of a long one as of any other, wherever the cut goes through.
        for start in ["", "a", "ab"] {
            let long = format!("{start}{}", "\u{d55c}".repeat(4000));
            assert_eq!(binary(long.as_bytes()).0, display_payload(&long));
        }
        let emoji = format!(
            "{}\u{1f600} and more",
            "\u{d55c}".repeat(PAYLOAD_PREVIEW_UNITS)
        );
        assert_eq!(binary(emoji.as_bytes()).0, display_payload(&emoji));
    }

    #[gpui::test]
    fn resend_button_resends_frame_with_its_binary_flag(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        store.lock().unwrap().append_ws_frame(
            "b",
            WsFrame {
                direction: WsDirection::Received,
                opcode: 2,
                payload_data: "AQID".into(),
                timestamp: 30,
                mask: None,
            },
        );
        let (panel, cx) = open_panel(cx, &store, &page);
        assert_eq!(shown(&panel, cx), ["from-b", "AQID"]);
        assert!(cx.debug_bounds("ws-is-binary-1").is_some());
        assert!(cx.debug_bounds("ws-is-binary-0").is_none());
        click(cx, "ws-resend-1");
        click(cx, "ws-resend-0");
        let sent = page.sent();
        assert_eq!(sent.len(), 2);
        assert_eq!(
            (sent[0].payload.as_str(), sent[0].as_binary),
            ("AQID", true)
        );
        assert_eq!(
            (sent[1].payload.as_str(), sent[1].as_binary),
            ("from-b", false)
        );
        assert!(
            sent.iter()
                .all(|request| request.url == B && !request.reconnect)
        );
        // 재전송은 작성란을 건드리지 않는다.
        assert_eq!(composer_text(&panel, cx), "");
    }

    #[gpui::test]
    fn edited_binary_frame_goes_out_as_bytes_until_another_text_takes_its_place(
        cx: &mut TestAppContext,
    ) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let binary = WsFrame {
            direction: WsDirection::Sent,
            opcode: 2,
            payload_data: "AQID".into(),
            timestamp: 30,
            mask: None,
        };
        store.lock().unwrap().append_ws_frame("b", binary);
        let (panel, cx) = open_panel(cx, &store, &page);
        let sent = |page: &FakePage| {
            let sent = page.sent();
            let last = sent.last().unwrap();
            (last.payload.clone(), last.as_binary)
        };
        click(cx, "ws-edit-1");
        assert!(
            cx.debug_bounds("ws-binary").is_some(),
            "nothing says base64"
        );
        // An edit passes through text that is no whole base64.
        cx.simulate_input("BAUG");
        cx.simulate_keystrokes("enter");
        assert_eq!(sent(&page), ("AQIDBAUG".to_owned(), true));
        cx.simulate_keystrokes("backspace backspace backspace backspace enter");
        assert_eq!(sent(&page), ("AQID".to_owned(), true));
        // Typed over the selection: `ping` is base64 too, and would be three other bytes.
        cx.simulate_keystrokes("secondary-a p i n g enter");
        assert_eq!(sent(&page), ("ping".to_owned(), false));
        assert!(cx.debug_bounds("ws-binary").is_none(), "still says base64");
        for pasted in ["pong", "{\"op\":1}", "A text"] {
            click(cx, "ws-edit-1");
            cx.write_to_clipboard(gpui::ClipboardItem::new_string(pasted.to_owned()));
            cx.simulate_keystrokes("secondary-a secondary-v enter");
            assert_eq!(sent(&page), (pasted.to_owned(), false));
        }
        click(cx, "ws-edit-1");
        cx.simulate_keystrokes("secondary-a backspace");
        cx.simulate_input("Ab");
        cx.simulate_keystrokes("enter");
        assert_eq!(sent(&page), ("Ab".to_owned(), false));
        // A text that begins like the frame cannot be told from an edit: the mark says so,
        // and a click takes it off.
        click(cx, "ws-edit-1");
        cx.simulate_keystrokes("secondary-a");
        cx.simulate_input("Also");
        click(cx, "ws-binary");
        assert!(cx.debug_bounds("ws-binary").is_none());
        click(cx, "ws-send");
        assert_eq!(sent(&page), ("Also".to_owned(), false));
        assert_eq!(composer_text(&panel, cx), "Also");
        // A text frame after a binary one is text.
        click(cx, "ws-edit-1");
        click(cx, "ws-edit-0");
        cx.simulate_keystrokes("enter");
        assert_eq!(sent(&page), ("from-b".to_owned(), false));
    }

    #[gpui::test]
    fn edit_button_loads_untruncated_payload_into_composer_and_focuses(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let long = format!("SEND\ndestination:/app\n\n{}", "x".repeat(2000));
        frame(
            &mut store.lock().unwrap(),
            "b",
            WsDirection::Received,
            &long,
            30,
        );
        let (panel, cx) = open_panel(cx, &store, &page);
        click(cx, "ws-edit-1");
        // 행에는 1024자까지만 보이지만 작성란에는 전부 올라간다.
        assert_eq!(composer_text(&panel, cx), long);
        assert!(page.sent().is_empty());
        // 포커스가 작성란에 있으므로 바로 고쳐서 보낼 수 있다.
        cx.simulate_input("!");
        cx.simulate_keystrokes("enter");
        assert_eq!(page.sent().len(), 1);
        assert_eq!(page.sent()[0].payload, format!("{long}!"));
    }

    #[gpui::test]
    fn crlf_frame_sent_unedited_stays_crlf_and_edited_goes_as_lf(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let stomp = "SEND\r\ndestination:/app\r\n\r\nbody";
        frame(
            &mut store.lock().unwrap(),
            "b",
            WsDirection::Received,
            stomp,
            30,
        );
        let (panel, cx) = open_panel(cx, &store, &page);
        click(cx, "ws-edit-1");
        // setPayload(f.payloadData) 뒤 바로 Send: 상태는 받은 문자열 그대로다.
        click(cx, "ws-send");
        assert_eq!(page.sent()[0].payload, stomp);
        // 한 글자라도 치면 textarea 의 값(LF)이 상태가 된다.
        cx.simulate_input("!");
        cx.simulate_keystrokes("enter");
        assert_eq!(page.sent()[1].payload, "SEND\ndestination:/app\n\nbody!");
        assert_eq!(composer_text(&panel, cx), "SEND\ndestination:/app\n\nbody!");
    }

    #[gpui::test]
    fn cmd_enter_and_ctrl_enter_send_but_composing_enter_does_not(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        focus_composer(&panel, cx);
        cx.simulate_input("ping");
        cx.simulate_keystrokes("secondary-enter");
        cx.simulate_keystrokes("ctrl-enter");
        assert_eq!(page.sent().len(), 2);
        assert_eq!(composer_text(&panel, cx), "ping");

        // isComposing 인 Enter 는 IME 의 것이다.
        let composer = panel.read_with(cx, |panel, _| panel.composer.clone());
        composer.update_in(cx, |composer, window, cx| {
            use gpui::EntityInputHandler;
            composer.replace_and_mark_text_in_range(None, "한", Some(1..1), window, cx)
        });
        cx.run_until_parked();
        cx.simulate_keystrokes("enter");
        assert_eq!(page.sent().len(), 2);
    }

    #[gpui::test]
    fn reads_new_frames_every_second_and_scrolls_list_to_bottom(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        for index in 0..150 {
            let text = format!("tick-{index}");
            frame(
                &mut store.lock().unwrap(),
                "b",
                WsDirection::Received,
                &text,
                100 + index,
            );
        }
        // 아직 1초가 지나지 않았다.
        assert_eq!(shown(&panel, cx).len(), 1);
        cx.executor().advance_clock(POLL);
        cx.run_until_parked();
        // 한 번의 폴링은 최근 100개만 가져온다.
        let frames = shown(&panel, cx);
        assert_eq!(frames.len(), 101);
        assert_eq!(frames.last().map(String::as_str), Some("tick-149"));
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.frame_list.item_count(), 101);
            // 창보다 긴 목록에서 마지막 행이 그려져 있다 = 맨 아래로 내려갔다.
            assert!(panel.frame_list.bounds_for_item(100).is_some());
            assert!(panel.frame_list.bounds_for_item(0).is_none());
        });
    }

    /// Log frames on socket "b", one for each number, and tell the panel, as the host does.
    fn tick(
        numbers: std::ops::Range<u64>,
        store: &Mutex<TrafficStore>,
        panel: &Entity<WebSocketPanel>,
        cx: &mut VisualTestContext,
    ) {
        for n in numbers {
            let mut store = store.lock().unwrap();
            let text = format!("tick-{n}");
            frame(&mut store, "b", WsDirection::Received, &text, 100 + n);
        }
        panel.update(cx, |panel, cx| panel.refresh(cx));
        cx.run_until_parked();
    }

    /// The frame at the top of the view, and how much of its row is scrolled out.
    fn top(panel: &Entity<WebSocketPanel>, cx: &mut VisualTestContext) -> (String, Pixels) {
        let frames = shown(panel, cx);
        let top = panel.read_with(cx, |panel, _| panel.frame_list.logical_scroll_top());
        (frames[top.item_ix].clone(), top.offset_in_item)
    }

    fn at_end(panel: &Entity<WebSocketPanel>, cx: &mut VisualTestContext) -> bool {
        panel.read_with(cx, |panel, _| tail_list::at_end(&panel.frame_list))
    }

    /// Turn the wheel over the frames: up for more than zero.
    fn wheel(cx: &mut VisualTestContext, y: f32) {
        cx.simulate_event(ScrollEvent {
            position: point(px(600.0), px(200.0)),
            delta: ScrollDelta::Pixels(point(px(0.0), px(y))),
            ..Default::default()
        });
        cx.run_until_parked();
    }

    #[gpui::test]
    fn a_reader_keeps_the_frame_when_older_ones_go(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        for start in (0..2000).step_by(100) {
            tick(start..start + 100, &store, &panel, cx);
        }
        assert!(at_end(&panel, cx));
        wheel(cx, 110.0);
        let reading = top(&panel, cx);
        tick(2000..2050, &store, &panel, cx);
        assert_eq!(shown(&panel, cx).first().unwrap(), "tick-50");
        assert_eq!(
            panel.read_with(cx, |panel, _| panel.frame_list.item_count()),
            2000
        );
        assert_eq!(top(&panel, cx), reading);
        // Back at the end, the view follows again.
        for _ in 0..20 {
            wheel(cx, -150.0);
        }
        tick(2050..2060, &store, &panel, cx);
        assert!(at_end(&panel, cx));
    }

    #[gpui::test]
    fn a_reader_keeps_the_frame_when_the_store_runs_low_on_memory(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        for n in 0..100 {
            let text = format!("{n} {}", "x".repeat(100 * 1024));
            let mut store = store.lock().unwrap();
            frame(&mut store, "b", WsDirection::Received, &text, 100 + n);
        }
        panel.update(cx, |panel, cx| panel.refresh(cx));
        cx.run_until_parked();
        wheel(cx, 110.0);
        let reading = top(&panel, cx);
        store.lock().unwrap().release_bodies();
        panel.update(cx, |panel, cx| panel.refresh(cx));
        cx.run_until_parked();
        assert_eq!(shown(&panel, cx).len(), 40);
        assert!(top(&panel, cx) == reading);
    }

    #[gpui::test]
    fn a_click_is_for_the_frame_that_was_pressed_when_older_ones_go(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        // From the 34th on, each new frame takes the place of the oldest one.
        let add = |n: u64, cx: &mut VisualTestContext| {
            let text = format!("{n} {}", "x".repeat(1024 * 1024));
            let mut capture = store.lock().unwrap();
            frame(&mut capture, "b", WsDirection::Received, &text, 100 + n);
            drop(capture);
            panel.update(cx, |panel, cx| panel.refresh(cx));
            cx.run_until_parked();
        };
        for n in 0..40 {
            add(n, cx);
        }
        // Press the button of the row `up` rows above the last one, a frame comes, release.
        let press = |up: usize, cx: &mut VisualTestContext| {
            let rows = panel.read_with(cx, |panel, _| panel.frame_list.item_count());
            let selector: &'static str = format!("ws-resend-{}", rows - 1 - up).leak();
            let at = cx.debug_bounds(selector).unwrap().center();
            let (button, none) = (gpui::MouseButton::Left, Modifiers::default());
            cx.simulate_mouse_down(at, button, none);
            let n = 100 + page.sent().len() as u64 + up as u64;
            add(n, cx);
            cx.simulate_mouse_up(at, button, none);
            cx.run_until_parked();
        };
        // At the end the new frame moved under the pointer: that is no click on it.
        press(0, cx);
        assert!(page.sent().is_empty());
        // A reader's rows stay in place, so the frame pressed is the one that is sent.
        wheel(cx, 300.0);
        let last = shown(&panel, cx);
        let pressed = last[last.len() - 1 - 8].clone();
        press(8, cx);
        assert_eq!(page.sent().len(), 1);
        assert!(page.sent()[0].payload == pressed);
    }

    #[gpui::test]
    fn sending_brings_a_reader_back_to_the_end(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        tick(0..100, &store, &panel, cx);
        wheel(cx, 110.0);
        assert!(!at_end(&panel, cx));
        focus_composer(&panel, cx);
        cx.simulate_input("ping");
        cx.simulate_keystrokes("enter");
        assert_eq!(page.sent().len(), 1);
        assert!(at_end(&panel, cx));
    }

    #[gpui::test]
    fn rechecks_live_sockets_every_2_seconds_keeping_old_list_on_error(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[]));
        let (panel, cx) = open_panel(cx, &store, &page);
        let label = |cx: &mut VisualTestContext| {
            panel.read_with(cx, |panel, _| panel.state.live_label_key())
        };
        assert_eq!(label(cx), Some("panel.wsSender.noLive"));

        *page.sockets.lock().unwrap() = Some(vec![live(B, 1, "https://widget.example")]);
        cx.executor().advance_clock(POLL);
        cx.run_until_parked();
        assert_eq!(label(cx), Some("panel.wsSender.noLive"));
        cx.executor().advance_clock(POLL);
        cx.run_until_parked();
        assert_eq!(label(cx), Some("panel.wsSender.liveFrame"));

        // ws:sockets 가 { error } 를 주면 원본은 상태를 바꾸지 않는다.
        *page.sockets.lock().unwrap() = None;
        cx.executor().advance_clock(SOCKETS_POLL);
        cx.run_until_parked();
        assert_eq!(label(cx), Some("panel.wsSender.liveFrame"));
    }

    /// The panel in a window that can stop drawing it, as the app does when it is closed.
    struct Drawer {
        panel: Entity<WebSocketPanel>,
        open: bool,
    }

    impl Render for Drawer {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            div()
                .size_full()
                .children(self.open.then(|| self.panel.clone()))
        }
    }

    // The panel asked every two seconds for as long as the app ran, opened or not.
    #[gpui::test]
    fn the_page_is_not_asked_while_the_panel_is_off_screen(cx: &mut TestAppContext) {
        cx.update(rever_ui_kit::text_input::bind_keys);
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (drawer, cx) = cx.add_window_view({
            let page = page.clone();
            move |_, cx| Drawer {
                panel: cx
                    .new(|cx| WebSocketPanel::new(store, page, Lang::En, ThemeMode::Light, cx)),
                open: false,
            }
        });
        let set_open = |open: bool, cx: &mut VisualTestContext| {
            drawer.update(cx, |drawer, cx| {
                drawer.open = open;
                cx.notify();
            });
            cx.run_until_parked();
        };
        let tick = |cx: &mut VisualTestContext| {
            cx.executor().advance_clock(SOCKETS_POLL);
            cx.run_until_parked();
        };
        let asked = || *page.asked.lock().unwrap();
        let live = |cx: &mut VisualTestContext| {
            drawer.read_with(cx, |drawer, cx| {
                drawer.panel.read(cx).state.live().is_some()
            })
        };
        tick(cx);
        tick(cx);
        assert_eq!(asked(), 0);
        // Shown, it asks at once and then with every tick.
        set_open(true, cx);
        assert_eq!((asked(), live(cx)), (1, true));
        tick(cx);
        tick(cx);
        assert_eq!(asked(), 3);
        set_open(false, cx);
        // Drawn since the last tick: this one still asks.
        tick(cx);
        for _ in 0..3 {
            tick(cx);
        }
        assert_eq!(asked(), 4);
        // Shown again on a page that does not answer: the socket was of the page before.
        *page.sockets.lock().unwrap() = None;
        set_open(true, cx);
        assert_eq!((asked(), live(cx)), (5, false));
    }

    // The panel took itself for closed, and asked twice when the answer came.
    #[gpui::test]
    fn a_page_that_answers_late_is_asked_once_and_keeps_its_socket(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        let answer = |cx: &mut VisualTestContext, pending: bool| {
            panel.update(cx, |panel, cx| {
                let read = cx.spawn(async |_, _| std::future::pending().await);
                panel.sockets_read = pending.then_some(read);
                cx.notify();
            });
            cx.run_until_parked();
        };
        let asked = || *page.asked.lock().unwrap();
        // Drawn while it waits, and then not any more: nothing changes.
        answer(cx, true);
        for _ in 0..3 {
            cx.executor().advance_clock(SOCKETS_POLL);
            cx.run_until_parked();
        }
        assert_eq!(asked(), 1);
        *page.sockets.lock().unwrap() = None;
        answer(cx, false);
        assert_eq!(asked(), 1);
        panel.read_with(cx, |panel, _| assert!(panel.state.live().is_some()));
    }

    #[gpui::test]
    fn reconnect_send_selects_new_connection_and_shows_its_frames(cx: &mut TestAppContext) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[]));
        *page.outcome.lock().unwrap() = SendOutcome {
            ok: true,
            error: None,
            reconnected: true,
        };
        let capture = store.clone();
        *page.on_send.lock().unwrap() = Some(Box::new(move || {
            let mut store = capture.lock().unwrap();
            socket(&mut store, "b2", B, 3);
            frame(&mut store, "b2", WsDirection::Sent, "ping", 40);
        }));
        let (panel, cx) = open_panel(cx, &store, &page);
        panel.update(cx, |panel, cx| {
            panel.set_payload("ping", cx);
            panel.send(cx);
        });
        cx.run_until_parked();
        assert!(page.sent()[0].reconnect);
        assert_eq!(shown(&panel, cx), ["ping"]);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.state.selected_id(), Some("b2"));
            assert_eq!(panel.state.send_result(), Some("Reconnected and sent"));
            assert_eq!(panel.state.connections().len(), 3);
            assert_eq!(panel.frame_list.item_count(), 1);
        });
    }

    #[gpui::test]
    fn cleared_capture_empties_connection_list_and_refresh_applies_at_once(
        cx: &mut TestAppContext,
    ) {
        let (store, page) = (two_sockets(), FakePage::with_open(&[B]));
        let (panel, cx) = open_panel(cx, &store, &page);
        store.lock().unwrap().clear();
        // 호스트가 부르는 refresh 는 1초를 기다리지 않는다.
        panel.update(cx, |panel, cx| panel.refresh(cx));
        cx.run_until_parked();
        panel.read_with(cx, |panel, _| {
            assert!(panel.state.connections().is_empty());
            assert_eq!(panel.state.selected_id(), None);
            assert_eq!(panel.state.live_label_key(), None);
            // The store dropped its frames, so they are gone here too.
            assert_eq!(panel.frame_list.item_count(), 0);
        });
    }

    // ── IPC shapes ──────────────────────────────────────────────────────────

    #[test]
    fn ipc_values_travel_as_camel_case_fields() {
        let socket: LiveSocket =
            serde_json::from_str(r#"{"url":"wss://a.example/ws","readyState":1,"frame":"page"}"#)
                .unwrap();
        assert_eq!(socket, live("wss://a.example/ws", 1, "page"));

        let request = SendRequest {
            url: "wss://a.example/ws".into(),
            payload: "x".into(),
            as_binary: true,
            reconnect: false,
        };
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            serde_json::json!({
                "url": "wss://a.example/ws", "payload": "x", "asBinary": true, "reconnect": false
            })
        );
        assert_eq!(
            serde_json::to_value(connection("7", "wss://a.example/ws")).unwrap(),
            serde_json::json!({ "requestId": "7", "url": "wss://a.example/ws", "startedAt": 0 })
        );
    }

    #[test]
    fn send_outcome_tolerates_missing_and_unknown_fields() {
        // main 은 message 도 보내고, reconnected 와 error 는 있을 때만 보낸다.
        let outcome: SendOutcome =
            serde_json::from_str(r#"{"ok":true,"message":"sent 5 bytes"}"#).unwrap();
        assert_eq!(
            outcome,
            SendOutcome {
                ok: true,
                error: None,
                reconnected: false
            }
        );
        let failed: SendOutcome = serde_json::from_str(r#"{"ok":false,"error":"closed"}"#).unwrap();
        assert_eq!(failed.error.as_deref(), Some("closed"));
        assert!(serde_json::from_str::<SendOutcome>("not json").is_err());
    }

    // ── local tokens ────────────────────────────────────────────────────────

    #[test]
    fn tokens_missing_from_theme_follow_light_and_dark_themes() {
        let dark = ExtraColors::of(&Theme::dark());
        assert!(dark.row_active == rgb(0x1d2a3a));
        assert!(dark.status_info == rgb(0x74b9ff));
        assert!(dark.status_ok == rgb(0x6ee7b7));
        let light = ExtraColors::of(&Theme::light());
        assert!(light.row_active == rgb(0xe3edfa));
        assert!(light.status_info == rgb(0x1a5fb4));
        assert!(light.status_ok == rgb(0x1f7a34));
    }

    #[test]
    fn brightened_color_channels_do_not_exceed_1() {
        let color = brighter(rgb(0xff8000));
        assert_eq!(color.r, 1.0);
        assert!((color.g - (128.0 / 255.0) * 1.1).abs() < 1e-6);
        assert_eq!(color.b, 0.0);
        assert_eq!(color.a, 1.0);
    }
}
