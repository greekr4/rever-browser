//! Port of `src/renderer/src/components/repeater/RepeaterPanel.tsx` — the HTTP repeater:
//! the request loaded from Traffic on the left (method, URL, headers, body), the newest
//! response on the right, and the sends so far in a strip underneath.
//!
//! The React component reads the zustand store and sends over IPC. Here the store is the
//! host's [`RepeaterStore`] entity, shared with whatever loads requests into it, and
//! `window.rev.repeater.sendRaw` is the host's [`RepeaterSender`].

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{
    AnyElement, App, ClickEvent, Context, Div, DragMoveEvent, Entity, FontWeight, MouseButton,
    MouseDownEvent, Rgba, SharedString, Subscription, Window, deferred, div, prelude::*, px,
    relative,
};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::scrollbar::Scroll;
use rever_ui_kit::theme::{Theme, ThemeMode};
use rever_ui_traffic::json_view::{JsonView, parse_json, stringify_pretty};

use crate::repeater::{
    Headers, HistoryEntry, RepeaterRequestSpec, RepeaterResponse, RepeaterStore, Source,
};
use crate::text_area::TextArea;
use crate::ui::{
    ButtonKind, LINE_HEIGHT, MONO, SANS, Tokens, button, clickable, empty, field_box, select_box,
    select_menu, select_option, tooltip,
};

/// A body longer than this stays in the viewer that draws only what is in view: a
/// text field shapes its whole text. The viewer's raw text has the same limit.
const TEXT_FIELD_MAX_BYTES: usize = rever_ui_traffic::json_view::FIELD_MAX_BYTES;

pub const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/// `window.rev.repeater.sendRaw`: sends the request from the page and answers with what
/// came back. It may block; the panel calls it off the main thread. A send that reached
/// no response is still `Ok`, with status 0 and `error` set; `Err` is the call itself
/// failing (the IPC rejecting), or why nothing was sent.
pub trait RepeaterSender: Send + Sync + 'static {
    /// `source` is the page that sent the request, as far as it is known, and `None` for a
    /// request that was typed.
    fn send_raw(
        &self,
        spec: RepeaterRequestSpec,
        source: Option<&Source>,
    ) -> Result<RepeaterResponse, String>;

    /// Whether a header goes out as it is typed. The sender sets the others itself, and the
    /// panel says so at their rows.
    fn sends_header(&self, name: &str) -> bool;

    /// Whether a page sends the request. The browser then adds headers of its own, the
    /// cookies among them, and a GET or a HEAD has no body.
    fn is_page(&self) -> bool {
        false
    }
}

// ── header table edits ──────────────────────────────────────────────────────

/// `entriesToHeaders`: a row without a name is dropped, and of two rows with one name
/// the first keeps its place with the second's value.
fn entries_to_headers<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str)>) -> Headers {
    entries
        .into_iter()
        .filter(|(key, _)| !key.is_empty())
        .collect()
}

/// `setHeaderKey`: the row at `index` gets a new name.
pub fn set_header_key(headers: &Headers, index: usize, new_key: &str) -> Headers {
    entries_to_headers(
        headers
            .entries()
            .iter()
            .enumerate()
            .map(|(at, (key, value))| {
                let key = if at == index { new_key } else { key.as_str() };
                (key, value.as_str())
            }),
    )
}

/// `setHeaderValue`
pub fn set_header_value(headers: &Headers, index: usize, value: &str) -> Headers {
    entries_to_headers(
        headers
            .entries()
            .iter()
            .enumerate()
            .map(|(at, (key, old))| {
                let value = if at == index { value } else { old.as_str() };
                (key.as_str(), value)
            }),
    )
}

/// `removeHeader`
pub fn remove_header(headers: &Headers, index: usize) -> Headers {
    entries_to_headers(
        headers
            .entries()
            .iter()
            .enumerate()
            .filter(|(at, _)| *at != index)
            .map(|(_, (key, value))| (key.as_str(), value.as_str())),
    )
}

/// `addHeader`: an empty `X-New-Header`, numbered when that name is taken.
pub fn add_header(headers: &Headers) -> Headers {
    let mut name = "X-New-Header".to_owned();
    let mut n = 1;
    while headers.contains(&name) {
        name = format!("X-New-Header-{n}");
        n += 1;
    }
    let mut next = headers.clone();
    next.set(name, "");
    next
}

// ── what the response side prints ───────────────────────────────────────────

/// `statusColor`: 0 is a send that got no response. Anything from 1 to 299 takes the 2xx
/// color, unlike the traffic list's `Theme::http_status`.
pub fn status_color(theme: &Theme, status: u32) -> Rgba {
    match status {
        0 => theme.http_none,
        500.. => theme.http_5xx,
        400.. => theme.http_4xx,
        300.. => theme.http_3xx,
        _ => theme.http_2xx,
    }
}

/// `formatBytes`. `toFixed(1)` rounds a half up (1280 bytes are "1.3KB"), where Rust's
/// `{:.1}` rounds it to even, so the tenths are counted in integers.
pub fn format_bytes(n: u64) -> String {
    const KB: u128 = 1024;
    const MB: u128 = 1024 * 1024;
    let tenths = |unit: u128| (u128::from(n) * 10 + unit / 2) / unit;
    if u128::from(n) < KB {
        format!("{n}B")
    } else if u128::from(n) < MB {
        let tenths = tenths(KB);
        format!("{}.{}KB", tenths / 10, tenths % 10)
    } else {
        let tenths = tenths(MB);
        format!("{}.{}MB", tenths / 10, tenths % 10)
    }
}

/// The body field's placeholder.
pub fn body_placeholder(method: &str, lang: Lang) -> &'static str {
    lang.t(if method == "GET" || method == "HEAD" {
        "repeater.bodyNone"
    } else {
        "repeater.bodyPlaceholder"
    })
}

/// "Headers (3)", over the headers of the request and of the response.
fn headers_caption(count: usize, lang: Lang) -> String {
    lang.t("repeater.headers")
        .replace("{n}", &count.to_string())
}

/// The response headers as the `<pre>` lists them.
pub fn headers_text(headers: &Headers) -> String {
    headers
        .entries()
        .iter()
        .map(|(key, value)| format!("{key}: {value}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `status || fallback`: a status of 0 prints the fallback.
fn status_label(status: u32, fallback: &str) -> String {
    if status == 0 {
        fallback.to_owned()
    } else {
        status.to_string()
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// The name and value fields of one header row. The subscriptions report edits and end
/// with the row.
struct HeaderRow {
    key: Entity<TextArea>,
    value: Entity<TextArea>,
    _subscriptions: [Subscription; 2],
}

/// The narrowest the request or the response is drawn, and so the narrowest the
/// border between them can be dragged to leave either.
const MIN_PANE_W: f32 = 240.0;
/// The narrowest the URL field is drawn. The least pane width leaves it more than
/// this next to the method select, so the start of the address can always be read.
const MIN_URL_W: f32 = 120.0;
/// The narrowest the panel shows both columns whole.
pub const MIN_PANEL_WIDTH: f32 = 2.0 * MIN_PANE_W;
/// The strip over the border between the two that takes the drag.
const HANDLE_W: f32 = 6.0;

/// What the dragged border between the request and the response carries.
struct PaneDrag;

/// The request column's width once the border is dragged to `x`, measured from the
/// left edge of a row that is `row` wide.
fn dragged_request_width(x: f32, row: f32) -> f32 {
    x.clamp(MIN_PANE_W, (row - MIN_PANE_W).max(MIN_PANE_W))
}

pub struct RepeaterPanel {
    store: Entity<RepeaterStore>,
    sender: Arc<dyn RepeaterSender>,
    lang: Lang,
    theme_mode: ThemeMode,
    url: Entity<TextArea>,
    header_rows: Vec<HeaderRow>,
    body: Entity<TextArea>,
    method_open: bool,
    /// The `<details>` of the response headers; a new send closes it again.
    headers_open: bool,
    /// The viewer of the newest response's body, with the `ts` of the entry it shows.
    body_view: Option<(u64, Entity<JsonView>)>,
    /// The headers and the body of the newest response in fields like the one of
    /// the request body but read only: a drag selects their text and Cmd+C copies it.
    response_headers: Entity<TextArea>,
    response_text: Entity<TextArea>,
    /// The body parsed as JSON: it can be shown as a tree too.
    response_is_json: bool,
    /// The tree is shown in place of the text field.
    response_tree: bool,
    request_scroll: Scroll,
    response_scroll: Scroll,
    _subscriptions: Vec<Subscription>,
}

impl RepeaterPanel {
    pub fn new(
        store: Entity<RepeaterStore>,
        sender: Arc<dyn RepeaterSender>,
        lang: Lang,
        theme_mode: ThemeMode,
        cx: &mut Context<Self>,
    ) -> Self {
        let url = cx.new(|cx| TextArea::single_line("", cx));
        let body = cx.new(|cx| TextArea::new(body_placeholder("", lang), cx));
        let response_headers = cx.new(TextArea::read_only);
        let response_text = cx.new(TextArea::read_only);
        let subscriptions = vec![
            cx.observe(&store, |this, _, cx| this.sync_from_store(cx)),
            cx.observe(&url, |this, _, cx| this.on_field_edited(cx)),
            cx.observe(&body, |this, _, cx| this.on_field_edited(cx)),
            // Their boxes are as high as their text: draw again when that changes.
            cx.observe(&response_headers, |_, _, cx| cx.notify()),
            cx.observe(&response_text, |_, _, cx| cx.notify()),
        ];
        let mut panel = Self {
            store,
            sender,
            lang,
            theme_mode,
            url,
            header_rows: Vec::new(),
            body,
            method_open: false,
            headers_open: false,
            body_view: None,
            response_headers,
            response_text,
            response_is_json: false,
            response_tree: false,
            request_scroll: Scroll::default(),
            response_scroll: Scroll::default(),
            _subscriptions: subscriptions,
        };
        panel.sync_from_store(cx);
        panel
    }

    fn new_header_row(cx: &mut Context<Self>) -> HeaderRow {
        let key = cx.new(|cx| TextArea::single_line("", cx));
        let value = cx.new(|cx| TextArea::single_line("", cx));
        let subscriptions = [
            cx.observe(&key, |this, _, cx| this.on_field_edited(cx)),
            cx.observe(&value, |this, _, cx| this.on_field_edited(cx)),
        ];
        HeaderRow {
            key,
            value,
            _subscriptions: subscriptions,
        }
    }

    /// The store changed (a load, a restore, a send, or this panel's own edit): make the
    /// fields show it. A field that already shows its value is left alone, so typing
    /// keeps its cursor.
    fn sync_from_store(&mut self, cx: &mut Context<Self>) {
        let (loading, latest_ts) = {
            let store = self.store.read(cx);
            (
                store.loading(),
                store.history().first().map(|entry| entry.ts),
            )
        };
        if loading {
            // `latest && !loading` unmounts the response while a send is out, which
            // resets the `<details>` and the body viewer.
            self.headers_open = false;
            self.body_view = None;
        } else if self.body_view.as_ref().map(|(ts, _)| *ts) != latest_ts {
            self.body_view = self.new_body_view(cx);
            self.fill_response_fields(cx);
        }

        let Some(active) = self.store.read(cx).active().cloned() else {
            self.method_open = false;
            self.header_rows.clear();
            cx.notify();
            return;
        };
        set_field(&self.url, &active.url, cx);
        let body = active.body.as_deref().unwrap_or_default();
        let (page, lang) = (self.sender.is_page(), self.lang);
        self.body.update(cx, |field, cx| {
            if field.text() != body {
                field.set_text(body, cx);
            }
            // Only a page leaves the body of a GET out.
            let method = if page { active.method.as_str() } else { "" };
            field.set_placeholder(body_placeholder(method, lang), cx);
        });
        let entries = active.headers.entries();
        self.header_rows.truncate(entries.len());
        while self.header_rows.len() < entries.len() {
            self.header_rows.push(Self::new_header_row(cx));
        }
        for (row, (key, value)) in self.header_rows.iter().zip(entries) {
            set_field(&row.key, key, cx);
            set_field(&row.value, value, cx);
        }
        cx.notify();
    }

    /// The field that shows the body of the newest response.
    pub fn response_text(&self) -> &Entity<TextArea> {
        &self.response_text
    }

    /// The field that shows the headers of the newest response once they are opened.
    pub fn response_headers(&self) -> &Entity<TextArea> {
        &self.response_headers
    }

    /// Opens or closes the headers of the response: what a click on their caption does.
    pub fn show_response_headers(&mut self, open: bool, cx: &mut Context<Self>) {
        self.headers_open = open;
        cx.notify();
    }

    /// Shows the body of a JSON response as a tree or as text: what the two buttons
    /// over it do.
    pub fn show_response_tree(&mut self, tree: bool, cx: &mut Context<Self>) {
        self.response_tree = tree;
        cx.notify();
    }

    /// Writes the newest response into its two fields. A JSON body is printed with
    /// an indent and any other body is shown as it came.
    fn fill_response_fields(&mut self, cx: &mut Context<Self>) {
        let Some((headers, body, is_json)) = self.store.read(cx).history().first().map(|latest| {
            let response = &latest.response;
            if response.body.len() > TEXT_FIELD_MAX_BYTES {
                return (headers_text(&response.headers), String::new(), false);
            }
            let json = parse_json(&response.body, response.headers.get("content-type"));
            let body = json
                .as_ref()
                .map_or_else(|| response.body.clone(), stringify_pretty);
            (headers_text(&response.headers), body, json.is_some())
        }) else {
            return;
        };
        self.response_is_json = is_json;
        self.response_headers
            .update(cx, |field, cx| field.set_text(headers, cx));
        self.response_text
            .update(cx, |field, cx| field.set_text(body, cx));
    }

    /// The box of a read only field: as high as its text.
    fn read_only_box(
        selector: &'static str,
        field: &Entity<TextArea>,
        t: &Tokens,
        cx: &Context<Self>,
    ) -> gpui::Stateful<Div> {
        clickable(selector)
            .w_full()
            .h(field.read(cx).content_height().max(px(LINE_HEIGHT)) + px(18.0))
            .flex()
            .flex_col()
            .p(px(8.0))
            .bg(t.theme.bg)
            .border_1()
            .border_color(t.theme.border)
            .rounded(px(4.0))
            .child(field.clone())
    }

    fn new_body_view(&self, cx: &mut Context<Self>) -> Option<(u64, Entity<JsonView>)> {
        let (ts, body, content_type) = {
            let latest = self.store.read(cx).history().first()?;
            // An empty body prints "(empty)" instead of a viewer.
            (!latest.response.body.is_empty()).then_some(())?;
            (
                latest.ts,
                latest.response.body.clone(),
                latest
                    .response
                    .headers
                    .get("content-type")
                    .map(str::to_owned),
            )
        };
        let (lang, theme_mode) = (self.lang, self.theme_mode);
        let view = cx.new(|_| JsonView::new(body, content_type.as_deref(), lang, theme_mode));
        Some((ts, view))
    }

    /// A field notified: write what differs from the store back into it, as the
    /// `onChange` handlers do. One field changes at a time.
    fn on_field_edited(&mut self, cx: &mut Context<Self>) {
        let Some(active) = self.store.read(cx).active().cloned() else {
            return;
        };
        let mut next = active.clone();
        let url = self.url.read(cx).text();
        if url != active.url {
            next.url = url.to_owned();
        }
        let shown = active.body.as_deref().unwrap_or_default();
        let body = self.body.read(cx).text();
        if body != shown {
            // `e.target.value || undefined`
            next.body = (!body.is_empty()).then(|| body.to_owned());
            // An emptied field takes whatever is typed next as text.
            next.body_base64 &= next.body.is_some();
        }
        for (index, (row, (key, value))) in self
            .header_rows
            .iter()
            .zip(active.headers.entries())
            .enumerate()
        {
            let typed_key = row.key.read(cx).text();
            if typed_key != key {
                next.headers = set_header_key(&active.headers, index, typed_key);
                break;
            }
            let typed_value = row.value.read(cx).text();
            if typed_value != value {
                next.headers = set_header_value(&active.headers, index, typed_value);
                break;
            }
        }
        if next != active {
            self.set_active(next, cx);
        }
    }

    fn set_active(&mut self, request: RepeaterRequestSpec, cx: &mut Context<Self>) {
        self.store.update(cx, |store, cx| {
            store.set_active(request);
            cx.notify();
        });
    }

    /// `update(patch)` for the edits that are not typed into a field.
    fn patch(&mut self, cx: &mut Context<Self>, edit: impl FnOnce(&mut RepeaterRequestSpec)) {
        let Some(mut next) = self.store.read(cx).active().cloned() else {
            return;
        };
        edit(&mut next);
        self.set_active(next, cx);
    }

    fn set_method(&mut self, method: &str, cx: &mut Context<Self>) {
        self.method_open = false;
        self.patch(cx, |request| request.method = method.to_owned());
        cx.notify();
    }

    /// The Send button. Does nothing without a request or while a send is out.
    pub fn send(&mut self, cx: &mut Context<Self>) {
        if self.store.read(cx).loading() {
            return;
        }
        let request = self.store.update(cx, |store, cx| {
            cx.notify();
            store.begin_send()
        });
        let Some(request) = request else {
            return;
        };
        let (sender, store) = (self.sender.clone(), self.store.downgrade());
        let source = self.store.read(cx).source().cloned();
        cx.spawn(async move |_, cx| {
            let spec = request.clone();
            let result = cx
                .background_executor()
                .spawn(async move { sender.send_raw(spec, source.as_ref()) })
                .await;
            let _ = store.update(cx, |store, cx| {
                store.finish_send(request, result, now_ms());
                cx.notify();
            });
        })
        .detach();
    }

    fn clear(&mut self, cx: &mut Context<Self>) {
        self.store.update(cx, |store, cx| {
            store.clear();
            cx.notify();
        });
    }

    fn restore(&mut self, index: usize, cx: &mut Context<Self>) {
        self.store.update(cx, |store, cx| {
            store.restore_from_history(index);
            cx.notify();
        });
    }

    // ── rendering ───────────────────────────────────────────────────────────

    /// `.panel-toolbar`
    fn toolbar(&self, store: &RepeaterStore, t: &Tokens, cx: &Context<Self>) -> Div {
        let lang = self.lang;
        let loading = store.loading();
        let label: SharedString = store.source_label().unwrap_or_default().to_owned().into();
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(8.0))
            .px(px(10.0))
            .py(px(6.0))
            .border_b_1()
            .border_color(t.theme.border)
            .text_size(px(11.0))
            .line_height(px(LINE_HEIGHT))
            .child(
                div()
                    .flex_none()
                    .opacity(0.6)
                    .child(lang.t("repeater.source")),
            )
            .children(store.source().and_then(|source| source.tab).map(|tab| {
                div()
                    .debug_selector(|| "repeater-tab".into())
                    .flex_none()
                    .font_family(MONO)
                    .child(format!("t{tab}"))
            }))
            .child(
                // A label longer than its room scrolls sideways instead of being cut. The
                // text is an item kept at its own width, so the line knows how far.
                clickable("repeater-source")
                    .flex_1()
                    .min_w_0()
                    .overflow_x_scroll()
                    .flex()
                    .font_family(MONO)
                    .opacity(0.8)
                    .tooltip(tooltip(label.clone(), t))
                    .child(
                        div()
                            .debug_selector(|| "repeater-source-text".into())
                            .flex_none()
                            .whitespace_nowrap()
                            .child(label),
                    ),
            )
            .child(
                button(
                    "repeater-send",
                    lang.t(if loading {
                        "repeater.sending"
                    } else {
                        "repeater.send"
                    }),
                    ButtonKind::Primary,
                    !loading,
                    t,
                )
                .when(!loading, |button| {
                    button.on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.send(cx)))
                }),
            )
            .child(
                button(
                    "repeater-clear",
                    lang.t("common.clear"),
                    ButtonKind::Plain,
                    true,
                    t,
                )
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.clear(cx))),
            )
    }

    /// The "Request" and "Response" bars. `text-transform: uppercase` is applied here;
    /// GPUI has no `letter-spacing`.
    fn section_title(text: &str, t: &Tokens) -> Div {
        div()
            .flex_none()
            .px(px(12.0))
            .py(px(6.0))
            .border_b_1()
            .border_color(t.theme.border)
            .text_size(px(10.0))
            .line_height(px(12.0))
            .opacity(0.6)
            .child(text.to_uppercase())
    }

    /// The small caption over a block ("Headers (3)", "Body", "History (2)").
    fn caption(text: String) -> Div {
        div()
            .text_size(px(10.0))
            .line_height(px(12.0))
            .opacity(0.6)
            .child(text.to_uppercase())
    }

    fn method_select(&self, active: &RepeaterRequestSpec, t: &Tokens, cx: &Context<Self>) -> Div {
        let select = select_box("repeater-method", active.method.clone(), t)
            // A native select is as wide as its widest option ("OPTIONS").
            .w(px(78.0))
            .px(px(6.0))
            .py(px(4.0))
            .text_size(px(11.0))
            .line_height(px(LINE_HEIGHT))
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.method_open = !this.method_open;
                cx.notify();
            }));
        let wrap = div().relative().flex_none().child(select);
        if !self.method_open {
            return wrap;
        }
        let menu = select_menu("repeater-method-menu", t)
            .top(relative(1.0))
            .mt(px(2.0))
            .text_size(px(11.0))
            .line_height(px(LINE_HEIGHT))
            // A press outside closes the list and goes no further, as a native popup does.
            .on_mouse_down_out(cx.listener(|this, event: &MouseDownEvent, _, cx| {
                if event.button == MouseButton::Left {
                    this.method_open = false;
                    cx.notify();
                }
                cx.stop_propagation();
            }))
            .children(METHODS.into_iter().enumerate().map(|(index, method)| {
                select_option(
                    ("repeater-method-option", index),
                    method,
                    active.method == method,
                    t,
                )
                .on_click(
                    cx.listener(move |this, _: &ClickEvent, _, cx| this.set_method(method, cx)),
                )
            }));
        wrap.child(deferred(menu).with_priority(1))
    }

    /// What is said under a header or the body that does not go out as it stands there.
    fn note(selector: &'static str, text: &'static str, t: &Tokens) -> Div {
        div()
            .debug_selector(move || selector.into())
            .px(px(7.0))
            .pb(px(2.0))
            .font_family(SANS)
            .text_size(px(10.0))
            .line_height(px(LINE_HEIGHT))
            .text_color(t.theme.status_warn)
            .child(text)
    }

    fn header_table(&self, t: &Tokens, cx: &Context<Self>) -> Div {
        let lang = self.lang;
        let cell = |id: (&'static str, usize), field: &Entity<TextArea>| {
            field_box(id, t)
                .w_full()
                .px(px(6.0))
                .py(px(2.0))
                .child(field.clone())
        };
        div()
            .w_full()
            .flex()
            .flex_col()
            .font_family(MONO)
            .text_size(px(11.0))
            .line_height(px(LINE_HEIGHT))
            .children(self.header_rows.iter().enumerate().map(|(index, row)| {
                let sent = self.sender.sends_header(row.key.read(cx).text());
                let fields = div()
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .w(relative(0.4))
                            .flex_none()
                            .p(px(1.0))
                            .child(cell(("repeater-header-key", index), &row.key)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .p(px(1.0))
                            .child(cell(("repeater-header-value", index), &row.value)),
                    )
                    .child(
                        div().w(px(24.0)).flex_none().p(px(1.0)).child(
                            button(
                                ("repeater-header-remove", index),
                                "×",
                                ButtonKind::DangerIcon,
                                true,
                                t,
                            )
                            .tooltip(tooltip(lang.t("repeater.removeHeader"), t))
                            .on_click(cx.listener(
                                move |this, _: &ClickEvent, _, cx| {
                                    this.patch(cx, |request| {
                                        request.headers = remove_header(&request.headers, index)
                                    })
                                },
                            )),
                        ),
                    );
                div().child(fields).when(!sent, |row| {
                    let text = lang.t("repeater.headerNotSent");
                    row.child(Self::note("repeater-header-not-sent", text, t))
                })
            }))
            // A header that is not listed goes out all the same.
            .when(self.sender.is_page(), |table| {
                let text = lang.t("repeater.browserAdds");
                table.child(Self::note("repeater-browser-adds", text, t).pt(px(2.0)))
            })
    }

    /// What to say of a body that does not go out as it stands there: the selector of the
    /// note and the key of its text.
    fn body_note(
        &self,
        active: &RepeaterRequestSpec,
        cx: &Context<Self>,
    ) -> Option<(&'static str, &'static str)> {
        if self.store.read(cx).body_cut() {
            return Some(("repeater-body-cut", "repeater.bodyMissing"));
        }
        let left_out = self.sender.is_page() && matches!(active.method.as_str(), "GET" | "HEAD");
        (left_out && active.body.is_some()).then_some(("repeater-no-body", "repeater.noBody"))
    }

    /// `RequestEditor`
    fn request_editor(&self, active: &RepeaterRequestSpec, t: &Tokens, cx: &Context<Self>) -> Div {
        let lang = self.lang;
        let body_title = match active.body_base64 {
            true => lang.t("repeater.bodyBase64"),
            false => lang.t("repeater.body"),
        };
        let body_title = body_title.to_owned();
        div()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .border_r_1()
            .border_color(t.theme.border)
            .child(Self::section_title(lang.t("drawer.request"), t))
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(px(6.0))
                    .p(px(10.0))
                    .child(self.method_select(active, t, cx))
                    .child(
                        field_box("repeater-url", t)
                            .flex_1()
                            .min_w(px(MIN_URL_W))
                            .px(px(8.0))
                            .py(px(4.0))
                            .font_family(MONO)
                            .text_size(px(11.0))
                            .line_height(px(LINE_HEIGHT))
                            // A box of its own so a test can see how wide the text is
                            // drawn: the field has no selector.
                            .child(
                                div()
                                    .debug_selector(|| "repeater-url-text".into())
                                    .child(self.url.clone()),
                            ),
                    ),
            )
            .child(Self::scrolled(
                &self.request_scroll,
                t,
                // The room above the caption is padding and not its margin: a margin
                // of the first child is left out of what the pane scrolls.
                clickable("repeater-request-scroll")
                    .px(px(10.0))
                    .pt(px(8.0))
                    .pb(px(10.0))
                    .child(
                        div()
                            .mb(px(4.0))
                            .flex()
                            .items_center()
                            .child(Self::caption(headers_caption(active.headers.len(), lang)))
                            .child(div().flex_1())
                            .child(
                                // The button sits inside the caption's div: it is
                                // upper-cased and dimmed with it.
                                div().opacity(0.6).child(
                                    button(
                                        "repeater-add-header",
                                        lang.t("repeater.addHeader").to_uppercase(),
                                        ButtonKind::Ghost,
                                        true,
                                        t,
                                    )
                                    .on_click(cx.listener(
                                        |this, _: &ClickEvent, _, cx| {
                                            this.patch(cx, |request| {
                                                request.headers = add_header(&request.headers)
                                            })
                                        },
                                    )),
                                ),
                            ),
                    )
                    .child(self.header_table(t, cx))
                    .child(Self::caption(body_title).mt(px(12.0)).mb(px(4.0)))
                    .children(
                        self.body_note(active, cx)
                            .map(|(selector, key)| Self::note(selector, lang.t(key), t)),
                    )
                    .child(
                        // The `<textarea>`: 120px high with its padding and border. A
                        // longer text makes the box as high as it is. The pane then
                        // scrolls and its bar shows how much there is.
                        clickable("repeater-body")
                            .w_full()
                            .h(self.body.read(cx).content_height().max(px(102.0)) + px(18.0))
                            .flex()
                            .flex_col()
                            .p(px(8.0))
                            .bg(t.theme.bg)
                            .border_1()
                            .border_color(t.theme.border)
                            .rounded(px(4.0))
                            .text_color(t.theme.text)
                            .font_family(MONO)
                            .text_size(px(11.0))
                            .line_height(px(LINE_HEIGHT))
                            .child(self.body.clone()),
                    ),
            ))
    }

    /// A pane that scrolls down and the bar that shows it along its right edge.
    fn scrolled(scroll: &Scroll, t: &Tokens, area: gpui::Stateful<Div>) -> Div {
        div()
            .relative()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .child(
                area.flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&scroll.handle),
            )
            .child(scroll.y_bar(&t.theme))
    }

    /// The newest response: status line, collapsible headers, body.
    fn response_block(&self, latest: &HistoryEntry, t: &Tokens, cx: &Context<Self>) -> Div {
        let lang = self.lang;
        let response = &latest.response;
        let open = self.headers_open;
        let block = div()
            .font_family(MONO)
            .text_size(px(11.0))
            .line_height(px(LINE_HEIGHT))
            .child(
                div()
                    .debug_selector(|| "repeater-status".into())
                    .mb(px(8.0))
                    .flex()
                    .flex_wrap()
                    .child(
                        div()
                            .font_weight(FontWeight::BOLD)
                            .text_color(status_color(&t.theme, response.status))
                            .child(status_label(response.status, "—")),
                    )
                    // `{' '}` between the status and its text.
                    .child(format!(" {}", response.status_text))
                    .child(div().ml(px(10.0)).opacity(0.6).child(format!(
                        "{}ms {}",
                        response.time_ms,
                        format_bytes(response.body_byte_length)
                    )))
                    .children(response.sent_from.as_ref().map(|tab| {
                        div()
                            .debug_selector(|| "repeater-sent-from".into())
                            .ml(px(10.0))
                            .opacity(0.6)
                            .child(lang.t("repeater.sentFrom").replace("{tab}", tab))
                    })),
            )
            .child(
                // `<details>`
                div()
                    .mb(px(8.0))
                    .child(
                        clickable("repeater-response-headers")
                            .opacity(0.7)
                            .cursor_pointer()
                            .child(format!(
                                "{} {}",
                                if open { "▾" } else { "▸" },
                                headers_caption(response.headers.len(), lang)
                            ))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.headers_open = !this.headers_open;
                                cx.notify();
                            })),
                    )
                    .when(open, |details| {
                        details.child(
                            Self::read_only_box(
                                "repeater-response-headers-text",
                                &self.response_headers,
                                t,
                                cx,
                            )
                            .mt(px(4.0)),
                        )
                    }),
            );
        let in_field = response.body.len() <= TEXT_FIELD_MAX_BYTES;
        let tree = self.response_tree && self.response_is_json;
        let mode = |id: &'static str, label: &'static str, active: bool, to_tree: bool| {
            let kind = if active {
                ButtonKind::Plain
            } else {
                ButtonKind::Ghost
            };
            button(id, label, kind, true, t).on_click(cx.listener(
                move |this, _: &ClickEvent, _, cx| {
                    this.response_tree = to_tree;
                    cx.notify();
                },
            ))
        };
        let block = match &self.body_view {
            Some((_, view)) if !response.body.is_empty() => block
                .when(in_field && self.response_is_json, |block| {
                    block.child(
                        div()
                            .flex()
                            .gap(px(4.0))
                            .mb(px(4.0))
                            .child(mode(
                                "repeater-response-text",
                                lang.t("repeater.text"),
                                !tree,
                                false,
                            ))
                            .child(mode(
                                "repeater-response-tree",
                                lang.t("repeater.tree"),
                                tree,
                                true,
                            )),
                    )
                })
                .child(if in_field && !tree {
                    Self::read_only_box("repeater-response-body", &self.response_text, t, cx)
                        .into_any_element()
                } else {
                    view.clone().into_any_element()
                }),
            _ => block.child(div().opacity(0.5).child(lang.t("repeater.emptyBody"))),
        };
        block.when(response.body_truncated, |block| {
            block.child(
                div()
                    .mt(px(4.0))
                    .opacity(0.6)
                    .child(lang.t("drawer.truncated")),
            )
        })
    }

    /// `ResponseViewer`
    fn response_viewer(&self, store: &RepeaterStore, t: &Tokens, cx: &Context<Self>) -> Div {
        let lang = self.lang;
        let loading = store.loading();
        let latest = store.history().first();
        // An empty error text shows nothing, as an empty string is falsy in the component.
        let error = store.error().filter(|error| !error.is_empty());
        let error = match error {
            // The store says it for an agent.
            Some(_) if error == store.missing_body() => Some(lang.t("repeater.bodyMissing")),
            error => error,
        };
        // A sentence for the usual cases: the error itself is what the library said.
        let sentence = latest
            .filter(|sent| sent.response.error.as_deref() == error)
            .and_then(|sent| sent.response.error_key)
            .map(|key| lang.t(key));
        let note = |opacity: f32, text: &'static str| {
            div()
                .opacity(opacity)
                .text_size(px(11.0))
                .line_height(px(LINE_HEIGHT))
                .child(text)
        };
        div()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .child(Self::section_title(lang.t("drawer.response"), t))
            .child(Self::scrolled(
                &self.response_scroll,
                t,
                clickable("repeater-response-scroll")
                    .p(px(10.0))
                    .when(loading, |area| {
                        area.child(note(0.6, lang.t("repeater.sending")))
                    })
                    .when(!loading && latest.is_none() && error.is_none(), |area| {
                        area.child(note(0.4, lang.t("repeater.noResponse")))
                    })
                    .when_some(error.filter(|_| !loading), |area, error| {
                        area.child(
                            div()
                                .debug_selector(|| "repeater-error".into())
                                .mb(px(8.0))
                                .text_color(t.theme.status_error)
                                .font_family(MONO)
                                .text_size(px(11.0))
                                .line_height(px(LINE_HEIGHT))
                                .map(|told| match sentence {
                                    Some(sentence) => told.child(sentence).child(
                                        div()
                                            .debug_selector(|| "repeater-error-detail".into())
                                            .opacity(0.6)
                                            .child(error.to_owned()),
                                    ),
                                    None => {
                                        told.child(lang.t("drawer.error").replace("{error}", error))
                                    }
                                }),
                        )
                    })
                    .when_some(latest.filter(|_| !loading), |area, latest| {
                        area.child(self.response_block(latest, t, cx))
                    }),
            ))
    }

    /// `HistoryStrip`
    fn history_strip(
        &self,
        history: &[HistoryEntry],
        t: &Tokens,
        cx: &Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        clickable("repeater-history")
            .flex_none()
            .max_h(px(110.0))
            .overflow_y_scroll()
            .border_t_1()
            .border_color(t.theme.border)
            .px(px(10.0))
            .py(px(6.0))
            .text_size(px(11.0))
            .line_height(px(LINE_HEIGHT))
            .child(
                Self::caption(
                    lang.t("repeater.history")
                        .replace("{n}", &history.len().to_string()),
                )
                .mb(px(4.0)),
            )
            .children(history.iter().enumerate().map(|(index, entry)| {
                let url: SharedString = entry.request.url.clone().into();
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .py(px(2.0))
                    .font_family(MONO)
                    .child(
                        div()
                            .w(px(38.0))
                            .flex_none()
                            .text_color(status_color(&t.theme, entry.response.status))
                            .child(status_label(entry.response.status, "ERR")),
                    )
                    .child(
                        div()
                            .w(px(60.0))
                            .flex_none()
                            .opacity(0.7)
                            .child(format!("{}ms", entry.response.time_ms)),
                    )
                    .child(
                        div()
                            .w(px(70.0))
                            .flex_none()
                            .opacity(0.6)
                            .child(entry.request.method.clone()),
                    )
                    .child(
                        clickable(("repeater-history-url", index))
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .opacity(0.7)
                            .tooltip(tooltip(url.clone(), t))
                            .child(url),
                    )
                    .child(
                        button(
                            ("repeater-restore", index),
                            lang.t("repeater.restore"),
                            ButtonKind::Ghost,
                            true,
                            t,
                        )
                        .on_click(
                            cx.listener(move |this, _: &ClickEvent, _, cx| this.restore(index, cx)),
                        ),
                    )
            }))
            .into_any_element()
    }
}

/// Put `value` in a one-line field unless it already holds it.
fn set_field(field: &Entity<TextArea>, value: &str, cx: &mut App) {
    if field.read(cx).text() != value {
        field.update(cx, |field, cx| field.set_text(value, cx));
    }
}

impl Render for RepeaterPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = Tokens::resolve(self.theme_mode, window);
        let root = div()
            .size_full()
            .min_h_0()
            .flex()
            .flex_col()
            .bg(t.theme.bg)
            .text_color(t.theme.text)
            .font_family(SANS)
            .text_size(px(13.0));
        let store = self.store.read(cx);
        let Some(active) = store.active() else {
            return root.child(
                empty(self.lang.t("repeater.empty"), &t).debug_selector(|| "repeater-empty".into()),
            );
        };
        let request_width = store.request_width();
        let handle = clickable("repeater-resize")
            .absolute()
            .top_0()
            .bottom_0()
            .w(px(HANDLE_W))
            // Inside the request column, on its right edge: where the border is drawn,
            // whatever width the row leaves the column.
            .right_0()
            .cursor_col_resize()
            .hover(|style| style.bg(gpui::rgba(0x4a8fff66)))
            .on_drag(PaneDrag, |_, _, _, cx| cx.new(|_| gpui::Empty));
        root.child(self.toolbar(store, &t, cx))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .relative()
                    .flex()
                    .on_drag_move(cx.listener(|this, event: &DragMoveEvent<PaneDrag>, _, cx| {
                        // The strip is taken to be held by its middle.
                        let x = f32::from(event.event.position.x - event.bounds.left())
                            + HANDLE_W / 2.0;
                        let width = dragged_request_width(x, f32::from(event.bounds.size.width));
                        this.store.update(cx, |store, cx| {
                            store.set_request_width(width);
                            cx.notify();
                        });
                    }))
                    .child(
                        self.request_editor(active, &t, cx)
                            .debug_selector(|| "repeater-request".into())
                            .relative()
                            .min_w(px(MIN_PANE_W))
                            // The dragged width is the basis: `flex_none` alone keeps
                            // the zero basis of `flex_1` and closes the column. It may
                            // still shrink, so in a row that got narrower the response
                            // keeps its least width.
                            .when_some(request_width, |pane, width| {
                                pane.flex_none().flex_shrink_1().flex_basis(px(width))
                            })
                            .child(handle),
                    )
                    .child(
                        self.response_viewer(store, &t, cx)
                            .debug_selector(|| "repeater-response".into())
                            .min_w(px(MIN_PANE_W)),
                    ),
            )
            .when(!store.history().is_empty(), |root| {
                root.child(self.history_strip(store.history(), &t, cx))
            })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use gpui::{Modifiers, TestAppContext, VisualTestContext};
    use rever_core::traffic::StoredRequest;

    use super::*;
    use rever_ui_kit::scrollbar::BAR;

    fn headers(entries: &[(&str, &str)]) -> Headers {
        entries.iter().copied().collect()
    }

    fn keys(headers: &Headers) -> Vec<&str> {
        headers.entries().iter().map(|(k, _)| k.as_str()).collect()
    }

    // ── header table edits ──────────────────────────────────────────────────

    #[test]
    fn renaming_header_changes_only_that_row_and_keeps_order() {
        let before = headers(&[("accept", "*/*"), ("x-a", "1"), ("x-b", "2")]);
        let after = set_header_key(&before, 1, "x-renamed");
        assert_eq!(
            after,
            headers(&[("accept", "*/*"), ("x-renamed", "1"), ("x-b", "2")])
        );
    }

    #[test]
    fn clearing_header_name_removes_that_row() {
        let before = headers(&[("accept", "*/*"), ("x-a", "1")]);
        assert_eq!(
            set_header_key(&before, 1, ""),
            headers(&[("accept", "*/*")])
        );
    }

    #[test]
    fn duplicate_header_name_merges_into_earlier_row_with_later_value() {
        let before = headers(&[("a", "1"), ("b", "2"), ("c", "3")]);
        // 셋째 행을 "a" 로: 첫 행 자리에 값 3.
        assert_eq!(
            set_header_key(&before, 2, "a"),
            headers(&[("a", "3"), ("b", "2")])
        );
        // 첫 행을 "c" 로: 첫 행 자리에 남고 값은 뒤 행(3)의 것.
        assert_eq!(
            set_header_key(&before, 0, "c"),
            headers(&[("c", "3"), ("b", "2")])
        );
    }

    #[test]
    fn header_renamed_to_number_moves_first_like_javascript_object() {
        // bun 으로 돌린 원본의 Object.entries 결과와 같다.
        let before = headers(&[("a", "1"), ("b", "2"), ("c", "3")]);
        assert_eq!(
            set_header_key(&before, 1, "7").entries(),
            headers(&[("7", "2"), ("a", "1"), ("c", "3")]).entries()
        );
        assert_eq!(keys(&set_header_key(&before, 1, "7")), ["7", "a", "c"]);
        // 표의 행 번호는 객체 순서를 따른다: {"2","a"} 의 둘째 행은 "a" 다.
        let numbered = headers(&[("2", "x"), ("a", "y")]);
        let renamed = set_header_key(&numbered, 1, "1");
        assert_eq!(keys(&renamed), ["1", "2"]);
        assert_eq!(renamed.get("1"), Some("y"));
        // "07" 은 배열 인덱스가 아니라서 제자리에 남는다.
        let mixed = headers(&[("a", "1"), ("10", "t"), ("b", "2")]);
        assert_eq!(keys(&mixed), ["10", "a", "b"]);
        assert_eq!(keys(&set_header_key(&mixed, 2, "07")), ["10", "a", "07"]);
        // 값 고치기도 객체 순서의 행을 고친다.
        let shuffled = headers(&[("b", "1"), ("3", "q"), ("a", "2")]);
        let changed = set_header_value(&shuffled, 0, "zz");
        assert_eq!(keys(&changed), ["3", "b", "a"]);
        assert_eq!(changed.get("3"), Some("zz"));
    }

    #[test]
    fn changing_header_value_keeps_name_and_order() {
        let before = headers(&[("a", "1"), ("b", "2")]);
        assert_eq!(
            set_header_value(&before, 0, "changed"),
            headers(&[("a", "changed"), ("b", "2")])
        );
        // 빈 값도 값이다.
        assert_eq!(
            set_header_value(&before, 1, ""),
            headers(&[("a", "1"), ("b", "")])
        );
    }

    #[test]
    fn removing_header_drops_only_that_row_and_out_of_range_removes_nothing() {
        let before = headers(&[("a", "1"), ("b", "2"), ("c", "3")]);
        assert_eq!(
            remove_header(&before, 1),
            headers(&[("a", "1"), ("c", "3")])
        );
        assert_eq!(remove_header(&before, 9), before);
        assert_eq!(set_header_key(&before, 9, "x"), before);
        assert_eq!(set_header_value(&before, 9, "x"), before);
        assert_eq!(remove_header(&Headers::new(), 0), Headers::new());
    }

    #[test]
    fn new_header_is_empty_x_new_header_numbered_on_name_clash() {
        let one = add_header(&headers(&[("accept", "*/*")]));
        assert_eq!(keys(&one), ["accept", "X-New-Header"]);
        assert_eq!(one.get("X-New-Header"), Some(""));
        let two = add_header(&one);
        assert_eq!(keys(&two), ["accept", "X-New-Header", "X-New-Header-1"]);
        let three = add_header(&two);
        assert_eq!(
            keys(&three),
            ["accept", "X-New-Header", "X-New-Header-1", "X-New-Header-2"]
        );
        // 이름은 대소문자까지 같아야 겹친 것이다.
        let other_case = add_header(&headers(&[("x-new-header", "")]));
        assert_eq!(keys(&other_case), ["x-new-header", "X-New-Header"]);
    }

    // ── what the response side prints ───────────────────────────────────────

    #[test]
    fn status_color_is_none_for_0_and_changes_at_300_400_500() {
        let theme = Theme::light();
        assert_eq!(status_color(&theme, 0), theme.http_none);
        assert_eq!(status_color(&theme, 200), theme.http_2xx);
        assert_eq!(status_color(&theme, 299), theme.http_2xx);
        // 원본은 1xx 도 2xx 색으로 칠한다.
        assert_eq!(status_color(&theme, 101), theme.http_2xx);
        assert_eq!(status_color(&theme, 300), theme.http_3xx);
        assert_eq!(status_color(&theme, 399), theme.http_3xx);
        assert_eq!(status_color(&theme, 400), theme.http_4xx);
        assert_eq!(status_color(&theme, 499), theme.http_4xx);
        assert_eq!(status_color(&theme, 500), theme.http_5xx);
        assert_eq!(status_color(&theme, 999), theme.http_5xx);
    }

    #[test]
    fn byte_count_is_written_in_b_kb_mb_with_one_decimal() {
        assert_eq!(format_bytes(0), "0B");
        assert_eq!(format_bytes(1023), "1023B");
        assert_eq!(format_bytes(1024), "1.0KB");
        assert_eq!(format_bytes(1536), "1.5KB");
        assert_eq!(format_bytes(65_536), "64.0KB");
        // (1048575 / 1024).toFixed(1) === "1024.0"
        assert_eq!(format_bytes(1_048_575), "1024.0KB");
        assert_eq!(format_bytes(1_048_576), "1.0MB");
        assert_eq!(format_bytes(5_767_168), "5.5MB");
    }

    #[test]
    fn byte_count_rounds_half_up_like_tofixed() {
        // (1280 / 1024).toFixed(1) === "1.3" (1.25); Rust 의 {:.1} 은 "1.2" 다.
        assert_eq!(format_bytes(1280), "1.3KB");
        // (1792 / 1024).toFixed(1) === "1.8" (1.75)
        assert_eq!(format_bytes(1792), "1.8KB");
        // (1310720 / 1048576).toFixed(1) === "1.3" (1.25)
        assert_eq!(format_bytes(1_310_720), "1.3MB");
        // bun 으로 돌린 원본의 값: 반올림이 단위 경계를 넘는 자리.
        assert_eq!(format_bytes(1075), "1.0KB");
        assert_eq!(format_bytes(1126), "1.1KB");
        assert_eq!(format_bytes(1_048_524), "1023.9KB");
        assert_eq!(format_bytes(1_048_525), "1024.0KB");
        assert_eq!(format_bytes(1_101_004), "1.0MB");
        assert_eq!(format_bytes(1_101_005), "1.1MB");
        assert_eq!(format_bytes(9_007_199_254_740_991), "8589934592.0MB");
        // 아주 큰 값도 넘치지 않는다.
        assert!(format_bytes(u64::MAX).ends_with("MB"));
    }

    #[test]
    fn body_placeholder_says_no_body_only_for_get_and_head() {
        assert_eq!(body_placeholder("GET", Lang::En), "(no body for GET/HEAD)");
        assert_eq!(body_placeholder("HEAD", Lang::En), "(no body for GET/HEAD)");
        assert_eq!(body_placeholder("POST", Lang::En), "Request body…");
        // 대소문자를 가린다.
        assert_eq!(body_placeholder("get", Lang::En), "Request body…");
        assert_eq!(body_placeholder("", Lang::En), "Request body…");
    }

    #[test]
    fn response_headers_are_written_name_colon_value_per_line() {
        assert_eq!(
            headers_text(&headers(&[("content-type", "text/html"), ("x-a", "")])),
            "content-type: text/html\nx-a: "
        );
        assert_eq!(headers_text(&Headers::new()), "");
    }

    #[test]
    fn status_0_is_written_as_fallback_text() {
        assert_eq!(status_label(0, "—"), "—");
        assert_eq!(status_label(0, "ERR"), "ERR");
        assert_eq!(status_label(204, "—"), "204");
    }

    // ── the panel in a window ───────────────────────────────────────────────

    /// The page side: records what was sent and answers with what the test put in.
    struct FakeSender {
        sent: Mutex<Vec<RepeaterRequestSpec>>,
        tabs: Mutex<Vec<Option<u32>>>,
        /// It is a page, and not the transport of the Client tab.
        page: std::sync::atomic::AtomicBool,
        answer: Mutex<Result<RepeaterResponse, String>>,
    }

    impl FakeSender {
        fn answering(answer: Result<RepeaterResponse, String>) -> Arc<Self> {
            Arc::new(Self {
                sent: Mutex::new(Vec::new()),
                tabs: Mutex::new(Vec::new()),
                page: Default::default(),
                answer: Mutex::new(answer),
            })
        }

        fn sent(&self) -> Vec<RepeaterRequestSpec> {
            self.sent.lock().unwrap().clone()
        }
    }

    impl RepeaterSender for FakeSender {
        fn send_raw(
            &self,
            spec: RepeaterRequestSpec,
            source: Option<&Source>,
        ) -> Result<RepeaterResponse, String> {
            self.sent.lock().unwrap().push(spec);
            self.tabs
                .lock()
                .unwrap()
                .push(source.and_then(|source| source.tab));
            self.answer.lock().unwrap().clone()
        }

        fn sends_header(&self, name: &str) -> bool {
            !["cookie", "origin"].contains(&name.to_ascii_lowercase().as_str())
        }

        fn is_page(&self) -> bool {
            self.page.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    fn ok_response() -> RepeaterResponse {
        RepeaterResponse {
            status: 200,
            status_text: "OK".into(),
            headers: headers(&[("content-type", "application/json")]),
            body: "{\"ok\":true}".into(),
            body_truncated: false,
            body_byte_length: 11,
            time_ms: 42,
            error: None,
            error_key: None,
            sent_from: None,
        }
    }

    fn stored() -> StoredRequest {
        StoredRequest {
            request_id: "r1".into(),
            url: "https://api.test/items".into(),
            method: "POST".into(),
            request_headers: Some(
                [("accept", "*/*"), ("x-token", "abc")]
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
            ),
            request_post_data: Some("{\"a\":1}".into()),
            ..StoredRequest::default()
        }
    }

    struct Stage<'a> {
        panel: Entity<RepeaterPanel>,
        store: Entity<RepeaterStore>,
        sender: Arc<FakeSender>,
        cx: &'a mut VisualTestContext,
    }

    impl Stage<'_> {
        fn click(&mut self, selector: &'static str) {
            let bounds = self
                .cx
                .debug_bounds(selector)
                .unwrap_or_else(|| panic!("{selector} is not on screen"));
            self.cx
                .simulate_click(bounds.center(), Modifiers::default());
            self.cx.run_until_parked();
        }

        fn shown(&mut self, selector: &'static str) -> bool {
            self.cx.debug_bounds(selector).is_some()
        }

        /// The widths the request and the response columns are drawn at.
        fn pane_widths(&mut self) -> (f32, f32) {
            let mut width = |selector| {
                let bounds = self.cx.debug_bounds(selector).expect(selector);
                f32::from(bounds.size.width)
            };
            (width("repeater-request"), width("repeater-response"))
        }

        fn active(&mut self) -> RepeaterRequestSpec {
            self.store
                .read_with(self.cx, |store, _| store.active().cloned())
                .expect("a request is loaded")
        }

        fn header_fields(&mut self) -> Vec<(String, String)> {
            self.panel.read_with(self.cx, |panel, cx| {
                panel
                    .header_rows
                    .iter()
                    .map(|row| {
                        (
                            row.key.read(cx).text().to_owned(),
                            row.value.read(cx).text().to_owned(),
                        )
                    })
                    .collect()
            })
        }

        fn load(&mut self) {
            self.store.update(self.cx, |store, cx| {
                store.load_from_traffic("r1", Some(&stored()));
                cx.notify();
            });
            self.cx.run_until_parked();
        }
    }

    fn open(
        cx: &mut TestAppContext,
        answer: Result<RepeaterResponse, String>,
        loaded: bool,
    ) -> Stage<'_> {
        cx.update(rever_ui_kit::text_input::bind_keys);
        let sender = FakeSender::answering(answer);
        let store = cx.new(|_| RepeaterStore::new());
        let (panel, cx) = cx.add_window_view({
            let (store, sender) = (store.clone(), sender.clone());
            move |_, cx| RepeaterPanel::new(store, sender, Lang::En, ThemeMode::Light, cx)
        });
        let mut stage = Stage {
            panel,
            store,
            sender,
            cx,
        };
        if loaded {
            stage.load();
        }
        stage
    }

    #[test]
    fn dragged_border_leaves_both_columns_their_least_width() {
        assert_eq!(dragged_request_width(450.0, 1000.0), 450.0);
        assert_eq!(dragged_request_width(20.0, 1000.0), MIN_PANE_W);
        assert_eq!(dragged_request_width(990.0, 1000.0), 1000.0 - MIN_PANE_W);
        // A row too narrow for two columns keeps the request at its least width.
        assert_eq!(dragged_request_width(150.0, 300.0), MIN_PANE_W);
    }

    #[gpui::test]
    fn dragging_the_border_resizes_request_and_response(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        let width = |stage: &mut Stage<'_>| {
            stage
                .store
                .read_with(stage.cx, |store, _| store.request_width())
        };
        // Not dragged yet: the two columns share the row.
        assert_eq!(width(&mut stage), None);
        let before = stage.pane_widths().0;
        let from = stage
            .cx
            .debug_bounds("repeater-resize")
            .expect("the border handle")
            .center();
        let (left, none) = (MouseButton::Left, Modifiers::default());
        stage.cx.simulate_mouse_down(from, left, none);
        // The first move starts the drag; the next one is the drag.
        for step in [-50.0, -100.0] {
            let to = gpui::point(from.x + px(step), from.y);
            stage.cx.simulate_mouse_move(to, left, none);
            stage.cx.run_until_parked();
        }
        let to = gpui::point(from.x - px(100.0), from.y);
        stage.cx.simulate_mouse_up(to, left, none);
        stage.cx.run_until_parked();
        // The border moved by what the pointer moved.
        let dragged = width(&mut stage).expect("the dragged width");
        // Within the line the border itself is drawn on.
        assert!((dragged - (before - 100.0)).abs() <= 1.0, "{dragged}");
        // The request column is drawn at that width and the response has the rest.
        let (request, response) = stage.pane_widths();
        assert!((request - dragged).abs() < 0.5, "request {request}");
        assert!(response >= MIN_PANE_W, "response {response}");
    }

    #[gpui::test]
    fn narrow_row_keeps_request_and_response_at_their_least_width(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        // A width dragged in a wide window, then the window gets narrow.
        stage.store.update(stage.cx, |store, cx| {
            store.set_request_width(900.0);
            cx.notify();
        });
        stage.cx.simulate_resize(gpui::size(px(700.0), px(600.0)));
        stage.cx.run_until_parked();
        let (request, response) = stage.pane_widths();
        assert!(
            (request - (700.0 - MIN_PANE_W)).abs() < 0.5,
            "request {request}"
        );
        assert!((response - MIN_PANE_W).abs() < 0.5, "response {response}");
    }

    #[gpui::test]
    fn narrow_request_column_still_shows_the_url_field(cx: &mut TestAppContext) {
        let stage = open(cx, Ok(ok_response()), true);
        // Down to a window narrower than the two panes at their least width.
        for window in [1200.0, 2.0 * MIN_PANE_W, 300.0] {
            stage.cx.simulate_resize(gpui::size(px(window), px(600.0)));
            stage.cx.run_until_parked();
            let mut width = |selector| {
                let bounds = stage.cx.debug_bounds(selector).expect(selector);
                f32::from(bounds.size.width)
            };
            let (method, url) = (width("repeater-method"), width("repeater-url"));
            assert!(url >= MIN_URL_W, "window {window}: url {url}");
            // The field and the select are both inside the request column.
            assert!(method + url < width("repeater-request"), "window {window}");
        }
    }

    /// Presses the thumb of the bar along the right edge of `selector` and drags it
    /// down past the end of its track.
    fn drag_bar_down(stage: &mut Stage<'_>, selector: &'static str) {
        let area = stage.cx.debug_bounds(selector).expect(selector);
        let from = gpui::point(area.right() - px(BAR / 2.0), area.top() + px(6.0));
        let (button, none) = (gpui::MouseButton::Left, Modifiers::default());
        stage.cx.simulate_mouse_down(from, button, none);
        for dy in [20.0, 2000.0] {
            let to = gpui::point(from.x, from.y + px(dy));
            stage.cx.simulate_mouse_move(to, button, none);
            stage.cx.run_until_parked();
        }
        stage.cx.simulate_mouse_up(from, button, none);
        stage.cx.run_until_parked();
    }

    #[gpui::test]
    fn request_pane_shorter_than_its_fields_scrolls_by_its_bar(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.cx.simulate_resize(gpui::size(px(700.0), px(260.0)));
        stage.cx.run_until_parked();
        let area = stage.cx.debug_bounds("repeater-request-scroll").unwrap();
        let body = stage.cx.debug_bounds("repeater-body").unwrap();
        assert!(body.bottom() > area.bottom(), "{body:?} in {area:?}");
        drag_bar_down(&mut stage, "repeater-request-scroll");
        // Dragged past the end: the body ends at the padding of the pane.
        let body = stage.cx.debug_bounds("repeater-body").unwrap();
        assert_eq!(body.bottom() + px(10.0), area.bottom());
    }

    #[gpui::test]
    fn body_longer_than_its_box_makes_the_request_pane_longer(cx: &mut TestAppContext) {
        let stage = open(cx, Ok(ok_response()), true);
        let lines = vec!["{\"line\": true}"; 40].join("\n");
        stage.panel.update(stage.cx, |panel, cx| {
            panel.patch(cx, |request| request.body = Some(lines));
        });
        stage.cx.run_until_parked();
        // Every line is laid out: the pane and not the box is what scrolls.
        let body = stage.cx.debug_bounds("repeater-body").unwrap();
        assert_eq!(body.size.height, px(40.0 * LINE_HEIGHT + 18.0));
        // A short text again: the box is back at its least height.
        stage.panel.update(stage.cx, |panel, cx| {
            panel.patch(cx, |request| request.body = Some("{}".into()));
        });
        stage.cx.run_until_parked();
        let body = stage.cx.debug_bounds("repeater-body").unwrap();
        assert_eq!(body.size.height, px(120.0));
    }

    #[gpui::test]
    fn response_pane_shorter_than_the_response_scrolls_by_its_bar(cx: &mut TestAppContext) {
        let items: Vec<String> = (0..400).map(|i| i.to_string()).collect();
        let long = RepeaterResponse {
            body: format!("[{}]", items.join(",")),
            ..ok_response()
        };
        let mut stage = open(cx, Ok(long), true);
        stage.click("repeater-send");
        stage.cx.simulate_resize(gpui::size(px(700.0), px(300.0)));
        stage.cx.run_until_parked();
        let area = stage.cx.debug_bounds("repeater-response-scroll").unwrap();
        let body = stage.cx.debug_bounds("repeater-response-body").unwrap();
        assert!(body.bottom() > area.bottom(), "{body:?} in {area:?}");
        drag_bar_down(&mut stage, "repeater-response-scroll");
        // The box of the body ends at the padding of the pane.
        let body = stage.cx.debug_bounds("repeater-response-body").unwrap();
        assert_eq!(body.bottom() + px(10.0), area.bottom());
    }

    /// Drags over the columns `from` to `to` of line `line` (the first is 0) of a field.
    /// Every glyph of the test font is 0.6 em wide: 6.6px at 11px.
    fn drag_in_field(
        stage: &mut Stage<'_>,
        field: &Entity<TextArea>,
        line: f32,
        from: f32,
        to: f32,
    ) {
        let bounds = field
            .read_with(stage.cx, |field, _| field.bounds())
            .expect("the field is painted");
        let at = |column: f32| {
            gpui::point(
                bounds.left() + px(6.6 * column),
                bounds.top() + px(LINE_HEIGHT * (line + 0.5)),
            )
        };
        let (button, none) = (gpui::MouseButton::Left, Modifiers::default());
        stage.cx.simulate_mouse_down(at(from + 0.1), button, none);
        // A frame between the moves: a real drag is drawn while it goes on.
        for column in [(from + to) / 2.0, to - 0.1] {
            stage.cx.simulate_mouse_move(at(column), button, none);
            stage.cx.run_until_parked();
        }
        stage.cx.simulate_mouse_up(at(to - 0.1), button, none);
        stage.cx.run_until_parked();
    }

    fn clipboard(stage: &mut Stage<'_>) -> Option<String> {
        stage.cx.read_from_clipboard().and_then(|item| item.text())
    }

    #[gpui::test]
    fn response_body_is_a_text_field_that_a_drag_selects_and_cmd_c_copies(cx: &mut TestAppContext) {
        let response = RepeaterResponse {
            body: r#"{"id":"abc-123"}"#.to_owned(),
            ..ok_response()
        };
        let mut stage = open(cx, Ok(response), true);
        stage.click("repeater-send");
        let field = stage
            .panel
            .read_with(stage.cx, |panel, _| panel.response_text.clone());
        assert_eq!(
            field.read_with(stage.cx, |field, _| field.text().to_owned()),
            "{\n  \"id\": \"abc-123\"\n}"
        );
        // The second line reads `  "id": "abc-123"`: the value is its columns 9 to 16.
        drag_in_field(&mut stage, &field, 1.0, 9.0, 16.0);
        stage.cx.simulate_keystrokes("secondary-c");
        assert_eq!(clipboard(&mut stage), Some("abc-123".to_owned()));
        // The field only shows the body: a key changes nothing.
        stage.cx.simulate_input("x");
        stage.cx.simulate_keystrokes("backspace");
        assert_eq!(
            field.read_with(stage.cx, |field, _| field.text().to_owned()),
            "{\n  \"id\": \"abc-123\"\n}"
        );
    }

    #[gpui::test]
    fn response_headers_open_in_a_text_field_that_a_drag_selects_and_cmd_c_copies(
        cx: &mut TestAppContext,
    ) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-send");
        stage.click("repeater-response-headers");
        let field = stage
            .panel
            .read_with(stage.cx, |panel, _| panel.response_headers.clone());
        // The line reads `content-type: application/json`.
        drag_in_field(&mut stage, &field, 0.0, 14.0, 30.0);
        stage.cx.simulate_keystrokes("secondary-c");
        assert_eq!(clipboard(&mut stage), Some("application/json".to_owned()));
    }

    #[gpui::test]
    fn tree_button_shows_the_json_tree_and_text_button_the_field_again(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-send");
        assert!(stage.shown("repeater-response-body"));
        assert!(!stage.shown("json-tree"));
        stage.click("repeater-response-tree");
        assert!(stage.shown("json-tree"));
        assert!(
            stage
                .panel
                .read_with(stage.cx, |panel, _| panel.response_tree)
        );
        stage.click("repeater-response-text");
        assert!(
            !stage
                .panel
                .read_with(stage.cx, |panel, _| panel.response_tree)
        );
    }

    #[gpui::test]
    fn body_that_is_not_json_is_shown_as_it_came_with_no_tree_button(cx: &mut TestAppContext) {
        let response = RepeaterResponse {
            headers: headers(&[("content-type", "text/html")]),
            body: "<h1>400 Bad Request</h1>\n".to_owned(),
            ..ok_response()
        };
        let mut stage = open(cx, Ok(response), true);
        stage.click("repeater-send");
        assert!(!stage.shown("repeater-response-tree"));
        let text = stage.panel.read_with(stage.cx, |panel, cx| {
            panel.response_text.read(cx).text().to_owned()
        });
        assert_eq!(text, "<h1>400 Bad Request</h1>\n");
    }

    #[gpui::test]
    fn event_stream_is_in_the_text_field_as_it_came(cx: &mut TestAppContext) {
        let body = "event: token\ndata: {\"text\":\"hi\"}\n\ndata: [DONE]\n\n";
        let response = RepeaterResponse {
            headers: headers(&[("content-type", "text/event-stream")]),
            body: body.to_owned(),
            ..ok_response()
        };
        let mut stage = open(cx, Ok(response), true);
        stage.click("repeater-send");
        assert!(!stage.shown("repeater-response-tree"));
        let text = stage.panel.read_with(stage.cx, |panel, cx| {
            panel.response_text.read(cx).text().to_owned()
        });
        assert_eq!(text, body);
    }

    #[gpui::test]
    fn body_of_500kb_is_in_the_text_field_like_a_smaller_one(cx: &mut TestAppContext) {
        let response = RepeaterResponse {
            headers: headers(&[("content-type", "text/plain")]),
            body: "x".repeat(500_000),
            ..ok_response()
        };
        let mut stage = open(cx, Ok(response), true);
        stage.click("repeater-send");
        assert!(stage.shown("repeater-response-body"));
        assert!(!stage.shown("json-raw"));
    }

    #[gpui::test]
    fn body_too_long_for_a_text_field_keeps_the_viewer(cx: &mut TestAppContext) {
        let response = RepeaterResponse {
            headers: headers(&[("content-type", "text/plain")]),
            body: "x".repeat(TEXT_FIELD_MAX_BYTES + 1),
            ..ok_response()
        };
        let mut stage = open(cx, Ok(response), true);
        stage.click("repeater-send");
        assert!(stage.shown("json-raw"));
        assert!(!stage.shown("repeater-response-body"));
    }

    #[gpui::test]
    fn url_text_is_as_wide_as_its_box_after_the_pane_gets_wider(cx: &mut TestAppContext) {
        let stage = open(cx, Ok(ok_response()), true);
        for window in [2.0 * MIN_PANE_W, 700.0, 1200.0, 500.0, 900.0] {
            stage.cx.simulate_resize(gpui::size(px(window), px(600.0)));
            stage.cx.run_until_parked();
            let field = stage.cx.debug_bounds("repeater-url").unwrap();
            let text = stage.cx.debug_bounds("repeater-url-text").unwrap();
            // The box has 8px of padding and a 1px border on each side.
            assert_eq!(
                text.size.width,
                field.size.width - px(18.0),
                "window {window}"
            );
        }
    }

    #[gpui::test]
    fn source_line_longer_than_its_room_scrolls_sideways(cx: &mut TestAppContext) {
        let stage = open(cx, Ok(ok_response()), true);
        stage.cx.simulate_resize(gpui::size(px(300.0), px(600.0)));
        stage.cx.run_until_parked();
        let room = stage.cx.debug_bounds("repeater-source").unwrap();
        let text = stage.cx.debug_bounds("repeater-source-text").unwrap();
        // The whole label is laid out, not cut to the room it has.
        assert!(text.size.width > room.size.width, "{text:?} in {room:?}");
        // The line has one way to go, so a plain wheel moves it too.
        stage.cx.simulate_event(gpui::ScrollEvent {
            position: room.center(),
            delta: gpui::ScrollDelta::Pixels(gpui::point(px(0.0), px(-20.0))),
            ..Default::default()
        });
        stage.cx.run_until_parked();
        let moved = stage.cx.debug_bounds("repeater-source-text").unwrap();
        assert_eq!(moved.left(), text.left() - px(20.0));
    }

    #[gpui::test]
    fn shows_only_hint_without_loaded_request(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), false);
        assert!(stage.shown("repeater-empty"));
        assert!(!stage.shown("repeater-send"));
        assert!(!stage.shown("repeater-url"));
    }

    #[gpui::test]
    fn loading_request_fills_fields_from_it(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        assert!(!stage.shown("repeater-empty"));
        assert!(stage.shown("repeater-send"));
        // 응답이 없으니 기록 띠도 없다.
        assert!(!stage.shown("repeater-history"));
        assert_eq!(
            stage.header_fields(),
            [
                ("accept".to_owned(), "*/*".to_owned()),
                ("x-token".into(), "abc".into())
            ]
        );
        stage.panel.read_with(stage.cx, |panel, cx| {
            assert_eq!(panel.url.read(cx).text(), "https://api.test/items");
            assert_eq!(panel.body.read(cx).text(), "{\"a\":1}");
        });
        // 두 칸은 같은 폭으로 나뉜다.
        let window = stage.cx.debug_bounds("repeater-request-scroll").unwrap();
        let response = stage.cx.debug_bounds("repeater-response-scroll").unwrap();
        assert!((window.size.width - response.size.width).abs() <= px(1.0));
        // 본문 칸은 120px 이다.
        let body = stage.cx.debug_bounds("repeater-body").unwrap();
        assert_eq!(body.size.height, px(120.0));
    }

    #[gpui::test]
    fn editing_url_changes_request_in_store(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-url");
        stage.cx.simulate_keystrokes("end");
        stage.cx.simulate_input("?page=2");
        assert_eq!(stage.active().url, "https://api.test/items?page=2");
        // 다른 필드는 그대로다.
        assert_eq!(stage.active().method, "POST");
        assert_eq!(stage.active().headers.len(), 2);
    }

    #[gpui::test]
    fn typed_keys_edit_the_url(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-url");
        stage.cx.simulate_keystrokes("end backspace backspace x");
        assert_eq!(stage.active().url, "https://api.test/itex");
    }

    #[gpui::test]
    fn editing_header_value_and_name_changes_only_that_row(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-header-value-1");
        stage.cx.simulate_keystrokes("end");
        stage.cx.simulate_input("def");
        assert_eq!(stage.active().headers.get("x-token"), Some("abcdef"));
        stage.click("repeater-header-key-0");
        stage.cx.simulate_keystrokes("end");
        stage.cx.simulate_input("-x");
        assert_eq!(
            stage.active().headers,
            headers(&[("accept-x", "*/*"), ("x-token", "abcdef")])
        );
        // 입력 중인 칸은 다시 채워지지 않아 커서가 제자리에 있다.
        stage.cx.simulate_input("y");
        assert_eq!(stage.active().headers.get("accept-xy"), Some("*/*"));
    }

    #[gpui::test]
    fn erasing_header_name_removes_row_and_next_row_takes_its_place(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-header-key-0");
        stage.cx.simulate_keystrokes("secondary-a backspace");
        assert_eq!(stage.active().headers, headers(&[("x-token", "abc")]));
        assert_eq!(
            stage.header_fields(),
            [("x-token".to_owned(), "abc".to_owned())]
        );
    }

    #[gpui::test]
    fn add_button_creates_empty_header_row_and_x_removes_it(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-add-header");
        stage.click("repeater-add-header");
        assert_eq!(
            keys(&stage.active().headers),
            ["accept", "x-token", "X-New-Header", "X-New-Header-1"]
        );
        assert_eq!(stage.header_fields().len(), 4);
        stage.click("repeater-header-remove-1");
        assert_eq!(
            keys(&stage.active().headers),
            ["accept", "X-New-Header", "X-New-Header-1"]
        );
        assert_eq!(stage.header_fields()[1].0, "X-New-Header");
        assert_eq!(stage.header_fields().len(), 3);
    }

    #[gpui::test]
    fn picking_from_method_list_changes_request_method_and_closes_list(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        assert!(!stage.shown("repeater-method-menu"));
        stage.click("repeater-method");
        // 목록은 선택 상자 바로 아래에, 적어도 그 폭으로 열린다.
        let select = stage.cx.debug_bounds("repeater-method").unwrap();
        let menu = stage
            .cx
            .debug_bounds("repeater-method-menu")
            .expect("the list is open");
        assert!(menu.top() >= select.bottom());
        assert_eq!(menu.left(), select.left());
        assert!(menu.size.width >= select.size.width);
        // METHODS 의 넷째는 DELETE(인덱스 4).
        stage.click("repeater-method-option-4");
        assert_eq!(stage.active().method, "DELETE");
        // GPUI keeps the last bounds of an element that is gone, so ask the panel.
        let open = |stage: &mut Stage| {
            stage
                .panel
                .read_with(stage.cx, |panel, _| panel.method_open)
        };
        assert!(!open(&mut stage));

        // 밖을 누르면 고르지 않고 닫힌다.
        stage.click("repeater-method");
        assert!(open(&mut stage));
        stage.click("repeater-source");
        assert!(!open(&mut stage));
        assert_eq!(stage.active().method, "DELETE");
    }

    #[gpui::test]
    fn editing_body_updates_store_and_erasing_it_removes_body(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-body");
        stage.cx.simulate_keystrokes("secondary-a");
        stage.cx.simulate_input("a=1");
        stage.cx.simulate_keystrokes("enter");
        stage.cx.simulate_input("b=2");
        assert_eq!(stage.active().body.as_deref(), Some("a=1\nb=2"));
        stage.cx.simulate_keystrokes("secondary-a backspace");
        assert_eq!(stage.active().body, None);
    }

    #[gpui::test]
    fn an_edited_body_keeps_the_line_ends_it_had(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        let body = "--b\r\n\r\nhi\nthere\r\n--b--";
        stage.panel.update(stage.cx, |panel, cx| {
            panel.patch(cx, |request| request.body = Some(body.to_owned()))
        });
        stage.cx.run_until_parked();
        stage.click("repeater-body");
        stage.cx.simulate_keystrokes("secondary-a right");
        stage.cx.simulate_input("!");
        assert_eq!(stage.active().body, Some(format!("{body}!")));
    }

    #[gpui::test]
    fn a_header_the_browser_sets_itself_says_so_at_its_row(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        assert!(!stage.shown("repeater-header-not-sent"));
        assert!(!stage.shown("repeater-browser-adds"));
        // The name decides, also one that is typed.
        stage.panel.update(stage.cx, |panel, cx| {
            panel.patch(cx, |request| {
                request.headers = set_header_key(&request.headers, 1, "Cookie");
            })
        });
        stage.cx.run_until_parked();
        assert!(stage.shown("repeater-header-not-sent"));
        let row = stage.cx.debug_bounds("repeater-header-value-1").unwrap();
        let note = stage.cx.debug_bounds("repeater-header-not-sent").unwrap();
        let below = f32::from(note.top() - row.bottom());
        assert!((0.0..8.0).contains(&below), "{below}");
    }

    /// Without a Cookie row the cookies go out all the same.
    #[gpui::test]
    fn a_page_says_what_the_browser_adds_and_leaves_out(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), false);
        stage
            .sender
            .page
            .store(true, std::sync::atomic::Ordering::Relaxed);
        stage.load();
        assert!(stage.shown("repeater-browser-adds"));
        assert!(!stage.shown("repeater-no-body"));
        stage
            .panel
            .update(stage.cx, |panel, cx| panel.set_method("GET", cx));
        stage.cx.run_until_parked();
        assert!(stage.shown("repeater-no-body"));
    }

    #[gpui::test]
    fn send_goes_from_the_tab_of_the_request_and_says_which(cx: &mut TestAppContext) {
        let answer = RepeaterResponse {
            sent_from: Some("t3 api.test".into()),
            ..ok_response()
        };
        let mut stage = open(cx, Ok(answer), true);
        assert!(!stage.shown("repeater-tab"));
        stage.store.update(stage.cx, |store, cx| {
            store.set_source(Some(Source {
                tab: Some(3),
                page: None,
            }));
            cx.notify();
        });
        stage.cx.run_until_parked();
        assert!(stage.shown("repeater-tab"));
        stage.click("repeater-send");
        assert_eq!(*stage.sender.tabs.lock().unwrap(), [Some(3)]);
        assert!(stage.shown("repeater-sent-from"));
    }

    #[gpui::test]
    fn a_body_the_capture_cut_is_asked_for_and_not_sent(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), false);
        let cut = StoredRequest {
            request_post_data_truncated: Some(true),
            ..stored()
        };
        stage.store.update(stage.cx, |store, cx| {
            store.load_from_traffic("r1", Some(&cut));
            cx.notify();
        });
        stage.cx.run_until_parked();
        assert!(stage.shown("repeater-body-cut"));
        stage.click("repeater-send");
        assert!(stage.sender.sent().is_empty());
        assert!(stage.shown("repeater-error"));
        stage.click("repeater-body");
        stage.cx.simulate_input("{}");
        stage.click("repeater-send");
        let sent = stage.sender.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].body.as_deref(), Some("{}"));
    }

    #[gpui::test]
    fn an_emptied_binary_body_takes_text_again(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.panel.update(stage.cx, |panel, cx| {
            panel.patch(cx, |request| {
                request.body = Some("iVD/".into());
                request.body_base64 = true;
            })
        });
        stage.cx.run_until_parked();
        stage.click("repeater-body");
        stage.cx.simulate_keystrokes("end");
        stage.cx.simulate_input("iVD/");
        let active = stage.active();
        assert_eq!(
            (active.body.as_deref(), active.body_base64),
            (Some("iVD/iVD/"), true)
        );
        stage.cx.simulate_keystrokes("secondary-a backspace");
        stage.cx.simulate_input("a=1");
        let active = stage.active();
        assert_eq!(
            (active.body.as_deref(), active.body_base64),
            (Some("a=1"), false)
        );
    }

    #[gpui::test]
    fn send_sends_edited_request_and_shows_response_and_history(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-url");
        stage.cx.simulate_keystrokes("end");
        stage.cx.simulate_input("/7");
        stage.click("repeater-send");
        let sent = stage.sender.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].url, "https://api.test/items/7");
        assert_eq!(sent[0].method, "POST");
        assert_eq!(sent[0].body.as_deref(), Some("{\"a\":1}"));

        stage.store.read_with(stage.cx, |store, _| {
            assert!(!store.loading());
            assert_eq!(store.history().len(), 1);
            assert_eq!(store.history()[0].request.url, "https://api.test/items/7");
            assert!(store.history()[0].ts > 0);
        });
        assert!(stage.shown("repeater-status"));
        assert!(stage.shown("repeater-history"));
        assert!(stage.shown("repeater-restore-0"));
        assert!(!stage.shown("repeater-error"));
        // 본문이 있으니 뷰어가 만들어졌다.
        assert!(
            stage
                .panel
                .read_with(stage.cx, |panel, _| panel.body_view.is_some())
        );
    }

    #[gpui::test]
    fn cannot_send_again_while_sending(cx: &mut TestAppContext) {
        let stage = open(cx, Ok(ok_response()), true);
        stage.panel.update(stage.cx, |panel, cx| {
            panel.send(cx);
            // 답이 오기 전.
            assert!(panel.store.read(cx).loading());
            panel.send(cx);
        });
        stage.cx.run_until_parked();
        assert_eq!(stage.sender.sent().len(), 1);
        assert!(!stage.store.read_with(stage.cx, |store, _| store.loading()));
    }

    #[gpui::test]
    fn response_headers_expand_on_click_and_collapse_on_resend(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-send");
        assert!(!stage.shown("repeater-response-headers-text"));
        stage.click("repeater-response-headers");
        assert!(stage.shown("repeater-response-headers-text"));
        stage.click("repeater-send");
        // GPUI keeps the last bounds of an element that is gone, so ask the panel.
        assert!(
            !stage
                .panel
                .read_with(stage.cx, |panel, _| panel.headers_open)
        );
        assert_eq!(stage.sender.sent().len(), 2);
    }

    #[gpui::test]
    fn send_without_response_is_recorded_as_err_with_error(cx: &mut TestAppContext) {
        let failed = RepeaterResponse {
            error: Some("net::ERR_CONNECTION_REFUSED".into()),
            ..RepeaterResponse::default()
        };
        let mut stage = open(cx, Ok(failed), true);
        stage.click("repeater-send");
        assert!(stage.shown("repeater-error"));
        assert!(stage.shown("repeater-status"));
        stage.store.read_with(stage.cx, |store, _| {
            assert_eq!(store.error(), Some("net::ERR_CONNECTION_REFUSED"));
            assert_eq!(store.history().len(), 1);
        });
        // 본문이 비었으니 뷰어 대신 (empty) 다.
        assert!(
            stage
                .panel
                .read_with(stage.cx, |panel, _| panel.body_view.is_none())
        );
    }

    #[gpui::test]
    fn a_usual_failure_has_a_sentence_before_what_the_library_said(cx: &mut TestAppContext) {
        let failed = RepeaterResponse {
            error: Some("error sending request for url (http://127.0.0.1:1/)".into()),
            error_key: Some("client.failed.refused"),
            ..RepeaterResponse::default()
        };
        let mut stage = open(cx, Ok(failed), true);
        stage.click("repeater-send");
        assert!(stage.shown("repeater-error-detail"));
    }

    #[gpui::test]
    fn failed_send_call_shows_only_error_and_no_history(cx: &mut TestAppContext) {
        let mut stage = open(cx, Err("ipc closed".into()), true);
        stage.click("repeater-send");
        assert!(stage.shown("repeater-error"));
        assert!(!stage.shown("repeater-status"));
        assert!(!stage.shown("repeater-history"));
    }

    #[gpui::test]
    fn empty_error_text_is_not_shown_as_error(cx: &mut TestAppContext) {
        // `error && !loading`: 빈 문자열은 거짓이다.
        let mut stage = open(cx, Err(String::new()), true);
        stage.click("repeater-send");
        stage.store.read_with(stage.cx, |store, _| {
            assert_eq!(store.error(), Some(""));
            assert!(!store.loading());
        });
        assert!(!stage.shown("repeater-error"));
        assert!(!stage.shown("repeater-status"));
    }

    #[gpui::test]
    fn restore_button_puts_sent_request_back_in_editor(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-send");
        stage.click("repeater-url");
        stage.cx.simulate_keystrokes("secondary-a");
        stage.cx.simulate_input("https://other.test/");
        stage.click("repeater-header-remove-0");
        assert_eq!(stage.active().url, "https://other.test/");
        assert_eq!(stage.header_fields().len(), 1);

        stage.click("repeater-restore-0");
        assert_eq!(stage.active().url, "https://api.test/items");
        stage.panel.read_with(stage.cx, |panel, cx| {
            assert_eq!(panel.url.read(cx).text(), "https://api.test/items");
        });
        assert_eq!(stage.header_fields().len(), 2);
    }

    #[gpui::test]
    fn clear_button_drops_request_and_returns_to_hint(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        stage.click("repeater-send");
        stage.click("repeater-clear");
        assert!(stage.shown("repeater-empty"));
        stage.store.read_with(stage.cx, |store, _| {
            assert_eq!(store.active(), None);
            assert!(store.history().is_empty());
        });
        // 다시 불러오면 필드가 새로 채워진다.
        stage.load();
        assert_eq!(stage.header_fields().len(), 2);
    }

    #[gpui::test]
    fn a_body_the_store_cut_says_so_before_it_is_sent(cx: &mut TestAppContext) {
        let mut stage = open(cx, Ok(ok_response()), true);
        assert!(!stage.shown("repeater-body-cut"));
        let mut request = stored();
        request.request_post_data_truncated = Some(true);
        stage.store.update(stage.cx, |store, cx| {
            store.load_from_traffic("r1", Some(&request));
            cx.notify();
        });
        stage.cx.run_until_parked();
        assert!(stage.shown("repeater-body-cut"));
    }

    #[gpui::test]
    fn single_line_field_takes_value_with_newline_and_leaves_store_until_edit(
        cx: &mut TestAppContext,
    ) {
        let mut stage = open(cx, Ok(ok_response()), false);
        let mut request = stored();
        request.url = "https://api.test/a\nb".into();
        stage.store.update(stage.cx, |store, cx| {
            store.load_from_traffic("r1", Some(&request));
            cx.notify();
        });
        stage.cx.run_until_parked();
        stage.panel.read_with(stage.cx, |panel, cx| {
            assert_eq!(panel.url.read(cx).text(), "https://api.test/a\nb");
        });
        assert_eq!(stage.active().url, "https://api.test/a\nb");
        // 고치면 필드가 보여주던 대로(줄바꿈 없이) 스토어에 들어간다.
        stage.click("repeater-url");
        stage.cx.simulate_keystrokes("end");
        stage.cx.simulate_input("c");
        assert_eq!(stage.active().url, "https://api.test/abc");
    }
}
