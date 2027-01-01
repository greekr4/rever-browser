//! Port of `src/renderer/src/components/network/TrafficDetailDrawer.tsx` — one
//! captured request in three tabs: overview, headers, body.
//!
//! The React component asks the main process for the request and shows
//! "Loading…" meanwhile; here the capture store is read directly when the view
//! is made, so there is no loading state. The view is rebuilt for every request
//! id; unlike the component, the host hands the new view the tab the user picked.

use std::sync::Mutex;

use gpui::{
    AnyElement, ClickEvent, Context, Div, Entity, EventEmitter, FontWeight, SharedString,
    Subscription, Window, div, prelude::*, px,
};
use rever_core::call_kind::{CallKind, call_kind};
use rever_core::traffic::{Headers, StoredRequest, TrafficStore, body_bytes};
use rever_formats::protobuf_decode::decode_body;
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::text_area::TextArea;
use rever_ui_kit::theme::ThemeMode;
use url::Url;

use crate::json_view::{JsonView, parse_json};
use crate::traffic_list::status_suffix;
use crate::ui::{MONO, Tokens, button, ghost_button, seg_button, tooltip};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Headers,
    Body,
}

impl Tab {
    pub const ALL: [Tab; 3] = [Tab::Overview, Tab::Headers, Tab::Body];

    /// The tab's name for the code: the id of its button.
    pub fn label(self) -> &'static str {
        match self {
            Tab::Overview => "overview",
            Tab::Headers => "headers",
            Tab::Body => "body",
        }
    }

    /// The tab's name on the screen.
    fn title(self, lang: Lang) -> &'static str {
        lang.t(match self {
            Tab::Overview => "drawer.overview",
            Tab::Headers => "drawer.headers",
            Tab::Body => "drawer.body",
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum LoadState {
    /// The request left the capture buffer.
    NotFound,
    /// The capture store could not be read.
    Error,
    Loaded(Box<StoredRequest>),
}

/// The request as it is in the store right now.
pub fn load(store: &Mutex<TrafficStore>, request_id: &str) -> LoadState {
    match store.lock() {
        // Poisoned: a capture thread died while writing.
        Err(_) => LoadState::Error,
        Ok(store) => store
            .get(request_id)
            .map_or(LoadState::NotFound, |request| {
                LoadState::Loaded(Box::new(request.clone()))
            }),
    }
}

/// The chat draft "Send to chat" starts from.
pub fn send_to_chat_prompt(data: &StoredRequest) -> String {
    format!(
        "Analyze this request: {} {} (id: {}{})\n\nQuestion: ",
        data.method,
        data.url,
        data.request_id,
        status_suffix(data.status)
    )
}

/// The decoded query pairs of `url`, or `None` when there are none or the URL does not parse.
pub fn parse_query_params(url: &str) -> Option<Vec<(String, String)>> {
    let url = Url::parse(url).ok()?;
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    (!pairs.is_empty()).then_some(pairs)
}

/// `—` unless both ends are known (a zero timestamp counts as unknown).
pub fn elapsed_label(data: &StoredRequest) -> String {
    match data.completed_at {
        Some(completed) if completed != 0 && data.started_at != 0 => {
            format!("{}ms", i128::from(completed) - i128::from(data.started_at))
        }
        _ => "—".to_owned(),
    }
}

/// The label/value pairs of the overview tab, top to bottom.
pub fn overview_fields(data: &StoredRequest, lang: Lang) -> Vec<(&'static str, String)> {
    let dash = || "—".to_owned();
    vec![
        (lang.t("traffic.method"), data.method.clone()),
        ("URL", data.url.clone()),
        (lang.t("drawer.host"), data.host.clone()),
        (lang.t("traffic.type"), data.resource_type.clone()),
        (
            lang.t("traffic.status"),
            data.status.map_or_else(dash, |s| s.to_string()),
        ),
        ("MIME", data.mime_type.clone().unwrap_or_else(dash)),
        (
            lang.t("traffic.size"),
            data.encoded_data_length.map_or_else(dash, |n| {
                lang.t("drawer.bytes").replace("{n}", &n.to_string())
            }),
        ),
        (lang.t("drawer.elapsed"), elapsed_label(data)),
        ("requestId", data.request_id.clone()),
    ]
}

/// A header by lowercase name. CDP reports header names with whatever casing the wire used.
pub fn header_value<'a>(headers: Option<&'a Headers>, name: &str) -> Option<&'a str> {
    headers?
        .iter()
        .find(|(key, _)| !key.is_empty() && key.to_lowercase() == name)
        .map(|(_, value)| value.as_str())
}

/// What the body tab shows under "Response body".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseBody<'a> {
    /// The body could not be fetched.
    Error(&'a str),
    /// A binary body kept as base64, with its length in characters.
    Base64 {
        chars: usize,
    },
    Text(Option<&'a str>),
}

pub fn response_body(data: &StoredRequest) -> ResponseBody<'_> {
    let body = data.response_body.as_deref();
    match data.response_body_error.as_deref() {
        Some(error) if !error.is_empty() => ResponseBody::Error(error),
        _ if data.response_body_base64 == Some(true) => ResponseBody::Base64 {
            // base64 is ASCII: its length in bytes is its length in characters.
            chars: body.map_or(0, str::len),
        },
        _ => ResponseBody::Text(body),
    }
}

/// Whether this is an event stream that had not ended: the capture has its messages only
/// after that.
fn is_open_stream(data: &StoredRequest) -> bool {
    data.status.is_none()
        && data.completed_at.is_none()
        && call_kind(data) == Some(CallKind::EventStream)
}

/// Whether the body tab has more than dashes to show.
pub fn has_body(data: &StoredRequest) -> bool {
    data.request_post_data
        .as_deref()
        .is_some_and(|body| !body.is_empty())
        || data.request_post_data_truncated == Some(true)
        || data.response_body_truncated == Some(true)
        || is_open_stream(data)
        || !matches!(
            response_body(data),
            ResponseBody::Text(None | Some("")) | ResponseBody::Base64 { chars: 0 }
        )
}

/// What the drawer asks of its host.
#[derive(Clone, Debug, PartialEq)]
pub enum TrafficDetailDrawerEvent {
    /// Put this text in the chat composer ("Send to chat").
    PushDraft(String),
    /// Load this request (by id) into the repeater ("Send to repeater").
    SendToRepeater(String),
    /// Copy this request (by id) as a curl line.
    CopyCurl(String),
    /// Copy the address of this request (by id).
    CopyUrl(String),
    Close,
}

pub struct TrafficDetailDrawer {
    state: LoadState,
    tab: Tab,
    /// The tab the user asked for; `tab` differs while this request cannot show it.
    wanted: Tab,
    /// The body viewers exist only while the body tab shows, so leaving the tab
    /// resets their tree and mode as unmounting does in React.
    request_json: Option<Entity<JsonView>>,
    response_json: Option<Entity<JsonView>>,
    /// The length of the Base64 the viewer of the request has as its raw text.
    request_base64: Option<usize>,
    /// The tables of the overview and of the headers tab, made when their tab first
    /// shows them.
    tables: Tables,
    /// How the last copy went, under the buttons: done, or why not.
    note: Option<Result<String, String>>,
    lang: Lang,
    theme_mode: ThemeMode,
}

impl EventEmitter<TrafficDetailDrawerEvent> for TrafficDetailDrawer {}

#[derive(Default)]
struct Tables {
    query: Option<Entity<PairTable>>,
    request_headers: Option<Entity<PairTable>>,
    response_headers: Option<Entity<PairTable>>,
}

impl Tables {
    /// The table of `slot`, made from `pairs` the first time it is asked for.
    fn get(
        slot: &mut Option<Entity<PairTable>>,
        selector: &'static str,
        pairs: Vec<(String, String)>,
        theme_mode: ThemeMode,
        cx: &mut Context<TrafficDetailDrawer>,
    ) -> Entity<PairTable> {
        slot.get_or_insert_with(|| cx.new(|cx| PairTable::new(pairs, selector, theme_mode, cx)))
            .clone()
    }
}

impl TrafficDetailDrawer {
    pub fn new(
        store: &Mutex<TrafficStore>,
        request_id: &str,
        lang: Lang,
        theme_mode: ThemeMode,
    ) -> Self {
        Self {
            state: load(store, request_id),
            tab: Tab::Overview,
            wanted: Tab::Overview,
            request_json: None,
            response_json: None,
            request_base64: None,
            tables: Tables::default(),
            note: None,
            lang,
            theme_mode,
        }
    }

    /// The request as it was when the detail opened.
    pub fn request(&self) -> Option<&StoredRequest> {
        match &self.state {
            LoadState::Loaded(data) => Some(data),
            LoadState::NotFound | LoadState::Error => None,
        }
    }

    /// Show how a copy went until the next one.
    pub fn show_note(&mut self, note: Result<String, String>, cx: &mut Context<Self>) {
        self.note = Some(note);
        cx.notify();
    }

    pub fn tab(&self) -> Tab {
        self.tab
    }

    pub fn wanted_tab(&self) -> Tab {
        self.wanted
    }

    /// Open on the tab the user picked for an earlier request, when this one can show it.
    pub fn keep_tab(&mut self, tab: Tab, cx: &mut Context<Self>) {
        let fits =
            tab != Tab::Body || matches!(&self.state, LoadState::Loaded(data) if has_body(data));
        if fits {
            self.set_tab(tab, cx);
        }
        self.wanted = tab;
    }

    pub fn set_tab(&mut self, tab: Tab, cx: &mut Context<Self>) {
        self.wanted = tab;
        if self.tab == tab {
            return;
        }
        self.tab = tab;
        self.request_json = None;
        self.response_json = None;
        self.tables = Tables::default();
        if tab == Tab::Body
            && let LoadState::Loaded(data) = &self.state
        {
            let (lang, theme_mode) = (self.lang, self.theme_mode);
            // The viewer of a protobuf body, and of any other with a text to show.
            let decoded = |stored: Option<&str>, base64: bool, headers| {
                let stored = stored?;
                let content_type = header_value(headers, "content-type")?;
                let bytes = |stored| body_bytes(stored, base64).ok();
                let fields = decode_body(stored, content_type, bytes)?;
                let fields = parse_json(&serde_json::to_string(&fields).ok()?, None)?;
                Some(JsonView::decoded(stored, fields, lang, theme_mode))
            };
            let plain = |text: Option<&str>, headers| {
                let text = text.filter(|text| !text.is_empty())?;
                let content_type = header_value(headers, "content-type");
                Some(JsonView::raw(text, content_type, lang, theme_mode))
            };

            let headers = data.request_headers.as_ref();
            let stored = data.request_post_data.as_deref();
            let binary = data.request_post_data_base64 == Some(true);
            let view = decoded(stored, binary, headers);
            self.request_base64 = stored.filter(|_| binary && view.is_some()).map(str::len);
            self.request_json = view
                .or_else(|| plain(data.request_text().as_deref(), headers))
                .map(|view| cx.new(|_| view));

            let headers = data.response_headers.as_ref();
            let stored = data.response_body.as_deref();
            let view = match response_body(data) {
                // What stands beside an error is not shown.
                ResponseBody::Error(_) => None,
                ResponseBody::Base64 { .. } => decoded(stored, true, headers),
                ResponseBody::Text(text) => {
                    decoded(text, false, headers).or_else(|| plain(text, headers))
                }
            };
            self.response_json = view.map(|view| cx.new(|_| view));
        }
        cx.notify();
    }

    fn on_send_to_chat(&mut self, cx: &mut Context<Self>) {
        if let LoadState::Loaded(data) = &self.state {
            cx.emit(TrafficDetailDrawerEvent::PushDraft(send_to_chat_prompt(
                data,
            )));
        }
    }

    fn on_send_to_repeater(&mut self, cx: &mut Context<Self>) {
        if let LoadState::Loaded(data) = &self.state {
            cx.emit(TrafficDetailDrawerEvent::SendToRepeater(
                data.request_id.clone(),
            ));
        }
    }

    /// Ask the host for a copy of this request.
    fn on_copy(&mut self, event: fn(String) -> TrafficDetailDrawerEvent, cx: &mut Context<Self>) {
        if let Some(data) = self.request() {
            let id = data.request_id.clone();
            self.note = None;
            cx.emit(event(id));
            cx.notify();
        }
    }

    fn overview(
        &mut self,
        fields: Vec<(&'static str, String)>,
        params: Option<Vec<(String, String)>>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        // `<Field>`; the request id is a `<code>`.
        let fields = fields.into_iter().map(|(label, value)| {
            div()
                .mb(px(8.0))
                .child(
                    div()
                        .mb(px(2.0))
                        .text_size(px(11.0))
                        .opacity(0.5)
                        .child(label),
                )
                .child(
                    div()
                        .when(label == "requestId", |value| value.font_family(MONO))
                        .child(value),
                )
        });
        let mut overview = div().children(fields);
        if let Some(params) = params {
            let table = Tables::get(
                &mut self.tables.query,
                "detail-query",
                params,
                self.theme_mode,
                cx,
            );
            overview = overview.child(
                div()
                    .mt(px(14.0))
                    .child(heading(lang.t("drawer.queryParams")))
                    .child(table),
            );
        }
        overview.into_any_element()
    }

    /// The headers of the request and of the response, each pair of a row. A table
    /// without a row shows a dash.
    fn headers(
        &mut self,
        request: Vec<(String, String)>,
        response: Vec<(String, String)>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (lang, theme_mode) = (self.lang, self.theme_mode);
        let table = |slot: &mut Option<Entity<PairTable>>,
                     selector: &'static str,
                     pairs: Vec<(String, String)>,
                     cx: &mut Context<Self>| {
            if pairs.is_empty() {
                div().mt(px(6.0)).opacity(0.5).child("—").into_any_element()
            } else {
                Tables::get(slot, selector, pairs, theme_mode, cx).into_any_element()
            }
        };
        div()
            .child(heading(lang.t("drawer.request")))
            .child(table(
                &mut self.tables.request_headers,
                "detail-request-headers",
                request,
                cx,
            ))
            .child(heading(lang.t("drawer.response")).mt(px(14.0)))
            .child(table(
                &mut self.tables.response_headers,
                "detail-response-headers",
                response,
                cx,
            ))
            .into_any_element()
    }

    fn body(&self, data: &StoredRequest, t: &Tokens) -> AnyElement {
        // A body the store cut or left out says so, in the words of the HTTP repeater.
        let cut = |truncated: Option<bool>, selector: &'static str| {
            (truncated == Some(true)).then(|| {
                let note = div().debug_selector(move || selector.into());
                note.mt(px(4.0))
                    .opacity(0.6)
                    .child(self.lang.t("drawer.truncated"))
            })
        };
        let request_cut = || cut(data.request_post_data_truncated, "detail-request-cut");
        let response_cut = || cut(data.response_body_truncated, "detail-response-cut");
        // Says over a viewer that a binary body is stored as Base64.
        let base64 = |chars: usize, selector: &'static str| {
            let size = self.lang.t("drawer.base64");
            note_line(size.replace("{n}", &chars.to_string()))
                .debug_selector(move || selector.into())
                .mb(px(6.0))
        };
        // `<BodyBlock>`: the viewer, or a dash when there is no body.
        let block = |label: &'static str,
                     size: Option<Div>,
                     viewer: &Option<Entity<JsonView>>,
                     cut: Option<Div>| {
            let dash = viewer.is_none() && cut.is_none();
            div()
                .mb(px(14.0))
                .child(heading(label))
                .children(size)
                .children(viewer.clone())
                .children(cut)
                .when(dash, |block| block.child(div().opacity(0.5).child("—")))
        };
        let response_heading = || heading(self.lang.t("drawer.responseBody"));
        let response = match response_body(data) {
            ResponseBody::Error(error) => div().child(response_heading()).child(
                div()
                    .mt(px(5.0))
                    .text_size(px(11.0))
                    .text_color(t.theme.status_error)
                    .child(self.lang.t("drawer.error").replace("{error}", error)),
            ),
            ResponseBody::Base64 { chars } => div()
                .child(response_heading())
                .child(base64(chars, "detail-base64").children(response_cut()))
                .children(self.response_json.clone()),
            ResponseBody::Text(_) if is_open_stream(data) => div().child(response_heading()).child(
                note_line(self.lang.t("apiScan.messages.open"))
                    .debug_selector(|| "detail-open-stream".into()),
            ),
            ResponseBody::Text(_) => block(
                self.lang.t("drawer.responseBody"),
                None,
                &self.response_json,
                response_cut(),
            ),
        };
        div()
            .child(block(
                self.lang.t("drawer.requestBody"),
                self.request_base64
                    .map(|chars| base64(chars, "detail-request-base64")),
                &self.request_json,
                request_cut(),
            ))
            .child(response)
            .into_any_element()
    }
}

/// A line under the title of a body that says something of it.
fn note_line(text: impl Into<SharedString>) -> Div {
    div()
        .mt(px(5.0))
        .text_size(px(11.0))
        .opacity(0.5)
        .child(text.into())
}

/// An `<h4>` of the drawer: bold, 12px, 6px above what it titles.
fn heading(label: impl Into<SharedString>) -> Div {
    div()
        .mb(px(6.0))
        .text_size(px(12.0))
        .font_weight(FontWeight::BOLD)
        .child(label.into())
}

/// The two-column table of the query parameters and of the headers. Each cell is a
/// read only text field, so a drag selects and Cmd+C copies.
struct PairTable {
    /// The name field and the value field of each row.
    cells: Vec<(Entity<TextArea>, Entity<TextArea>)>,
    /// A cell is as high as its text: draw again when that changes.
    _subscriptions: Vec<Subscription>,
    selector: &'static str,
    theme_mode: ThemeMode,
}

impl PairTable {
    fn new(
        pairs: Vec<(String, String)>,
        selector: &'static str,
        theme_mode: ThemeMode,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut subscriptions = Vec::with_capacity(2 * pairs.len());
        let mut cell = |text: String, cx: &mut Context<Self>| {
            let field = cx.new(|cx| {
                let mut field = TextArea::read_only(cx);
                field.set_text(text, cx);
                field
            });
            subscriptions.push(cx.observe(&field, |_, _, cx| cx.notify()));
            field
        };
        let cells = pairs
            .into_iter()
            .map(|(key, value)| (cell(key, cx), cell(value, cx)))
            .collect();
        Self {
            cells,
            _subscriptions: subscriptions,
            selector,
            theme_mode,
        }
    }
}

impl Render for PairTable {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = Tokens::resolve(self.theme_mode, window);
        // A cell is a column as high as its text, of one line before the first paint.
        let line = window.line_height();
        let cell = |field: &Entity<TextArea>| {
            div()
                .h(field.read(cx).content_height().max(line) + px(6.0))
                .flex()
                .flex_col()
                .px(px(6.0))
                .py(px(3.0))
                .child(field.clone())
        };
        let selector = self.selector;
        div()
            .debug_selector(move || selector.into())
            .w_full()
            .text_size(px(11.0))
            .children(self.cells.iter().map(|(key, value)| {
                div()
                    .flex()
                    .items_start()
                    .border_b_1()
                    .border_color(t.theme.border)
                    // 130px of content plus the cell's padding.
                    .child(cell(key).w(px(142.0)).flex_none().opacity(0.7))
                    .child(cell(value).flex_1().min_w_0().font_family(MONO))
            }))
    }
}

impl Render for TrafficDetailDrawer {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = Tokens::resolve(self.theme_mode, window);
        let lang = self.lang;
        let state = &self.state;
        let content = match (state, self.tab) {
            (LoadState::NotFound, _) => div()
                .mt(px(12.0))
                .opacity(0.5)
                .child(lang.t("drawer.gone"))
                .into_any_element(),
            (LoadState::Error, _) => div()
                .mt(px(12.0))
                .text_color(t.theme.status_error)
                .child(lang.t("drawer.loadFailed"))
                .into_any_element(),
            (LoadState::Loaded(data), Tab::Overview) => {
                let (fields, params) = (overview_fields(data, lang), parse_query_params(&data.url));
                self.overview(fields, params, cx)
            }
            (LoadState::Loaded(data), Tab::Headers) => {
                let pairs = |headers: &Option<Headers>| {
                    headers
                        .iter()
                        .flatten()
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect::<Vec<_>>()
                };
                self.headers(
                    pairs(&data.request_headers),
                    pairs(&data.response_headers),
                    cx,
                )
            }
            (LoadState::Loaded(data), Tab::Body) => self.body(data, &t),
        };
        let buttons = div()
            .flex_1()
            .min_w_0()
            .flex()
            // The narrowest chat column has no room for all of them in one row.
            .flex_wrap()
            .gap(px(8.0))
            .child(
                button("detail-send", lang.t("drawer.sendToChat"), &t)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.on_send_to_chat(cx))),
            )
            .child(
                button("detail-repeater", lang.t("traffic.sendToRepeater"), &t).on_click(
                    cx.listener(|this, _: &ClickEvent, _, cx| this.on_send_to_repeater(cx)),
                ),
            )
            .child(
                button("detail-copy-curl", lang.t("drawer.copyCurl"), &t)
                    .tooltip(tooltip(lang.t("drawer.copyCurlTitle"), &t))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.on_copy(TrafficDetailDrawerEvent::CopyCurl, cx)
                    })),
            )
            .child(
                button("detail-copy-url", lang.t("drawer.copyUrl"), &t).on_click(cx.listener(
                    |this, _: &ClickEvent, _, cx| {
                        this.on_copy(TrafficDetailDrawerEvent::CopyUrl, cx)
                    },
                )),
            );
        let note = self.note.as_ref().map(|note| {
            let (text, color) = match note {
                Ok(text) => (text, t.theme.text_2),
                Err(text) => (text, t.theme.status_error),
            };
            div()
                .debug_selector(|| "detail-note".into())
                .flex_none()
                .px(px(12.0))
                .py(px(4.0))
                .text_size(px(11.0))
                .text_color(color)
                .child(text.clone())
        });
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(t.theme.bg)
            .text_color(t.theme.text)
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_start()
                    .gap(px(8.0))
                    .px(px(12.0))
                    .py(px(8.0))
                    .border_b_1()
                    .border_color(t.theme.border)
                    .text_size(px(12.0))
                    .child(buttons)
                    .child(
                        // `.btn-ghost.btn-icon`
                        ghost_button("detail-close", "✕", &t)
                            .min_w(px(22.0))
                            .p(px(3.0))
                            .flex()
                            .items_center()
                            .justify_center()
                            .on_click(cx.listener(|_, _: &ClickEvent, _, cx| {
                                cx.emit(TrafficDetailDrawerEvent::Close)
                            })),
                    ),
            )
            .children(note)
            .child(
                // `nav.seg`
                div()
                    .flex()
                    .flex_none()
                    .gap(px(2.0))
                    .border_b_1()
                    .border_color(t.theme.border)
                    .children(Tab::ALL.map(|tab| {
                        seg_button(tab.label(), tab.title(lang), self.tab == tab, &t)
                            .flex_1()
                            .flex()
                            .justify_center()
                            .px(px(8.0))
                            .pt(px(6.0))
                            .pb(px(4.0))
                            .on_click(
                                cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.set_tab(tab, cx)
                                }),
                            )
                    })),
            )
            .child(
                div()
                    .id("detail-content")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(px(12.0))
                    .text_size(px(12.0))
                    .child(content),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rever_core::traffic::RequestPatch;

    fn request() -> StoredRequest {
        StoredRequest {
            request_id: "42.7".into(),
            url: "https://api.test/v1/items?q=a+b&tag=%ED%95%9C&tag=2&empty".into(),
            host: "api.test".into(),
            method: "POST".into(),
            resource_type: "Fetch".into(),
            started_at: 1_000,
            ..StoredRequest::default()
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn body_tab_fits_only_a_request_with_a_body_to_show() {
        let mut data = request();
        assert!(!has_body(&data));
        data.request_post_data = Some(String::new());
        data.response_body = Some(String::new());
        assert!(!has_body(&data));
        data.request_post_data = Some("a=1".into());
        assert!(has_body(&data));
        data.request_post_data = None;
        data.response_body = Some("{}".into());
        assert!(has_body(&data));
        data.response_body = None;
        data.response_body_base64 = Some(true);
        assert!(!has_body(&data));
        data.response_body_error = Some("No data found for resource".into());
        assert!(has_body(&data));
        // A body that was left out has a note to show.
        for (request_cut, response_cut) in [(Some(true), None), (None, Some(true))] {
            let mut data = request();
            data.request_post_data_truncated = request_cut;
            data.response_body_truncated = response_cut;
            assert!(has_body(&data));
        }
    }

    #[test]
    fn loads_request_from_store() {
        let store = Mutex::new(TrafficStore::default());
        store.lock().unwrap().upsert(
            RequestPatch {
                request_id: "1".into(),
                url: Some("https://a.test/x".into()),
                method: Some("GET".into()),
                ..RequestPatch::default()
            },
            5,
        );
        let LoadState::Loaded(data) = load(&store, "1") else {
            panic!("expected the request");
        };
        assert_eq!(data.url, "https://a.test/x");
        assert_eq!(data.host, "a.test");
        assert_eq!(load(&store, "gone"), LoadState::NotFound);
    }

    #[test]
    fn unreadable_store_gives_error_state() {
        let store = std::sync::Arc::new(Mutex::new(TrafficStore::default()));
        let poisoner = store.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.lock().unwrap();
            panic!("poison the lock");
        })
        .join();
        assert_eq!(load(&store, "1"), LoadState::Error);
    }

    #[test]
    fn new_drawer_starts_on_overview_tab() {
        let store = Mutex::new(TrafficStore::default());
        let drawer = TrafficDetailDrawer::new(&store, "none", Lang::En, ThemeMode::Light);
        assert_eq!(drawer.tab(), Tab::Overview);
        assert_eq!(drawer.state, LoadState::NotFound);
        assert_eq!(Tab::ALL.map(Tab::label), ["overview", "headers", "body"]);
    }

    #[test]
    fn chat_draft_includes_method_url_id_and_status() {
        let mut data = request();
        data.url = "https://api.test/x".into();
        assert_eq!(
            send_to_chat_prompt(&data),
            "Analyze this request: POST https://api.test/x (id: 42.7)\n\nQuestion: "
        );
        data.status = Some(403);
        assert_eq!(
            send_to_chat_prompt(&data),
            "Analyze this request: POST https://api.test/x (id: 42.7, status: 403)\n\nQuestion: "
        );
        // Zero is falsy in the TypeScript, so it is left out like a missing status.
        data.status = Some(0);
        assert!(send_to_chat_prompt(&data).contains("(id: 42.7)"));
    }

    #[test]
    fn decodes_query_params_and_returns_them_in_order() {
        let pair = |key: &str, value: &str| (key.to_owned(), value.to_owned());
        assert_eq!(
            parse_query_params(&request().url),
            Some(vec![
                pair("q", "a b"),
                pair("tag", "한"),
                pair("tag", "2"),
                pair("empty", "")
            ])
        );
    }

    #[test]
    fn no_params_when_query_missing_or_url_broken() {
        assert_eq!(parse_query_params("https://a.test/path"), None);
        assert_eq!(parse_query_params("https://a.test/path?"), None);
        assert_eq!(parse_query_params("https://a.test/path?&&"), None);
        assert_eq!(parse_query_params("/relative?a=1"), None);
        assert_eq!(parse_query_params(""), None);
    }

    #[test]
    fn elapsed_time_written_only_when_both_times_present() {
        let mut data = request();
        assert_eq!(elapsed_label(&data), "—");
        data.completed_at = Some(1_250);
        assert_eq!(elapsed_label(&data), "250ms");
        // A clock that went backwards shows as it is.
        data.completed_at = Some(900);
        assert_eq!(elapsed_label(&data), "-100ms");
        data.completed_at = Some(0);
        assert_eq!(elapsed_label(&data), "—");
        data.completed_at = Some(1_250);
        data.started_at = 0;
        assert_eq!(elapsed_label(&data), "—");
    }

    #[test]
    fn overview_fills_missing_values_with_dash() {
        let fields = overview_fields(&request(), Lang::En);
        let labels: Vec<_> = fields.iter().map(|(label, _)| *label).collect();
        assert_eq!(
            labels,
            [
                "Method",
                "URL",
                "Host",
                "Type",
                "Status",
                "MIME",
                "Size",
                "Elapsed",
                "requestId"
            ]
        );
        let values: Vec<_> = fields.iter().map(|(_, value)| value.as_str()).collect();
        assert_eq!(values[0], "POST");
        assert_eq!(values[2], "api.test");
        assert_eq!(values[3], "Fetch");
        assert_eq!(&values[4..8], ["—", "—", "—", "—"]);
        assert_eq!(values[8], "42.7");
    }

    #[test]
    fn overview_writes_present_values_with_units() {
        let mut data = request();
        data.status = Some(0);
        data.mime_type = Some(String::new());
        data.encoded_data_length = Some(0);
        data.completed_at = Some(1_034);
        let fields = overview_fields(&data, Lang::En);
        let values: Vec<_> = fields.iter().map(|(_, value)| value.as_str()).collect();
        // Present-but-empty values are shown, not replaced by a dash.
        assert_eq!(&values[4..8], ["0", "", "0 bytes", "34ms"]);

        data.status = Some(200);
        data.mime_type = Some("application/json".into());
        data.encoded_data_length = Some(15_360);
        let fields = overview_fields(&data, Lang::En);
        let values: Vec<_> = fields.iter().map(|(_, value)| value.as_str()).collect();
        assert_eq!(&values[4..7], ["200", "application/json", "15360 bytes"]);
    }

    #[test]
    fn looks_up_headers_case_insensitively() {
        let map = headers(&[("Content-Type", "application/json"), ("x-id", "7")]);
        assert_eq!(
            header_value(Some(&map), "content-type"),
            Some("application/json")
        );
        assert_eq!(header_value(Some(&map), "x-id"), Some("7"));
        assert_eq!(header_value(Some(&map), "accept"), None);
        assert_eq!(header_value(None, "content-type"), None);
        // The name to look for is expected in lowercase, as the TypeScript passes it.
        assert_eq!(header_value(Some(&map), "Content-Type"), None);
    }

    #[test]
    fn response_body_is_resolved_as_error_then_binary_then_text() {
        let mut data = request();
        assert_eq!(response_body(&data), ResponseBody::Text(None));
        data.response_body = Some("{\"ok\":true}".into());
        assert_eq!(
            response_body(&data),
            ResponseBody::Text(Some("{\"ok\":true}"))
        );
        data.response_body_base64 = Some(false);
        assert!(matches!(response_body(&data), ResponseBody::Text(Some(_))));
        data.response_body_base64 = Some(true);
        data.response_body = Some("iVBORw0KGgo=".into());
        assert_eq!(response_body(&data), ResponseBody::Base64 { chars: 12 });
        data.response_body = None;
        assert_eq!(response_body(&data), ResponseBody::Base64 { chars: 0 });
        // An error wins over everything else; an empty one does not count.
        data.response_body_error = Some(String::new());
        assert_eq!(response_body(&data), ResponseBody::Base64 { chars: 0 });
        data.response_body_error = Some("No resource with given identifier".into());
        assert_eq!(
            response_body(&data),
            ResponseBody::Error("No resource with given identifier")
        );
    }

    // ── The view, in a test window ──────────────────────────────────────────

    use gpui::{Modifiers, TestAppContext, VisualTestContext};
    use std::cell::RefCell;
    use std::rc::Rc;

    type Events = Rc<RefCell<Vec<TrafficDetailDrawerEvent>>>;

    fn open(
        patch: Option<RequestPatch>,
        cx: &mut TestAppContext,
    ) -> (Entity<TrafficDetailDrawer>, Events, &mut VisualTestContext) {
        let mut store = TrafficStore::default();
        if let Some(patch) = patch {
            store.upsert(patch, 1_000);
        }
        let store = Mutex::new(store);
        let (drawer, cx) = cx.add_window_view(move |_, _| {
            TrafficDetailDrawer::new(&store, "r1", Lang::En, ThemeMode::Light)
        });
        let events = Events::default();
        cx.update(|_, cx| {
            let events = events.clone();
            cx.subscribe(&drawer, move |_, event: &TrafficDetailDrawerEvent, _| {
                events.borrow_mut().push(event.clone())
            })
            .detach();
        });
        (drawer, events, cx)
    }

    fn click(selector: &'static str, cx: &mut VisualTestContext) {
        let at = cx
            .debug_bounds(selector)
            .unwrap_or_else(|| panic!("{selector} is not on screen"))
            .center();
        cx.simulate_click(at, Modifiers::none());
    }

    fn json_exchange() -> RequestPatch {
        RequestPatch {
            request_id: "r1".into(),
            url: Some("https://api.test/v1/orders?dry=1".into()),
            method: Some("POST".into()),
            resource_type: Some("Fetch".into()),
            status: Some(201),
            request_headers: Some(headers(&[("Content-Type", "application/json")])),
            request_post_data: Some(r#"{"sku":"KB-87"}"#.into()),
            response_headers: Some(headers(&[("content-type", "application/json")])),
            response_body: Some(r#"{"ok":true}"#.into()),
            ..RequestPatch::default()
        }
    }

    #[gpui::test]
    fn clicking_tab_switches_it_and_body_viewers_exist_only_on_body_tab(cx: &mut TestAppContext) {
        let (drawer, _, cx) = open(Some(json_exchange()), cx);
        let viewers = |drawer: &Entity<TrafficDetailDrawer>, cx: &mut VisualTestContext| {
            drawer.read_with(cx, |drawer, _| {
                (
                    drawer.tab,
                    drawer.request_json.as_ref().map(Entity::entity_id),
                    drawer.response_json.as_ref().map(Entity::entity_id),
                )
            })
        };
        assert_eq!(viewers(&drawer, cx), (Tab::Overview, None, None));
        click("headers", cx);
        assert_eq!(viewers(&drawer, cx), (Tab::Headers, None, None));
        click("body", cx);
        let on_body = viewers(&drawer, cx);
        assert_eq!(on_body.0, Tab::Body);
        assert!(on_body.1.is_some() && on_body.2.is_some());
        assert!(cx.debug_bounds("json-pretty").is_some());
        // Pressing the tab it is on changes nothing: the viewers keep their state.
        click("body", cx);
        assert_eq!(viewers(&drawer, cx), on_body);
        click("overview", cx);
        assert_eq!(viewers(&drawer, cx), (Tab::Overview, None, None));
        // Coming back makes new viewers, as remounting does in React.
        click("body", cx);
        let again = viewers(&drawer, cx);
        assert!(again.1.is_some() && again.1 != on_body.1);
    }

    #[gpui::test]
    fn builds_no_viewer_when_body_missing_or_errored(cx: &mut TestAppContext) {
        let patch = RequestPatch {
            request_post_data: Some(String::new()),
            response_body: None,
            response_body_error: Some("No data found for resource".into()),
            ..json_exchange()
        };
        let (drawer, _, cx) = open(Some(patch), cx);
        click("body", cx);
        drawer.read_with(cx, |drawer, _| {
            assert_eq!(drawer.tab, Tab::Body);
            assert!(drawer.request_json.is_none());
            assert!(drawer.response_json.is_none());
        });
        assert!(cx.debug_bounds("json-pretty").is_none());
    }

    /// Field 1 with the value 150, and the same in a gRPC frame with its trailer.
    const MESSAGE: &str = "CJYB";
    const FRAMED: &str = "AAAAAAMIlgGAAAAAD2dycGMtc3RhdHVzOjANCg==";

    /// What the Copy button of the last viewer on screen gives.
    fn copied(cx: &mut VisualTestContext) -> String {
        click("json-copy", cx);
        let item = cx.read_from_clipboard().expect("a copy");
        item.text().expect("a text")
    }

    #[gpui::test]
    fn protobuf_answer_is_decoded_under_the_line_of_its_size(cx: &mut TestAppContext) {
        let patch = RequestPatch {
            request_post_data: None,
            response_headers: Some(headers(&[("content-type", "application/grpc-web+proto")])),
            response_body: Some(FRAMED.into()),
            response_body_base64: Some(true),
            ..json_exchange()
        };
        let (_drawer, _, cx) = open(Some(patch), cx);
        click("body", cx);
        let tree = cx.debug_bounds("json-tree").expect("the tree is open");
        let size = cx.debug_bounds("detail-base64").expect("its size");
        let buttons = cx.debug_bounds("json-copy").expect("the buttons");
        let note = cx.debug_bounds("json-decoded").expect("the note");
        assert!(size.bottom() <= buttons.top() && buttons.bottom() <= note.top());
        assert!(note.bottom() <= tree.top());
        let copy: serde_json::Value = serde_json::from_str(&copied(cx)).unwrap();
        assert_eq!(copy["frames"][0]["fields"]["#1"]["value"], 150);
        assert_eq!(copy["frames"][1]["trailerText"], "grpc-status:0\r\n");
        // Raw is what is stored, the Base64 of which the line speaks.
        click("json-raw-toggle", cx);
        assert_eq!(copied(cx), FRAMED);
        assert!(cx.debug_bounds("detail-base64").is_some());
        assert!(cx.debug_bounds("json-decoded").is_none());
        // The buttons did not move when the note went.
        let after = cx.debug_bounds("json-copy").expect("the buttons");
        assert_eq!(after.origin, buttons.origin);
    }

    #[gpui::test]
    fn other_binary_answer_has_only_the_line_of_its_size(cx: &mut TestAppContext) {
        let patch = RequestPatch {
            request_post_data: None,
            response_headers: Some(headers(&[("content-type", "application/pdf")])),
            response_body: Some(MESSAGE.into()),
            response_body_base64: Some(true),
            ..json_exchange()
        };
        let (_drawer, _, cx) = open(Some(patch), cx);
        click("body", cx);
        assert!(cx.debug_bounds("detail-base64").is_some());
        assert!(cx.debug_bounds("json-raw").is_none());
        assert!(cx.debug_bounds("json-tree").is_none());
    }

    #[gpui::test]
    fn protobuf_request_shows_its_fields(cx: &mut TestAppContext) {
        // Bytes that are text are stored as text and all others as base64.
        for (body, base64, value) in [("\u{8}\u{1}", None, 1), (MESSAGE, Some(true), 150)] {
            let patch = RequestPatch {
                request_headers: Some(headers(&[("Content-Type", "application/x-protobuf")])),
                request_post_data: Some(body.into()),
                request_post_data_base64: base64,
                response_body: None,
                ..json_exchange()
            };
            let (_drawer, _, cx) = open(Some(patch), cx);
            click("body", cx);
            let copy: serde_json::Value = serde_json::from_str(&copied(cx)).unwrap();
            assert_eq!(copy["frames"][0]["fields"]["#1"]["value"], value);
            click("json-raw-toggle", cx);
            assert_eq!(copied(cx), body);
            let size = cx.debug_bounds("detail-request-base64");
            assert_eq!(size.is_some(), base64.is_some());
        }
    }

    #[gpui::test]
    fn short_text_that_is_a_message_by_chance_can_still_be_read(cx: &mut TestAppContext) {
        let protobuf = || Some(headers(&[("content-type", "application/x-protobuf")]));
        for text in ["error", "hi", "00"] {
            let empty = || RequestPatch {
                request_post_data: None,
                response_body: None,
                ..json_exchange()
            };
            let request = RequestPatch {
                request_headers: protobuf(),
                request_post_data: Some(text.into()),
                ..empty()
            };
            let response = RequestPatch {
                response_headers: protobuf(),
                response_body: Some(text.into()),
                ..empty()
            };
            for patch in [request, response] {
                let (_drawer, _, cx) = open(Some(patch), cx);
                click("body", cx);
                assert!(copied(cx).contains("\"frames\""));
                click("json-raw-toggle", cx);
                assert_eq!(copied(cx), text);
                assert!(cx.debug_bounds("json-raw").is_some());
            }
        }
    }

    #[gpui::test]
    fn request_that_only_says_it_is_protobuf_shows_its_text(cx: &mut TestAppContext) {
        // The second one is a byte that is no text: it shows as before, and not as Base64.
        for (body, base64) in [("no message", None), ("/w==", Some(true))] {
            let patch = RequestPatch {
                request_headers: Some(headers(&[("Content-Type", "application/x-protobuf")])),
                request_post_data: Some(body.into()),
                request_post_data_base64: base64,
                response_body: None,
                ..json_exchange()
            };
            let (_drawer, _, cx) = open(Some(patch), cx);
            click("body", cx);
            assert!(cx.debug_bounds("json-raw").is_some());
            assert!(cx.debug_bounds("json-pretty").is_none());
            assert!(cx.debug_bounds("detail-request-base64").is_none());
        }
    }

    /// An `EventSource` whose answer has not ended, as the capture has it.
    fn open_stream(accept: &str) -> RequestPatch {
        RequestPatch {
            method: Some("GET".into()),
            resource_type: Some("XHR".into()),
            status: None,
            request_headers: Some(headers(&[("Accept", accept)])),
            request_post_data: None,
            response_headers: None,
            response_body: None,
            ..json_exchange()
        }
    }

    #[gpui::test]
    fn open_event_stream_says_when_its_messages_can_be_read(cx: &mut TestAppContext) {
        let (drawer, _, cx) = open(Some(open_stream("text/event-stream")), cx);
        // It has something to say, so the tab stays when the user opens it from another row.
        drawer.update(cx, |drawer, cx| drawer.keep_tab(Tab::Body, cx));
        cx.run_until_parked();
        assert_eq!(drawer.read_with(cx, |drawer, _| drawer.tab), Tab::Body);
        assert!(cx.debug_bounds("detail-open-stream").is_some());
    }

    #[gpui::test]
    fn other_request_on_its_way_shows_a_dash(cx: &mut TestAppContext) {
        let (_drawer, _, cx) = open(Some(open_stream("*/*")), cx);
        click("body", cx);
        assert!(cx.debug_bounds("detail-open-stream").is_none());
    }

    #[gpui::test]
    fn ended_event_stream_opens_as_text_with_a_tree_a_click_away(cx: &mut TestAppContext) {
        let patch = RequestPatch {
            response_headers: Some(headers(&[("content-type", "text/event-stream")])),
            response_body: Some("data: {\"n\":1}\n\ndata: [DONE]\n\n".into()),
            ..open_stream("text/event-stream")
        };
        let patch = RequestPatch {
            status: Some(200),
            ..patch
        };
        let (_drawer, _, cx) = open(Some(patch), cx);
        click("body", cx);
        assert!(cx.debug_bounds("detail-open-stream").is_none());
        assert_eq!(copied(cx), "data: {\"n\":1}\n\ndata: [DONE]\n\n");
        click("json-pretty", cx);
        assert!(cx.debug_bounds("json-tree").is_some());
    }

    #[gpui::test]
    fn a_body_that_was_left_out_says_so(cx: &mut TestAppContext) {
        // An import over the limit, as import_har loads it: "r1" is the row that did not fit.
        let mut store = TrafficStore::default();
        let row = |id: &str, size: usize, base64: bool| StoredRequest {
            request_id: id.into(),
            request_post_data: Some("x".repeat(size)),
            response_body: Some("{}".into()),
            response_body_base64: base64.then_some(true),
            ..request()
        };
        let whole = rever_core::traffic::MAX_IMPORTED_BODY_BYTES;
        store.import_requests(vec![row("r0", whole, false), row("r1", 9, true)]);
        assert_eq!(store.get("r1").unwrap().response_body, None);
        let store = Mutex::new(store);
        let (_drawer, cx) = cx.add_window_view(move |_, _| {
            TrafficDetailDrawer::new(&store, "r1", Lang::En, ThemeMode::Light)
        });
        click("body", cx);
        assert!(cx.debug_bounds("detail-request-cut").is_some());
        assert!(cx.debug_bounds("detail-response-cut").is_some());
    }

    #[gpui::test]
    fn a_body_that_is_there_or_never_was_has_no_note(cx: &mut TestAppContext) {
        let patch = RequestPatch {
            response_body: None,
            ..json_exchange()
        };
        let (_drawer, _, cx) = open(Some(patch), cx);
        click("body", cx);
        assert!(cx.debug_bounds("detail-request-cut").is_none());
        assert!(cx.debug_bounds("detail-response-cut").is_none());
    }

    #[gpui::test]
    fn body_tab_opens_on_the_raw_text_and_a_drag_in_it_copies(cx: &mut TestAppContext) {
        cx.update(rever_ui_kit::text_input::bind_keys);
        let (_drawer, _, cx) = open(Some(json_exchange()), cx);
        click("body", cx);
        // The text field opens, not the tree.
        assert!(cx.debug_bounds("json-tree").is_none());
        // Both bodies are drawn in a box of the same name and the response body is the
        // last of them: it reads `{"ok":true}`, where `true` is its columns 6 to 10.
        // Every glyph of the test font is 6.6px wide, and the text starts 10px inside the box.
        let raw = cx.debug_bounds("json-raw").unwrap();
        let at = |column: f32| {
            gpui::point(
                raw.left() + px(10.0 + 6.6 * column),
                raw.top() + px(10.0 + 6.6),
            )
        };
        let (button, none) = (gpui::MouseButton::Left, Modifiers::none());
        cx.simulate_mouse_down(at(6.1), button, none);
        cx.simulate_mouse_move(at(9.9), button, none);
        cx.run_until_parked();
        cx.simulate_mouse_up(at(9.9), button, none);
        cx.run_until_parked();
        cx.simulate_keystrokes("secondary-c");
        assert_eq!(
            cx.read_from_clipboard().and_then(|item| item.text()),
            Some("true".to_owned())
        );
    }

    #[gpui::test]
    fn header_value_is_a_field_that_a_drag_selects_and_cmd_c_copies(cx: &mut TestAppContext) {
        cx.update(rever_ui_kit::text_input::bind_keys);
        let (_drawer, _, cx) = open(Some(json_exchange()), cx);
        click("headers", cx);
        // The one request header reads `Content-Type` and `application/json`. A cell
        // starts 6px in and the value column is 142px further. Every glyph of the test
        // font is 6.6px wide: the value is its columns 0 to 16.
        let table = cx.debug_bounds("detail-request-headers").unwrap();
        let at = |x: f32| gpui::point(table.left() + px(x), table.center().y);
        let (button, none) = (gpui::MouseButton::Left, Modifiers::none());
        cx.simulate_mouse_down(at(148.1), button, none);
        cx.simulate_mouse_move(at(253.5), button, none);
        cx.run_until_parked();
        cx.simulate_mouse_up(at(253.5), button, none);
        cx.run_until_parked();
        cx.simulate_keystrokes("secondary-c");
        assert_eq!(
            cx.read_from_clipboard().and_then(|item| item.text()),
            Some("application/json".to_owned())
        );
    }

    #[gpui::test]
    fn header_name_is_a_field_too(cx: &mut TestAppContext) {
        cx.update(rever_ui_kit::text_input::bind_keys);
        let (_drawer, _, cx) = open(Some(json_exchange()), cx);
        click("headers", cx);
        let table = cx.debug_bounds("detail-request-headers").unwrap();
        let at = |x: f32| gpui::point(table.left() + px(x), table.center().y);
        let (button, none) = (gpui::MouseButton::Left, Modifiers::none());
        cx.simulate_mouse_down(at(6.1), button, none);
        cx.simulate_mouse_move(at(85.1), button, none);
        cx.run_until_parked();
        cx.simulate_mouse_up(at(85.1), button, none);
        cx.run_until_parked();
        cx.simulate_keystrokes("secondary-c");
        assert_eq!(
            cx.read_from_clipboard().and_then(|item| item.text()),
            Some("Content-Type".to_owned())
        );
    }

    #[gpui::test]
    fn pretty_button_shows_the_tree_of_a_body(cx: &mut TestAppContext) {
        let (_drawer, _, cx) = open(Some(json_exchange()), cx);
        click("body", cx);
        click("json-pretty", cx);
        assert!(cx.debug_bounds("json-tree").is_some());
    }

    #[gpui::test]
    fn send_to_chat_and_close_go_out_as_events(cx: &mut TestAppContext) {
        let (_drawer, events, cx) = open(Some(json_exchange()), cx);
        click("detail-send", cx);
        click("detail-close", cx);
        assert_eq!(
            *events.borrow(),
            [
                TrafficDetailDrawerEvent::PushDraft(
                    "Analyze this request: POST https://api.test/v1/orders?dry=1 (id: r1, status: 201)\n\nQuestion: "
                        .into()
                ),
                TrafficDetailDrawerEvent::Close,
            ]
        );
    }

    #[gpui::test]
    fn copy_buttons_ask_for_this_request_and_drop_the_old_note(cx: &mut TestAppContext) {
        let (drawer, events, cx) = open(Some(json_exchange()), cx);
        assert!(cx.debug_bounds("detail-note").is_none());
        click("detail-copy-curl", cx);
        drawer.update(cx, |drawer, cx| {
            drawer.show_note(Err("why not".to_owned()), cx)
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("detail-note").is_some());
        click("detail-copy-url", cx);
        assert!(cx.debug_bounds("detail-note").is_none());
        assert_eq!(
            *events.borrow(),
            [
                TrafficDetailDrawerEvent::CopyCurl("r1".into()),
                TrafficDetailDrawerEvent::CopyUrl("r1".into()),
            ]
        );
    }

    #[gpui::test]
    fn every_button_is_in_reach_in_the_narrowest_column(cx: &mut TestAppContext) {
        let (_drawer, _, cx) = open(Some(json_exchange()), cx);
        cx.simulate_resize(gpui::size(px(320.0), px(400.0)));
        cx.run_until_parked();
        let close = cx.debug_bounds("detail-close").unwrap();
        assert!(close.right() <= px(320.0));
        for button in [
            "detail-send",
            "detail-repeater",
            "detail-copy-curl",
            "detail-copy-url",
        ] {
            let bounds = cx.debug_bounds(button).unwrap();
            assert!(bounds.right() <= close.left(), "{button} is cut off");
        }
    }

    #[gpui::test]
    fn request_not_in_buffer_has_nothing_to_send_even_after_tab_click(cx: &mut TestAppContext) {
        let (drawer, events, cx) = open(None, cx);
        assert_eq!(
            drawer.read_with(cx, |drawer, _| drawer.state.clone()),
            LoadState::NotFound
        );
        click("body", cx);
        click("detail-send", cx);
        click("detail-copy-curl", cx);
        click("detail-copy-url", cx);
        assert!(events.borrow().is_empty());
        drawer.read_with(cx, |drawer, _| {
            assert_eq!(drawer.tab, Tab::Body);
            assert!(drawer.request_json.is_none());
        });
    }
}
