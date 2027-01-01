//! The Client shelf panel: the sites and the saved requests on the left, the endpoints
//! of the site in view in the middle, and on the right the repeater's editor, which
//! sends through the host's native transport instead of the page's `fetch`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{
    ClickEvent, ClipboardItem, Context, Div, DragMoveEvent, ElementId, Entity, FontWeight, Rgba,
    SharedString, Stateful, Subscription, Window, div, prelude::*, px, rgb,
};
use rever_api_export::capture::released_count;
use rever_api_export::folder::Export;
use rever_cli_spec::cli_spec::CliCommand;
use rever_cli_spec::shelf::{MAX_ENDPOINTS, SavedRequest, ShelfEndpoint, ShelfRequest, ShelfSite};
use rever_core::secret_scan::{is_sensitive_header, mask};
use rever_core::traffic::{StoredRequest, TrafficStore};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::scrollbar::{BAR, Scroll};
use rever_ui_kit::text_input::TextInput;
use rever_ui_kit::theme::{Theme, ThemeMode};
use rever_ui_repeater::{RepeaterPanel, RepeaterRequestSpec, RepeaterSender, RepeaterStore};

use crate::store::ClientStore;

/// Stands in for the CSS `ui-monospace, monospace`.
const MONO: &str = ".AppleSystemUIFontMonospaced";
const SANS: &str = ".SystemUIFont";

const SITES_W: f32 = 200.0;
const ENDPOINTS_W: f32 = 360.0;
const METHOD_W: f32 = 52.0;
/// The tallest the saved list and the parameter table grow before they scroll.
const SECTION_MAX_H: f32 = 160.0;
/// The narrowest a list column and the editor are drawn, and so the narrowest a
/// border can be dragged to leave them.
const MIN_COLUMN_W: f32 = 120.0;
const MIN_EDITOR_W: f32 = rever_ui_repeater::MIN_PANEL_WIDTH;
/// The narrowest the page lays its columns out. A window narrower than this scrolls
/// the page sideways instead of cutting the response off.
const MIN_PAGE_W: f32 = 2.0 * MIN_COLUMN_W + MIN_EDITOR_W;
/// The strip at the right edge of a column that takes the drag.
const HANDLE_W: f32 = 6.0;

/// The column border being dragged, named by the column on its left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Border {
    Sites,
    Endpoints,
}

/// What a dragged border carries: which one it is.
struct ColumnDrag(Border);

/// The line the save bar shows after Save or Export: why it did not reach the disk,
/// or what an export wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Notice {
    NotSaved(String),
    NotExported(String),
    /// `dropped` is how often the shelf dropped an endpoint of the site.
    Exported {
        endpoints: usize,
        dropped: u32,
    },
}

/// The width of a column whose right border is dragged to `x`, measured from the
/// column's left edge, in a row `room` wide that keeps `rest` for what is on its right.
fn dragged_width(x: f32, room: f32, rest: f32) -> f32 {
    x.clamp(MIN_COLUMN_W, (room - rest).max(MIN_COLUMN_W))
}

/// What the shelf asks of the app: the transport its editor sends through
/// ([`RepeaterSender::send_raw`]), which is this process and not the page, so no CORS
/// rule applies and the captured session headers go out as typed. It writes `Host`,
/// `Content-Length` and a few more itself ([`RepeaterSender::sends_header`]), so a captured
/// request is loaded without them: an edit to one would change nothing.
pub trait ClientHost: RepeaterSender {
    /// The folder an export is written under. The app keeps its reports in
    /// `~/Downloads`, and an export goes to a folder of its own in it.
    fn exports_dir(&self) -> PathBuf {
        rever_api_export::folder::default_root()
    }

    /// Who signs an export, `rever 0.3.9`. Empty for a host without a version.
    fn generator(&self) -> String {
        String::new()
    }

    /// Shows `path` where the user keeps files, selected in its folder. Finder on
    /// macOS. Other systems have no file manager the app knows, so nothing is shown.
    fn reveal(&self, path: &Path) {
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open")
                .arg("-R")
                .arg(path)
                .spawn()
                .ok();
        }
        #[cfg(not(target_os = "macos"))]
        let _ = path;
    }
}

/// The API map's method colors.
fn method_color(method: &str, theme: &Theme) -> Rgba {
    match method {
        "GET" => rgb(0x1f9d55),
        "POST" => rgb(0xc2691a),
        "PUT" => rgb(0x2f6fed),
        "PATCH" => rgb(0x8b5cf6),
        "DELETE" => rgb(0xe5484d),
        _ => theme.text_dim,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// A div with an id. The view tests find it by that id.
fn clickable(id: impl Into<SharedString>) -> Stateful<Div> {
    let id: SharedString = id.into();
    let selector = id.clone();
    div()
        .id(ElementId::Name(id))
        .debug_selector(move || selector.to_string())
}

fn editor_request(request: &ShelfRequest) -> RepeaterRequestSpec {
    RepeaterRequestSpec {
        url: request.url.clone(),
        method: request.method.clone(),
        headers: request
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
        body: request.body.clone(),
        body_base64: request.body_base64,
    }
}

fn shelf_request(request: &RepeaterRequestSpec) -> ShelfRequest {
    ShelfRequest {
        url: request.url.clone(),
        method: request.method.clone(),
        headers: request.headers.entries().iter().cloned().collect(),
        body: request.body.clone(),
        body_base64: request.body_base64,
    }
}

/// The headers of a saved request that carry a credential, with the value masked: the
/// list shows that a credential is stored, never the credential.
pub fn masked_credentials(request: &ShelfRequest) -> Vec<String> {
    request
        .headers
        .iter()
        .filter(|(name, _)| is_sensitive_header(name))
        .map(|(name, value)| format!("{name}: {}", mask(value)))
        .collect()
}

/// The rows of the parameter table: the string key of where a field goes, its name,
/// its kind, and whether the endpoint needs it.
fn parameter_rows(command: &CliCommand) -> Vec<(&'static str, &str, String, bool)> {
    let body = command.body.as_ref();
    let messages = command.messages.iter().flat_map(|messages| {
        [
            ("client.in.sent", &messages.sent_fields),
            ("client.in.received", &messages.received_fields),
        ]
    });
    let messages = messages.flat_map(|(way, fields)| {
        fields
            .iter()
            .map(move |(name, kind)| (way, name.as_str(), kind.to_string(), false))
    });
    [
        ("client.in.path", Some(&command.params)),
        ("client.in.query", Some(&command.query)),
        ("client.in.body", body.and_then(|body| body.json.as_ref())),
        ("client.in.body", body.and_then(|body| body.form.as_ref())),
    ]
    .into_iter()
    .flat_map(|(place, fields)| {
        fields.into_iter().flatten().map(move |(name, param)| {
            (
                place,
                name.as_str(),
                param.seen().to_string(),
                param.required,
            )
        })
    })
    .chain(messages)
    .collect()
}

pub struct ClientPanel {
    store: Entity<ClientStore>,
    editor_store: Entity<RepeaterStore>,
    editor: Entity<RepeaterPanel>,
    traffic: Arc<Mutex<TrafficStore>>,
    host: Arc<dyn ClientHost>,
    lang: Lang,
    theme_mode: ThemeMode,
    search: Entity<TextInput>,
    /// The sideways scroll of the whole page and the scroll of the endpoint list.
    page_scroll: Scroll,
    list_scroll: Scroll,
    /// The editor holds a request built from the structure: the picked endpoint's
    /// captured call is no longer in the capture.
    skeleton: bool,
    /// Why the last Save, delete or Export did not reach the disk, or what the last
    /// Export wrote.
    notice: Option<Notice>,
    _subscriptions: [Subscription; 2],
}

impl ClientPanel {
    /// `store` and `editor_store` are the host's: they outlive this view.
    pub fn new<H: ClientHost>(
        store: Entity<ClientStore>,
        editor_store: Entity<RepeaterStore>,
        traffic: Arc<Mutex<TrafficStore>>,
        host: Arc<H>,
        lang: Lang,
        theme_mode: ThemeMode,
        cx: &mut Context<Self>,
    ) -> Self {
        let editor = {
            let (editor_store, sender) = (editor_store.clone(), host.clone());
            cx.new(|cx| RepeaterPanel::new(editor_store, sender, lang, theme_mode, cx))
        };
        let search = cx.new(|cx| TextInput::new(lang.t("client.search"), cx));
        let subscriptions = [
            cx.observe(&store, |_, _, cx| cx.notify()),
            cx.observe(&search, |_, _, cx| cx.notify()),
        ];
        Self {
            store,
            editor_store,
            editor,
            traffic,
            host,
            lang,
            theme_mode,
            search,
            page_scroll: Default::default(),
            list_scroll: Default::default(),
            skeleton: false,
            notice: None,
            _subscriptions: subscriptions,
        }
    }

    /// Traffic arrived: take the new API calls in. `page_url` is the page in front,
    /// whose sites are listed first.
    /// The request editor of the page.
    pub fn editor(&self) -> &Entity<RepeaterPanel> {
        &self.editor
    }

    pub fn refresh(&mut self, page_url: &str, cx: &mut Context<Self>) {
        let traffic = self.traffic.clone();
        self.store.update(cx, |store, cx| {
            let moved = store.set_page_url(page_url);
            if store.ingest(&traffic, now_ms()) || moved {
                cx.notify();
            }
        });
    }

    fn pick_site(&mut self, base_url: &str, cx: &mut Context<Self>) {
        self.store.update(cx, |store, cx| {
            store.select_site(base_url);
            cx.notify();
        });
    }

    /// Picks an endpoint and loads a request for it into the editor: its newest
    /// captured call, or a skeleton built from the structure when the capture no longer
    /// holds one (after a restart, or once the call scrolled out).
    fn pick_endpoint(&mut self, name: &str, cx: &mut Context<Self>) {
        self.store.update(cx, |store, cx| {
            store.select_endpoint(name);
            cx.notify();
        });
        let (example, skeleton) = {
            let store = self.store.read(cx);
            let endpoint = store.selected_endpoint();
            let example = endpoint
                .and_then(ShelfEndpoint::example_request_id)
                .and_then(|id| self.example(id));
            let skeleton = endpoint.zip(store.current_site()).map(|(endpoint, site)| {
                let command = &endpoint.command;
                (
                    editor_request(&endpoint.skeleton(&site.base_url)),
                    format!("{} {}", command.method, command.path),
                )
            });
            (example, skeleton)
        };
        self.skeleton = example.is_none() && skeleton.is_some();
        self.notice = None;
        self.editor_store.update(cx, |editor, cx| {
            match (example, skeleton) {
                (Some(request), _) => editor.load_from_traffic(&request.request_id, Some(&request)),
                (None, Some((request, label))) => editor.load_request(request, &label),
                (None, None) => editor.clear(),
            }
            cx.notify();
        });
        cx.notify();
    }

    /// Picks a saved request and loads it, values included, into the editor.
    fn pick_saved(&mut self, id: &str, cx: &mut Context<Self>) {
        self.store.update(cx, |store, cx| {
            store.select_saved(id);
            cx.notify();
        });
        let picked = self
            .store
            .read(cx)
            .selected_saved()
            .map(|saved| (editor_request(&saved.request), saved.name.clone()));
        let Some((request, label)) = picked else {
            return;
        };
        self.skeleton = false;
        self.notice = None;
        self.editor_store.update(cx, |editor, cx| {
            editor.load_request(request, &label);
            cx.notify();
        });
        cx.notify();
    }

    /// "Save request": keeps the request now in the editor, values included.
    fn save(&mut self, cx: &mut Context<Self>) {
        let editor = self.editor_store.read(cx);
        // Saved without its body it would be another request, and nothing would say so.
        if editor.missing_body().is_some() {
            let why = self.lang.t("repeater.bodyMissing").to_owned();
            self.notice = Some(Notice::NotSaved(why));
            cx.notify();
            return;
        }
        let Some(request) = editor.active().map(shelf_request) else {
            return;
        };
        let saved = self.store.update(cx, |store, cx| {
            cx.notify();
            store.save_request(request, now_ms())
        });
        self.notice = saved.err().map(Notice::NotSaved);
        cx.notify();
    }

    fn delete_saved(&mut self, base_url: &str, id: &str, cx: &mut Context<Self>) {
        let removed = self.store.update(cx, |store, cx| {
            cx.notify();
            store.remove_saved(base_url, id)
        });
        self.notice = removed.err().map(Notice::NotSaved);
        cx.notify();
    }

    /// Export the site, copy its CLI list command and reveal the bundle.
    fn export(&mut self, cx: &mut Context<Self>) {
        let Some(site) = self.store.read(cx).current_site().cloned() else {
            return;
        };
        let rever = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("rever"));
        let (generator, dir) = (self.host.generator(), self.host.exports_dir());
        let mut export = Export::of_site(&site, generator, now_ms(), &dir, &rever);
        if let Ok(traffic) = self.traffic.lock() {
            let rows = traffic.live_snapshot();
            export.note_released(released_count(
                rows.iter().map(|row| &**row),
                &site.base_url,
            ));
        }
        let bundle = export.api_json();
        self.notice = Some(match export.write() {
            Ok(()) => {
                cx.write_to_clipboard(ClipboardItem::new_string(export.files.list_command));
                self.host.reveal(&bundle);
                Notice::Exported {
                    endpoints: site.endpoints.len(),
                    dropped: site.dropped,
                }
            }
            Err(error) => Notice::NotExported(error.to_string()),
        });
        cx.notify();
    }

    /// A captured request as the editor takes it: the request alone, without the
    /// headers the transport writes itself.
    fn example(&self, request_id: &str) -> Option<StoredRequest> {
        let traffic = self.traffic.lock().ok()?;
        let row = traffic.get(request_id)?;
        let sent = |headers: &rever_core::traffic::Headers| {
            headers
                .iter()
                .filter(|(name, _)| self.host.sends_header(name))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect()
        };
        Some(StoredRequest {
            request_id: row.request_id.clone(),
            url: row.url.clone(),
            method: row.method.clone(),
            request_headers: row.request_headers.as_ref().map(sent),
            request_post_data: row.request_post_data.clone(),
            request_post_data_base64: row.request_post_data_base64,
            // The row says more of its body than this copy could.
            request_post_data_truncated: row.check_body_is_whole().is_err().then_some(true),
            // An answer of the fence says that a request without a body had none.
            status: row.status,
            let_go: row.let_go,
            ..StoredRequest::default()
        })
    }

    /// The right border of a column is dragged to `width` from the column's left edge.
    fn drag_column(&mut self, border: Border, width: f32, cx: &mut Context<Self>) {
        self.store.update(cx, |store, cx| {
            let (sites, endpoints) = store.columns().unwrap_or((SITES_W, ENDPOINTS_W));
            match border {
                Border::Sites => store.set_columns(width, endpoints),
                Border::Endpoints => store.set_columns(sites, width),
            }
            cx.notify();
        });
    }

    // ── rendering ───────────────────────────────────────────────────────────

    /// What the row that holds the column of `border` does while a border is dragged:
    /// the pointer is the new right edge of that column, and `rest` is the room the
    /// row keeps for what is right of it.
    fn column_drag(
        border: Border,
        rest: f32,
        cx: &Context<Self>,
    ) -> impl Fn(&DragMoveEvent<ColumnDrag>, &mut Window, &mut gpui::App) + 'static {
        cx.listener(move |this, event: &DragMoveEvent<ColumnDrag>, _, cx| {
            if event.drag(cx).0 != border {
                return;
            }
            // The strip is taken to be held by its middle.
            let x = f32::from(event.event.position.x - event.bounds.left()) + HANDLE_W / 2.0;
            let room = f32::from(event.bounds.size.width);
            this.drag_column(border, dragged_width(x, room, rest), cx);
        })
    }

    /// The strip at the right edge of a column: dragging it resizes the column. It is
    /// a child of the column, so it is where the column is drawn.
    fn resize_handle(border: Border, cx: &Context<Self>) -> Stateful<Div> {
        clickable(match border {
            Border::Sites => "client-resize-sites",
            Border::Endpoints => "client-resize-endpoints",
        })
        .absolute()
        .top_0()
        .bottom_0()
        // Over the column's own border line, so the strip ends where the column does.
        .right(px(-1.0))
        .w(px(HANDLE_W))
        .cursor_col_resize()
        .hover(|style| style.bg(gpui::rgba(0x4a8fff66)))
        .on_drag(ColumnDrag(border), |_, _, _, cx| cx.new(|_| gpui::Empty))
        // A press on the strip is not a click on the row under it.
        .on_click(cx.listener(|_, _: &ClickEvent, _, cx| cx.stop_propagation()))
    }

    /// A list column. Its width is the basis and not a fixed width: in a row that got
    /// narrower it gives way, down to its least width, before the editor does.
    fn column(width: f32, theme: &Theme) -> Div {
        div()
            .relative()
            .flex_none()
            .flex_shrink_1()
            .flex_basis(px(width))
            .min_w(px(MIN_COLUMN_W))
            .min_h_0()
            .h_full()
            .flex()
            .flex_col()
            .border_r_1()
            .border_color(theme.border)
    }

    /// A small heading over a group of rows.
    fn heading(text: impl Into<SharedString>, theme: &Theme) -> Div {
        div()
            .flex_none()
            .px(px(10.0))
            .pt(px(6.0))
            .pb(px(2.0))
            .text_size(px(10.0))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(theme.text_dim)
            .child(text.into())
    }

    fn note(selector: &'static str, text: impl Into<SharedString>, color: Rgba) -> Div {
        div()
            .debug_selector(move || selector.into())
            .flex_none()
            .px(px(10.0))
            .py(px(6.0))
            .text_size(px(11.0))
            .text_color(color)
            .child(text.into())
    }

    fn site_row(
        &self,
        site: &ShelfSite,
        selected: bool,
        theme: &Theme,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let hover = theme.chrome_hover;
        let base_url = site.base_url.clone();
        clickable(format!("client-site-{}", site.title))
            .px(px(10.0))
            .py(px(5.0))
            .flex()
            .items_center()
            .gap(px(6.0))
            .cursor_pointer()
            .when(selected, |row| row.bg(theme.surface_3))
            .hover(move |style| style.bg(hover))
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.pick_site(&base_url, cx)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .child(site.title.clone()),
            )
            .child(
                div()
                    .flex_none()
                    .text_size(px(11.0))
                    .text_color(theme.text_dim)
                    .child(site.endpoints.len().to_string()),
            )
    }

    fn saved_row(
        &self,
        site: &ShelfSite,
        saved: &SavedRequest,
        selected: bool,
        theme: &Theme,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let (hover, danger) = (theme.chrome_hover, theme.status_error);
        let (id, base_url) = (saved.id.clone(), site.base_url.clone());
        let delete_id = saved.id.clone();
        clickable(format!("client-saved-{}", saved.id))
            .px(px(10.0))
            .py(px(4.0))
            .flex()
            .items_start()
            .gap(px(6.0))
            .cursor_pointer()
            .when(selected, |row| row.bg(theme.surface_3))
            .hover(move |style| style.bg(hover))
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.pick_saved(&id, cx)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(11.0))
                            .child(saved.name.clone()),
                    )
                    .children(masked_credentials(&saved.request).into_iter().map(|line| {
                        div()
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(10.0))
                            .text_color(theme.text_dim)
                            .child(line)
                    })),
            )
            .child(
                clickable(format!("client-saved-delete-{}", saved.id))
                    .flex_none()
                    .px(px(4.0))
                    .rounded(px(4.0))
                    .text_color(theme.text_dim)
                    .hover(move |style| style.bg(hover).text_color(danger))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        // The row under the button must not load what is being deleted.
                        cx.stop_propagation();
                        this.delete_saved(&base_url, &delete_id, cx);
                    }))
                    .child("✕"),
            )
    }

    fn site_column(
        &self,
        sites: &[&ShelfSite],
        current: &ShelfSite,
        picked: Option<&SavedRequest>,
        widths: (f32, f32),
        theme: &Theme,
        cx: &Context<Self>,
    ) -> Div {
        Self::column(widths.0, theme)
            .child(
                clickable("client-sites")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .py(px(4.0))
                    .children(sites.iter().map(|site| {
                        self.site_row(site, site.base_url == current.base_url, theme, cx)
                    })),
            )
            .when(!current.saved.is_empty(), |column| {
                column.child(
                    clickable("client-saved")
                        .flex_none()
                        .max_h(px(SECTION_MAX_H))
                        .overflow_y_scroll()
                        .border_t_1()
                        .border_color(theme.border)
                        .pb(px(4.0))
                        .child(Self::heading(self.lang.t("client.saved"), theme))
                        .children(current.saved.iter().map(|saved| {
                            let selected = picked.is_some_and(|picked| picked.id == saved.id);
                            self.saved_row(current, saved, selected, theme, cx)
                        })),
                )
            })
    }

    fn endpoint_row(
        &self,
        endpoint: &ShelfEndpoint,
        selected: bool,
        theme: &Theme,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let hover = theme.chrome_hover;
        let command = &endpoint.command;
        let name = command.name.clone();
        let calls = self
            .lang
            .t(if endpoint.calls == 1 {
                "apimap.call"
            } else {
                "apimap.calls"
            })
            .replace("{n}", &endpoint.calls.to_string());
        clickable(format!("client-endpoint-{name}"))
            .px(px(10.0))
            .py(px(4.0))
            .flex()
            .items_center()
            .gap(px(8.0))
            .cursor_pointer()
            .when(selected, |row| row.bg(theme.surface_3))
            .hover(move |style| style.bg(hover))
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.pick_endpoint(&name, cx)))
            .child(
                div()
                    .w(px(METHOD_W))
                    .flex_none()
                    .font_family(MONO)
                    .text_size(px(11.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(method_color(&command.method, theme))
                    .child(command.kind.verb(&command.method).to_owned()),
            )
            .child(
                // Never cut: the list scrolls sideways for a path wider than the column.
                div()
                    .flex_grow_1()
                    .flex_shrink_0()
                    .whitespace_nowrap()
                    .font_family(MONO)
                    .text_size(px(11.0))
                    .child(command.path.clone()),
            )
            .when(!command.kind.is_call(), |row| {
                row.child(
                    div()
                        .flex_none()
                        .text_size(px(11.0))
                        .text_color(theme.text_dim)
                        .child(self.lang.t(command.kind.text_key())),
                )
            })
            .when(endpoint.last_status != 0, |row| {
                row.child(
                    div()
                        .flex_none()
                        .font_family(MONO)
                        .text_size(px(11.0))
                        .text_color(theme.http_status(Some(endpoint.last_status)))
                        .child(endpoint.last_status.to_string()),
                )
            })
            .child(
                div()
                    .flex_none()
                    .text_size(px(11.0))
                    .text_color(theme.text_dim)
                    .child(calls),
            )
    }

    /// The fields of the picked endpoint: where each goes, its name and its kind, then
    /// the top-level keys of the response.
    fn parameter_table(&self, command: &CliCommand, theme: &Theme) -> Stateful<Div> {
        let cell = |width: f32, text: SharedString, color: Rgba| {
            div()
                .w(px(width))
                .flex_none()
                .truncate()
                .text_color(color)
                .child(text)
        };
        clickable("client-parameters")
            .flex_none()
            .max_h(px(SECTION_MAX_H))
            .overflow_y_scroll()
            .border_t_1()
            .border_color(theme.border)
            .py(px(4.0))
            .font_family(MONO)
            .text_size(px(11.0))
            .children(
                parameter_rows(command)
                    .into_iter()
                    .map(|(place, name, kind, required)| {
                        let name: SharedString = name.to_owned().into();
                        let selector = format!("client-parameter-{name}");
                        div()
                            .debug_selector(move || selector)
                            .px(px(10.0))
                            .py(px(1.0))
                            .flex()
                            .gap(px(8.0))
                            .child(cell(44.0, self.lang.t(place).into(), theme.text_dim))
                            .child(div().flex_1().min_w_0().truncate().child(name))
                            .child(
                                // As wide as it is: a field can have several types.
                                div()
                                    .min_w(px(48.0))
                                    .flex_none()
                                    .text_color(theme.text_2)
                                    .child(kind),
                            )
                            .when(required, |row| {
                                row.child(
                                    div()
                                        .flex_none()
                                        .text_color(theme.status_warn)
                                        .child(self.lang.t("client.required")),
                                )
                            })
                    }),
            )
            .when(!command.response_pointers.is_empty(), |table| {
                let keys: Vec<&str> = command
                    .response_pointers
                    .iter()
                    .map(|pointer| pointer.trim_start_matches('/'))
                    .collect();
                table.child(
                    div()
                        .debug_selector(|| "client-response-keys".into())
                        .px(px(10.0))
                        .py(px(1.0))
                        .flex()
                        .gap(px(8.0))
                        .child(cell(44.0, self.lang.t("client.out").into(), theme.text_dim))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(theme.text_2)
                                .child(keys.join(" ")),
                        ),
                )
            })
    }

    fn save_bar(&self, can_save: bool, can_export: bool, theme: &Theme, cx: &Context<Self>) -> Div {
        let hover = theme.chrome_hover;
        let notice = match self.notice.as_ref() {
            Some(Notice::NotSaved(error)) => (
                self.lang.t("client.notSaved").replace("{error}", error),
                theme.status_error,
            ),
            Some(Notice::NotExported(error)) => (
                self.lang.t("client.notExported").replace("{error}", error),
                theme.status_error,
            ),
            Some(Notice::Exported { endpoints, dropped }) => {
                let mut said = self.lang.t("client.exported").to_owned();
                if *dropped > 0 {
                    said.push(' ');
                    said.push_str(self.lang.t("client.exportedDropped"));
                }
                let said = said
                    .replace("{n}", &endpoints.to_string())
                    .replace("{max}", &MAX_ENDPOINTS.to_string())
                    .replace("{dropped}", &dropped.to_string());
                (said, theme.text_dim)
            }
            None => (String::new(), theme.text_dim),
        };
        div()
            .flex_none()
            .px(px(10.0))
            .py(px(6.0))
            .border_t_1()
            .border_color(theme.border)
            .flex()
            // A column too narrow for both buttons puts Export under Save instead of
            // letting it run into the editor.
            .flex_wrap()
            .items_center()
            .gap(px(8.0))
            .child(
                clickable("client-save")
                    .flex_none()
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(px(4.0))
                    .bg(theme.surface_3)
                    .text_size(px(12.0))
                    .child(self.lang.t("client.save"))
                    .map(|button| {
                        if !can_save {
                            return button.opacity(0.42);
                        }
                        button
                            .cursor_pointer()
                            .hover(move |style| style.bg(hover))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.save(cx)))
                    }),
            )
            .child(
                // Takes the room between the buttons, so Export stays at the right end.
                div()
                    .flex_1()
                    .min_w_0()
                    .when(self.notice.is_some(), |line| {
                        line.child(
                            div()
                                .debug_selector(|| "client-notice".into())
                                .text_size(px(11.0))
                                .text_color(notice.1)
                                .child(notice.0),
                        )
                    }),
            )
            .child(
                clickable("client-export")
                    .flex_none()
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(px(4.0))
                    .bg(theme.surface_3)
                    .text_size(px(12.0))
                    .child(self.lang.t("client.export"))
                    .map(|button| {
                        if !can_export {
                            return button.opacity(0.42);
                        }
                        button
                            .cursor_pointer()
                            .hover(move |style| style.bg(hover))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.export(cx)))
                    }),
            )
    }

    fn endpoint_column(
        &self,
        site: &ShelfSite,
        picked: Option<&ShelfEndpoint>,
        can_save: bool,
        widths: (f32, f32),
        theme: &Theme,
        cx: &Context<Self>,
    ) -> Div {
        let count = self
            .lang
            .t(if site.endpoints.len() == 1 {
                "apimap.endpoint"
            } else {
                "apimap.endpoints"
            })
            .replace("{n}", &site.endpoints.len().to_string());
        let groups = site.grouped(self.search.read(cx).text());
        let unread = self.store.read(cx).unread();
        Self::column(widths.1, theme)
            .child(
                div()
                    .flex_none()
                    .px(px(10.0))
                    .py(px(6.0))
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(site.title.clone()),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_size(px(11.0))
                            .text_color(theme.text_dim)
                            .child(count),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .flex()
                    .px(px(10.0))
                    .pb(px(6.0))
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        // The field's own line is 20px; the box adds padding and a border.
                        // Its width is the row's: the input inside has none of its own,
                        // and a box left to its content showed one letter of the hint.
                        clickable("client-search")
                            .flex_1()
                            .min_w_0()
                            .h(px(23.0))
                            .px(px(8.0))
                            .flex()
                            .items_center()
                            .overflow_hidden()
                            .bg(theme.bg)
                            .border_1()
                            .border_color(theme.border_2)
                            .rounded(px(3.0))
                            .text_size(px(11.0))
                            .font_family(MONO)
                            .child(self.search.clone()),
                    ),
            )
            .when(!unread.is_empty(), |column| {
                let says = self.lang.t("kept.unread");
                let says = says.replace("{name}", &unread.join("”, “"));
                column.child(Self::note("client-unread", says, theme.text_dim))
            })
            .when(self.skeleton && picked.is_some(), |column| {
                column.child(Self::note(
                    "client-skeleton",
                    self.lang.t("client.skeleton"),
                    theme.text_dim,
                ))
            })
            .child(
                // Around the list and not in it: the bar stays put while the rows scroll.
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(
                        clickable("client-endpoints")
                            .flex_1()
                            .min_h_0()
                            // Both ways: down the list, and sideways for rows wider than the
                            // column. A row of items kept at the top, so the list inside is as
                            // tall and as wide as its rows and not as the column.
                            .overflow_scroll()
                            .track_scroll(&self.list_scroll.handle)
                            .flex()
                            .items_start()
                            .child(
                                div()
                                    .flex_none()
                                    .min_w_full()
                                    .pb(px(BAR))
                                    .when(groups.is_empty(), |list| {
                                        list.child(Self::note(
                                            "client-no-match",
                                            self.lang.t("client.noMatch"),
                                            theme.text_dim,
                                        ))
                                    })
                                    .children(groups.into_iter().map(|(tag, endpoints)| {
                                        div().child(Self::heading(tag.to_owned(), theme)).children(
                                            endpoints.into_iter().map(|endpoint| {
                                                let selected = picked.is_some_and(|picked| {
                                                    picked.command.name == endpoint.command.name
                                                });
                                                self.endpoint_row(endpoint, selected, theme, cx)
                                            }),
                                        )
                                    })),
                            ),
                    )
                    .child(self.list_scroll.x_bar(theme))
                    .child(self.list_scroll.y_bar(theme)),
            )
            .when_some(picked, |column, endpoint| {
                column.child(self.parameter_table(&endpoint.command, theme))
            })
            .child(self.save_bar(can_save, !site.endpoints.is_empty(), theme, cx))
    }
}

impl Render for ClientPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::resolve(self.theme_mode, window.appearance());
        let page = div()
            .size_full()
            .min_h_0()
            .relative()
            .bg(theme.bg)
            .text_color(theme.text)
            .font_family(SANS)
            .text_size(px(12.0));
        let store = self.store.read(cx);
        let widths = store.columns().unwrap_or((SITES_W, ENDPOINTS_W));
        let sites = store.sites();
        let Some(current) = store.current_site() else {
            return page.child(Self::note(
                "client-empty",
                self.lang.t("client.empty"),
                theme.text_dim,
            ));
        };
        let can_save = self.editor_store.read(cx).active().is_some();
        let columns = div()
            .h_full()
            .w_full()
            .min_w(px(MIN_PAGE_W))
            .flex()
            .on_drag_move(Self::column_drag(
                Border::Sites,
                MIN_COLUMN_W + MIN_EDITOR_W,
                cx,
            ))
            .child(
                self.site_column(&sites, current, store.selected_saved(), widths, &theme, cx)
                    .debug_selector(|| "client-column-sites".into())
                    .child(Self::resize_handle(Border::Sites, cx)),
            )
            .child(
                // The endpoints and the editor share what the sites leave, so the
                // endpoint border is measured inside this row.
                div()
                    .flex_1()
                    .min_w(px(MIN_COLUMN_W + MIN_EDITOR_W))
                    .min_h_0()
                    .flex()
                    .on_drag_move(Self::column_drag(Border::Endpoints, MIN_EDITOR_W, cx))
                    .child(
                        self.endpoint_column(
                            current,
                            store.selected_endpoint(),
                            can_save,
                            widths,
                            &theme,
                            cx,
                        )
                        .debug_selector(|| "client-column-endpoints".into())
                        .child(Self::resize_handle(Border::Endpoints, cx)),
                    )
                    .child(
                        div()
                            .debug_selector(|| "client-editor".into())
                            .flex_1()
                            .min_w(px(MIN_EDITOR_W))
                            .min_h_0()
                            // A flex box and not a plain one: in a plain box that grows
                            // with its row the URL text was drawn at the least width of
                            // its field and the rest of the field stayed blank.
                            .flex()
                            .child(self.editor.clone()),
                    ),
            );
        // A window too narrow for the columns at their least widths scrolls them
        // sideways. Only a sideways move of the wheel does: a move down is for the
        // lists inside.
        let mut scroll = clickable("client-page")
            .size_full()
            .overflow_x_scroll()
            .track_scroll(&self.page_scroll.handle);
        scroll.style().restrict_scroll_to_axis = Some(true);
        page.child(scroll.child(columns))
            .child(self.page_scroll.x_bar(&theme))
    }
}

#[cfg(test)]
mod tests {
    use gpui::{Modifiers, TestAppContext, VisualTestContext};
    use rever_api_export::bundle::ApiBundle;
    use rever_core::traffic::RequestPatch;
    use rever_ui_repeater::{RepeaterResponse, Source};

    use super::*;
    use crate::shelf_files::ShelfFiles;
    use crate::store::tests::{answered, capture};

    /// The transport: records what was sent and answers 200. An export goes to
    /// `exports_dir`, which a test sets to a folder of its own, and every folder it is
    /// asked to show is remembered instead: no test opens Finder.
    #[derive(Default)]
    struct FakeHost {
        sent: Mutex<Vec<RepeaterRequestSpec>>,
        exports_dir: PathBuf,
        revealed: Mutex<Vec<PathBuf>>,
    }

    impl RepeaterSender for FakeHost {
        fn send_raw(
            &self,
            spec: RepeaterRequestSpec,
            _: Option<&Source>,
        ) -> Result<RepeaterResponse, String> {
            self.sent.lock().unwrap().push(spec);
            Ok(RepeaterResponse {
                status: 200,
                body: "{\"ok\":true}".into(),
                ..RepeaterResponse::default()
            })
        }

        fn sends_header(&self, name: &str) -> bool {
            !name.eq_ignore_ascii_case("host")
        }
    }

    impl ClientHost for FakeHost {
        fn exports_dir(&self) -> PathBuf {
            self.exports_dir.clone()
        }

        fn reveal(&self, path: &Path) {
            self.revealed.lock().unwrap().push(path.to_owned());
        }
    }

    struct Stage<'a> {
        panel: Entity<ClientPanel>,
        store: Entity<ClientStore>,
        editor_store: Entity<RepeaterStore>,
        traffic: Arc<Mutex<TrafficStore>>,
        host: Arc<FakeHost>,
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

        /// Presses on the element, moves the pointer `dx` to the right and lets go.
        fn drag(&mut self, selector: &'static str, dx: f32) {
            let from = self
                .cx
                .debug_bounds(selector)
                .unwrap_or_else(|| panic!("{selector} is not on screen"))
                .center();
            let (left, none) = (gpui::MouseButton::Left, Modifiers::default());
            self.cx.simulate_mouse_down(from, left, none);
            // The first move starts the drag; the next ones are the drag.
            for step in [dx / 2.0, dx] {
                let to = gpui::point(from.x + px(step), from.y);
                self.cx.simulate_mouse_move(to, left, none);
                self.cx.run_until_parked();
            }
            let to = gpui::point(from.x + px(dx), from.y);
            self.cx.simulate_mouse_up(to, left, none);
            self.cx.run_until_parked();
        }

        fn columns(&mut self) -> Option<(f32, f32)> {
            self.store.read_with(self.cx, |store, _| store.columns())
        }

        /// The width the element is drawn at.
        fn width(&mut self, selector: &'static str) -> f32 {
            let bounds = self
                .cx
                .debug_bounds(selector)
                .unwrap_or_else(|| panic!("{selector} is not on screen"));
            f32::from(bounds.size.width)
        }

        fn refresh(&mut self, page_url: &str) {
            self.panel
                .update(self.cx, |panel, cx| panel.refresh(page_url, cx));
            self.cx.run_until_parked();
        }

        fn active(&mut self) -> Option<RepeaterRequestSpec> {
            self.editor_store
                .read_with(self.cx, |store, _| store.active().cloned())
        }

        fn clear_editor(&mut self) {
            self.editor_store.update(self.cx, |store, cx| {
                store.clear();
                cx.notify();
            });
            self.cx.run_until_parked();
        }

        fn source_label(&mut self) -> Option<String> {
            self.editor_store
                .read_with(self.cx, |store, _| store.source_label().map(str::to_owned))
        }

        /// What is on the clipboard.
        fn clipboard(&mut self) -> Option<String> {
            self.cx.read_from_clipboard().and_then(|item| item.text())
        }

        /// The folders the panel asked the file manager to show.
        fn revealed(&self) -> Vec<PathBuf> {
            self.host.revealed.lock().unwrap().clone()
        }

        fn notice(&mut self) -> Option<Notice> {
            self.panel
                .read_with(self.cx, |panel, _| panel.notice.clone())
        }

        /// The one folder exported for the site that the folder is named after.
        /// The name has the site as the bundle spells it, with dashes for the rest.
        fn exported(&self, site: &str) -> PathBuf {
            let prefix = format!("rever-api-{site}-");
            let mut folders: Vec<PathBuf> = std::fs::read_dir(&self.host.exports_dir)
                .expect("the export folder is there")
                .map(|entry| entry.expect("an entry").path())
                .filter(|path| {
                    path.file_name()
                        .is_some_and(|name| name.to_string_lossy().starts_with(&prefix))
                })
                .collect();
            folders.sort();
            assert_eq!(folders.len(), 1, "one folder for {site}");
            folders[0].clone()
        }

        /// The saved requests of the site in view, as (id, name).
        fn saved(&mut self) -> Vec<(String, String)> {
            self.store.read_with(self.cx, |store, _| {
                let saved = store.current_site().map(|site| site.saved.as_slice());
                saved
                    .unwrap_or_default()
                    .iter()
                    .map(|saved| (saved.id.clone(), saved.name.clone()))
                    .collect()
            })
        }

        fn saved_names(&mut self) -> Vec<String> {
            self.saved().into_iter().map(|(_, name)| name).collect()
        }
    }

    fn users_call() -> RequestPatch {
        RequestPatch {
            request_headers: Some(
                [
                    ("Host", "api.test"),
                    ("Cookie", "sid=abcdefghijklmnop"),
                    ("Origin", "https://app.test"),
                ]
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            ),
            request_post_data: Some("{\"name\":\"kim\",\"admin\":false}".to_owned()),
            response_body: Some("{\"id\":7,\"name\":\"kim\"}".to_owned()),
            ..answered("1", "POST", "https://api.test/users?notify=true", "XHR")
        }
    }

    fn orders_call() -> RequestPatch {
        answered("2", "GET", "https://api.test/orders", "XHR")
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rever-ui-client-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn open_with(
        cx: &mut TestAppContext,
        patches: Vec<RequestPatch>,
        files: Option<ShelfFiles>,
        host: Arc<FakeHost>,
    ) -> Stage<'_> {
        cx.update(rever_ui_kit::text_input::bind_keys);
        let traffic = Arc::new(capture(patches));
        let store = cx.new(|_| ClientStore::new(files));
        let editor_store = cx.new(|_| RepeaterStore::new());
        let (panel, cx) = cx.add_window_view({
            let (store, editor_store) = (store.clone(), editor_store.clone());
            let (traffic, host) = (traffic.clone(), host.clone());
            move |_, cx| {
                ClientPanel::new(
                    store,
                    editor_store,
                    traffic,
                    host,
                    Lang::En,
                    ThemeMode::Light,
                    cx,
                )
            }
        });
        let mut stage = Stage {
            panel,
            store,
            editor_store,
            traffic,
            host,
            cx,
        };
        stage.refresh("https://app.test/");
        stage
    }

    fn open(cx: &mut TestAppContext, patches: Vec<RequestPatch>) -> Stage<'_> {
        open_with(cx, patches, None, Arc::default())
    }

    #[gpui::test]
    fn an_endpoint_that_cannot_be_read_is_named_with_the_others(cx: &mut TestAppContext) {
        let dir = temp_dir("unread");
        std::fs::create_dir_all(&dir).unwrap();
        let mut shelf = rever_cli_spec::shelf::Shelf::default();
        let call = rever_cli_spec::cli_spec::CapturedCall {
            request_id: "1".to_owned(),
            method: "GET".to_owned(),
            url: "https://api.test/users".to_owned(),
            status: Some(200),
            ..Default::default()
        };
        shelf.ingest(&[call], 1_000);
        let mut site = serde_json::to_value(&shelf.sites()[0]).unwrap();
        let newer = serde_json::json!({ "command": { "name": "stream-all" } });
        site["endpoints"].as_array_mut().unwrap().push(newer);
        std::fs::write(dir.join("https_api.test.json"), site.to_string()).unwrap();
        let files = Some(ShelfFiles::new(&dir));
        let mut stage = open_with(cx, vec![], files, Arc::default());
        assert!(stage.shown("client-unread"));
        let names = stage.store.read_with(stage.cx, |store, _| store.unread());
        assert_eq!(names, ["stream-all"]);
    }

    /// The panel over `patches`, exporting into `dir`.
    fn open_exporting(
        cx: &mut TestAppContext,
        patches: Vec<RequestPatch>,
        dir: impl Into<PathBuf>,
    ) -> Stage<'_> {
        let host = FakeHost {
            exports_dir: dir.into(),
            ..FakeHost::default()
        };
        open_with(cx, patches, None, Arc::new(host))
    }

    #[gpui::test]
    fn empty_shelf_shows_only_the_hint(cx: &mut TestAppContext) {
        let mut stage = open(cx, Vec::new());
        assert!(stage.shown("client-empty"));
        assert!(!stage.shown("client-sites"));
    }

    #[gpui::test]
    fn captured_api_calls_are_listed_by_site_and_endpoint(cx: &mut TestAppContext) {
        let mut stage = open(
            cx,
            vec![
                users_call(),
                answered("2", "GET", "https://api.test/users/7", "XHR"),
                answered("3", "GET", "https://other.test/ping", "XHR"),
            ],
        );
        assert!(stage.shown("client-site-api.test"));
        assert!(stage.shown("client-site-other.test"));
        // The first site of the list is in view without a pick.
        assert!(stage.shown("client-endpoint-post-users"));
        assert!(stage.shown("client-endpoint-get-users-id0"));
        assert!(!stage.shown("client-endpoint-get-ping"));
        // No request is saved yet, so the saved list is not drawn.
        assert!(!stage.shown("client-saved"));
    }

    #[gpui::test]
    fn picking_a_site_lists_its_endpoints(cx: &mut TestAppContext) {
        let mut stage = open(
            cx,
            vec![
                users_call(),
                answered("3", "GET", "https://other.test/ping", "XHR"),
            ],
        );
        assert!(!stage.shown("client-endpoint-get-ping"));
        stage.click("client-site-other.test");
        assert!(stage.shown("client-endpoint-get-ping"));
        // gpui keeps the bounds of earlier frames, so "no longer shown" is read off the
        // store: the site in view is the picked one.
        let in_view = stage.store.read_with(stage.cx, |store, _| {
            store.current_site().unwrap().title.clone()
        });
        assert_eq!(in_view, "other.test");
    }

    #[gpui::test]
    fn picking_an_endpoint_loads_its_captured_request_into_the_editor(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        assert_eq!(stage.active(), None);
        stage.click("client-endpoint-post-users");
        let active = stage.active().expect("the example is loaded");
        // `Host` is the transport's to write, so the editor does not list it.
        assert_eq!(
            (
                active.method.as_str(),
                active.url.as_str(),
                active.headers.entries(),
                active.body.as_deref(),
            ),
            (
                "POST",
                "https://api.test/users?notify=true",
                &[
                    ("Cookie".to_owned(), "sid=abcdefghijklmnop".to_owned()),
                    ("Origin".to_owned(), "https://app.test".to_owned()),
                ][..],
                Some("{\"name\":\"kim\",\"admin\":false}"),
            )
        );
        assert!(!stage.shown("client-skeleton"));
        assert!(stage.shown("repeater-send"));
    }

    #[gpui::test]
    fn picked_endpoint_lists_its_fields_and_response_keys(cx: &mut TestAppContext) {
        let mut stage = open(
            cx,
            vec![
                users_call(),
                answered("2", "GET", "https://api.test/users/7", "XHR"),
            ],
        );
        assert!(!stage.shown("client-parameters"));
        stage.click("client-endpoint-post-users");
        for selector in [
            "client-parameter-notify",
            "client-parameter-name",
            "client-parameter-admin",
            "client-response-keys",
        ] {
            assert!(stage.shown(selector), "{selector}");
        }
        assert!(!stage.shown("client-parameter-id0"));
        stage.click("client-endpoint-get-users-id0");
        assert!(stage.shown("client-parameter-id0"));
    }

    #[test]
    fn parameter_rows_name_place_kind_and_required_path_fields() {
        let mut shelf = rever_cli_spec::shelf::Shelf::default();
        shelf.ingest(
            &[rever_cli_spec::cli_spec::CapturedCall {
                request_id: "1".to_owned(),
                method: "PUT".to_owned(),
                url: "https://a.test/users/7?page=2".to_owned(),
                status: Some(200),
                request_post_data: Some("{\"name\":\"kim\",\"admin\":false}".to_owned()),
                ..Default::default()
            }],
            1_000,
        );
        let rows = parameter_rows(&shelf.sites()[0].endpoints[0].command);
        assert_eq!(
            rows,
            [
                ("client.in.path", "id0", "string".to_owned(), true),
                ("client.in.query", "page", "int".to_owned(), false),
                ("client.in.body", "name", "string".to_owned(), false),
                ("client.in.body", "admin", "bool".to_owned(), false),
            ]
        );
    }

    /// The capture kept a part of the body. Neither Send nor Save takes it for the request.
    #[gpui::test]
    fn a_call_whose_body_was_cut_is_not_sent_and_not_saved_without_one(cx: &mut TestAppContext) {
        let mut cut = users_call();
        cut.request_post_data = Some(r#"{"name":"Mi"#.to_owned());
        cut.request_post_data_truncated = Some(true);
        let mut stage = open(cx, vec![cut]);
        stage.click("client-endpoint-post-users");
        assert!(stage.shown("repeater-body-cut"));
        stage.click("repeater-send");
        stage.click("client-save");
        assert!(stage.host.sent.lock().unwrap().is_empty());
        assert!(stage.shown("repeater-error") && stage.shown("client-notice"));
        let saved = |stage: &mut Stage<'_>| {
            let count = |store: &ClientStore, _: &gpui::App| store.sites()[0].saved.len();
            stage.store.read_with(stage.cx, count)
        };
        assert_eq!(saved(&mut stage), 0);

        stage.editor_store.update(stage.cx, |store, cx| {
            let mut request = store.active().cloned().unwrap();
            request.body = Some(r#"{"name":"Mina"}"#.to_owned());
            store.set_active(request);
            cx.notify();
        });
        stage.cx.run_until_parked();
        stage.click("repeater-send");
        stage.click("client-save");
        assert_eq!(stage.host.sent.lock().unwrap().len(), 1);
        assert_eq!(saved(&mut stage), 1);
    }

    #[gpui::test]
    fn send_hands_the_edited_request_to_the_host_transport(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        stage.click("client-endpoint-post-users");
        stage.editor_store.update(stage.cx, |store, cx| {
            let mut request = store.active().cloned().unwrap();
            request.url = "https://api.test/users?dry=1".to_owned();
            store.set_active(request);
            cx.notify();
        });
        stage.cx.run_until_parked();
        stage.click("repeater-send");
        let sent = stage.host.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            (sent[0].url.as_str(), sent[0].headers.get("Cookie")),
            ("https://api.test/users?dry=1", Some("sid=abcdefghijklmnop"))
        );
        assert!(stage.shown("repeater-status"));
    }

    #[gpui::test]
    fn endpoint_whose_call_left_the_capture_loads_a_skeleton(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        stage.traffic.lock().unwrap().clear();
        stage.click("client-endpoint-post-users");
        assert!(stage.shown("client-skeleton"));
        let active = stage.active().expect("a skeleton is loaded");
        assert_eq!(
            (
                active.method.as_str(),
                active.url.as_str(),
                active.headers.get("Content-Type"),
                active.body.as_deref(),
            ),
            (
                "POST",
                "https://api.test/users?notify=",
                Some("application/json"),
                Some("{\"name\":\"\",\"admin\":false}"),
            )
        );
        assert_eq!(stage.source_label().as_deref(), Some("POST /users"));
    }

    #[gpui::test]
    fn typing_in_the_search_field_filters_the_endpoints(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call(), orders_call()]);
        let tags = |stage: &mut Stage<'_>| -> Vec<String> {
            stage.panel.read_with(stage.cx, |panel, cx| {
                let store = panel.store.read(cx);
                let site = store.current_site().unwrap();
                site.grouped(panel.search.read(cx).text())
                    .into_iter()
                    .map(|(tag, _)| tag.to_owned())
                    .collect()
            })
        };
        assert_eq!(tags(&mut stage), ["users", "orders"]);
        stage.click("client-search");
        stage.cx.simulate_input("ORDERS");
        stage.cx.run_until_parked();
        assert_eq!(tags(&mut stage), ["orders"]);
        assert!(!stage.shown("client-no-match"));
        stage.cx.simulate_input("zzz");
        stage.cx.run_until_parked();
        assert!(stage.shown("client-no-match"));
    }

    #[gpui::test]
    fn save_keeps_the_editor_request_and_its_row_loads_it_back(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call(), orders_call()]);
        // Nothing is in the editor: Save does nothing.
        stage.click("client-save");
        assert!(stage.saved().is_empty());

        stage.click("client-endpoint-post-users");
        stage.click("client-save");
        assert_eq!(stage.saved_names(), ["POST /users"]);
        assert!(stage.shown("client-saved"));

        // Another endpoint replaces the editor's request; the saved row brings it back.
        stage.click("client-endpoint-get-orders");
        assert_eq!(stage.active().unwrap().method, "GET");
        let row: &'static str = format!("client-saved-{}", stage.saved()[0].0).leak();
        // The row's left part, clear of the delete button.
        let bounds = stage.cx.debug_bounds(row).expect("the saved row");
        let name = gpui::point(bounds.left() + px(20.0), bounds.top() + px(8.0));
        stage.cx.simulate_click(name, Modifiers::default());
        stage.cx.run_until_parked();
        let active = stage.active().unwrap();
        assert_eq!(
            (
                active.url.as_str(),
                active.headers.get("Cookie"),
                active.body.as_deref(),
            ),
            (
                "https://api.test/users?notify=true",
                Some("sid=abcdefghijklmnop"),
                Some("{\"name\":\"kim\",\"admin\":false}"),
            )
        );
        assert_eq!(stage.source_label().as_deref(), Some("POST /users"));
    }

    #[gpui::test]
    fn delete_button_removes_the_saved_request_without_loading_it(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        stage.click("client-endpoint-post-users");
        stage.click("client-save");
        let delete: &'static str = format!("client-saved-delete-{}", stage.saved()[0].0).leak();
        stage.clear_editor();
        stage.click(delete);
        assert!(stage.saved().is_empty());
        // The click did not reach the row under the button.
        assert_eq!(stage.active(), None);
    }

    #[test]
    fn saved_list_masks_credential_headers_and_shows_no_other_header() {
        let request = ShelfRequest {
            url: "https://api.test/users".to_owned(),
            method: "GET".to_owned(),
            headers: [
                ("Accept", "application/json"),
                ("Cookie", "sid=abcdefghijklmnop"),
                ("Authorization", "Bearer abc"),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect(),
            body: None,
            body_base64: false,
        };
        assert_eq!(
            masked_credentials(&request),
            ["Cookie: sid=…mnop (20 chars)", "Authorization: ****"]
        );
    }

    #[gpui::test]
    fn failed_save_says_why_and_lists_nothing(cx: &mut TestAppContext) {
        let dir = std::env::temp_dir().join(format!(
            "rever-ui-client-test-{}-panel-save-fails",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A newer app wrote the site's file, so nothing is written over it.
        std::fs::write(dir.join("https_api.test.json"), r#"{"version":99}"#).unwrap();
        let mut stage = open_with(
            cx,
            vec![users_call()],
            Some(ShelfFiles::new(&dir)),
            Arc::default(),
        );
        stage.click("client-endpoint-post-users");
        assert!(!stage.shown("client-notice"));
        stage.click("client-save");
        assert!(stage.shown("client-notice"));
        assert!(stage.saved().is_empty());
    }

    /// The files of `folder`, sorted by name.
    fn exported_files(folder: &Path) -> Vec<(String, String)> {
        let mut files: Vec<(String, String)> = std::fs::read_dir(folder)
            .expect("the folder is there")
            .map(|entry| {
                let path = entry.expect("an entry").path();
                let text = std::fs::read_to_string(&path).expect("the file is there");
                (
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                    text,
                )
            })
            .collect();
        files.sort();
        files
    }

    fn command_names(bundle: &ApiBundle) -> Vec<&str> {
        bundle
            .endpoints
            .iter()
            .map(|endpoint| endpoint.command.name.as_str())
            .collect()
    }

    #[gpui::test]
    fn export_writes_the_bundle_folder_of_the_site_in_view(cx: &mut TestAppContext) {
        let mut stage = open_exporting(
            cx,
            vec![
                users_call(),
                orders_call(),
                answered("3", "GET", "https://other.test/ping", "XHR"),
            ],
            temp_dir("export"),
        );
        stage.click("client-export");
        let folder = stage.exported("api-test");
        let names: Vec<String> = exported_files(&folder)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            ["README.md", "api.curl.sh", "api.json", "openapi.json"]
        );
        let bundle = ApiBundle::load(&folder.join("api.json")).expect("the bundle reads back");
        assert_eq!(command_names(&bundle), ["post-users", "get-orders"]);
    }

    #[gpui::test]
    fn export_follows_the_site_picked_in_the_list(cx: &mut TestAppContext) {
        let mut stage = open_exporting(
            cx,
            vec![
                users_call(),
                answered("3", "GET", "https://other.test/ping", "XHR"),
            ],
            temp_dir("export-picked"),
        );
        stage.click("client-site-other.test");
        stage.click("client-export");
        let bundle = ApiBundle::load(&stage.exported("other-test").join("api.json"))
            .expect("the bundle reads back");
        assert_eq!(command_names(&bundle), ["get-ping"]);
    }

    #[gpui::test]
    fn export_leaves_the_sign_in_and_the_values_of_the_capture_out(cx: &mut TestAppContext) {
        let mut stage = open_exporting(cx, vec![users_call()], temp_dir("export-plain"));
        // A saved request keeps its values. The export must not carry them either.
        stage.click("client-endpoint-post-users");
        stage.click("client-save");
        stage.click("client-export");
        let files = exported_files(&stage.exported("api-test"));
        assert!(
            files
                .iter()
                .all(|(_, text)| !text.contains("abcdefghijklmnop") && !text.contains("kim")),
            "{files:?}"
        );
    }

    #[gpui::test]
    fn export_copies_the_list_command_and_shows_the_folder(cx: &mut TestAppContext) {
        let mut stage = open_exporting(cx, vec![users_call()], temp_dir("export-clipboard"));
        stage.click("client-export");
        let bundle = stage.exported("api-test").join("api.json");
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            stage.clipboard(),
            Some(format!(
                "'{}' api list '{}'",
                exe.display(),
                bundle.display()
            ))
        );
        assert_eq!(stage.revealed(), vec![bundle]);
    }

    #[gpui::test]
    fn export_reports_how_many_endpoints_it_wrote(cx: &mut TestAppContext) {
        let mut stage = open_exporting(
            cx,
            vec![users_call(), orders_call()],
            temp_dir("export-count"),
        );
        assert_eq!(stage.notice(), None);
        stage.click("client-export");
        assert_eq!(
            stage.notice(),
            Some(Notice::Exported {
                endpoints: 2,
                dropped: 0
            })
        );
    }

    #[gpui::test]
    fn export_says_that_the_shelf_dropped_an_endpoint(cx: &mut TestAppContext) {
        let calls = (0..=MAX_ENDPOINTS)
            .map(|n| {
                let url = format!("https://api.test/row{n}");
                answered(&n.to_string(), "GET", &url, "XHR")
            })
            .collect();
        let mut stage = open_exporting(cx, calls, temp_dir("export-dropped"));
        stage.click("client-export");
        assert_eq!(
            stage.notice(),
            Some(Notice::Exported {
                endpoints: MAX_ENDPOINTS,
                dropped: 1
            })
        );
    }

    #[gpui::test]
    #[cfg_attr(windows, ignore = "Windows names another reason")]
    fn export_that_cannot_be_written_says_why_and_shows_nothing(cx: &mut TestAppContext) {
        let dir = temp_dir("export-fails");
        std::fs::create_dir_all(&dir).unwrap();
        // A file where the parent of the export folder should be.
        std::fs::write(dir.join("file"), "not a folder").unwrap();
        let mut stage = open_exporting(cx, vec![users_call()], dir.join("file"));
        assert!(!stage.shown("client-notice"));
        stage.click("client-export");
        // The line names the folder it could not make and why.
        let said_why = match stage.notice().as_ref() {
            Some(Notice::NotExported(message)) => {
                message.starts_with(&format!("{}/", dir.join("file").display()))
                    && message.contains("rever-api-api-test-")
                    && message.ends_with(": Not a directory (os error 20)")
            }
            _ => false,
        };
        assert_eq!(
            (
                stage.shown("client-notice"),
                said_why,
                stage.clipboard(),
                stage.revealed().len(),
            ),
            (true, true, None, 0),
            "{:?}",
            stage.notice()
        );
    }

    #[gpui::test]
    fn a_site_without_endpoints_has_nothing_to_export(cx: &mut TestAppContext) {
        let dir = temp_dir("export-empty");
        let mut stage = open_exporting(cx, vec![users_call()], dir.clone());
        // A saved request makes a site with no endpoint and brings it into view.
        stage.store.update(stage.cx, |store, cx| {
            store
                .save_request(
                    ShelfRequest {
                        url: "https://bare.test/x".to_owned(),
                        method: "GET".to_owned(),
                        headers: Default::default(),
                        body: None,
                        body_base64: false,
                    },
                    6_000,
                )
                .expect("saves");
            cx.notify();
        });
        stage.cx.run_until_parked();
        stage.click("client-export");
        assert_eq!(
            (
                dir.exists(),
                stage.notice(),
                stage.clipboard(),
                stage.revealed().len(),
            ),
            (false, None, None, 0)
        );
    }

    #[gpui::test]
    fn export_button_stays_whole_in_a_narrow_endpoint_column(cx: &mut TestAppContext) {
        let mut stage = open_exporting(cx, vec![users_call()], temp_dir("export-narrow"));
        let wide = stage.width("client-export");
        stage.store.update(stage.cx, |store, cx| {
            store.set_columns(SITES_W, MIN_COLUMN_W);
            cx.notify();
        });
        stage.cx.run_until_parked();
        let column = stage.cx.debug_bounds("client-column-endpoints").unwrap();
        let button = stage.cx.debug_bounds("client-export").unwrap();
        assert!(
            f32::from(button.size.width) == wide && button.right() <= column.right(),
            "button {button:?} in column {column:?}"
        );
    }

    #[test]
    fn dragged_border_moves_its_column_and_keeps_room_for_the_rest() {
        assert_eq!(dragged_width(260.0, 1200.0, 520.0), 260.0);
        // A column does not close.
        assert_eq!(dragged_width(10.0, 1200.0, 520.0), MIN_COLUMN_W);
        // What is right of it keeps its room.
        assert_eq!(dragged_width(1190.0, 1200.0, 520.0), 680.0);
        // A row with no room to give still leaves the column its least width.
        assert_eq!(dragged_width(300.0, 500.0, 520.0), MIN_COLUMN_W);
    }

    #[gpui::test]
    fn dragging_a_column_border_resizes_that_column(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        assert_eq!(stage.columns(), None);
        stage.drag("client-resize-sites", 60.0);
        assert_eq!(stage.columns(), Some((SITES_W + 60.0, ENDPOINTS_W)));
        stage.drag("client-resize-endpoints", -80.0);
        assert_eq!(stage.columns(), Some((SITES_W + 60.0, ENDPOINTS_W - 80.0)));
    }

    #[gpui::test]
    fn url_text_is_as_wide_as_its_box_at_every_editor_width(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        stage.cx.simulate_resize(gpui::size(px(1020.0), px(700.0)));
        stage.cx.run_until_parked();
        stage.click("client-endpoint-post-users");
        for endpoints in [ENDPOINTS_W, MIN_COLUMN_W, ENDPOINTS_W] {
            stage.store.update(stage.cx, |store, cx| {
                store.set_columns(SITES_W, endpoints);
                cx.notify();
            });
            stage.cx.run_until_parked();
            let field = stage.cx.debug_bounds("repeater-url").unwrap();
            let text = stage.cx.debug_bounds("repeater-url-text").unwrap();
            // The box has 8px of padding and a 1px border on each side.
            assert_eq!(
                text.size.width,
                field.size.width - px(18.0),
                "endpoint column {endpoints}"
            );
        }
    }

    #[gpui::test]
    fn columns_are_drawn_at_their_dragged_widths(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        stage.drag("client-resize-sites", 60.0);
        stage.drag("client-resize-endpoints", -80.0);
        assert_eq!(stage.width("client-column-sites"), SITES_W + 60.0);
        assert_eq!(stage.width("client-column-endpoints"), ENDPOINTS_W - 80.0);
        assert!(stage.width("client-editor") >= MIN_EDITOR_W);
    }

    #[gpui::test]
    fn narrow_window_keeps_the_editor_and_the_columns_at_their_least_width(
        cx: &mut TestAppContext,
    ) {
        let mut stage = open(cx, vec![users_call()]);
        // Widths dragged in a wide window, then the window gets narrow.
        stage.store.update(stage.cx, |store, cx| {
            store.set_columns(500.0, 600.0);
            cx.notify();
        });
        stage.cx.simulate_resize(gpui::size(px(900.0), px(600.0)));
        stage.cx.run_until_parked();
        let sites = stage.width("client-column-sites");
        let endpoints = stage.width("client-column-endpoints");
        let editor = stage.width("client-editor");
        assert!(sites >= MIN_COLUMN_W, "sites {sites}");
        assert!(endpoints >= MIN_COLUMN_W, "endpoints {endpoints}");
        assert!(editor >= MIN_EDITOR_W, "editor {editor}");
        assert!(
            sites + endpoints + editor <= 900.5,
            "row {sites} {endpoints} {editor}"
        );
    }

    #[gpui::test]
    fn border_dragged_in_a_narrow_window_follows_the_pointer(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        stage.store.update(stage.cx, |store, cx| {
            store.set_columns(500.0, 600.0);
            cx.notify();
        });
        stage.cx.simulate_resize(gpui::size(px(900.0), px(600.0)));
        stage.cx.run_until_parked();
        // The columns are drawn narrower than they are stored: a border moves by what
        // the pointer moved and not by the stored widths.
        let sites = stage.width("client-column-sites");
        stage.drag("client-resize-sites", -100.0);
        assert_eq!(stage.width("client-column-sites"), sites - 100.0);
        let endpoints = stage.width("client-column-endpoints");
        stage.drag("client-resize-endpoints", -20.0);
        assert_eq!(stage.width("client-column-endpoints"), endpoints - 20.0);
        assert!(stage.width("client-editor") >= MIN_EDITOR_W);
    }

    #[gpui::test]
    fn request_border_dragged_inside_the_page_keeps_both_panes_open(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        stage.click("client-endpoint-post-users");
        stage.drag("repeater-resize", -90.0);
        let request = stage.width("repeater-request");
        let response = stage.width("repeater-response");
        assert!(
            request >= rever_ui_repeater::MIN_PANEL_WIDTH / 2.0,
            "request {request}"
        );
        assert!(
            response >= rever_ui_repeater::MIN_PANEL_WIDTH / 2.0,
            "response {response}"
        );
        assert!(
            (request + response - stage.width("client-editor")).abs() < 0.5,
            "{request} and {response}"
        );
    }

    #[gpui::test]
    fn endpoint_rows_wider_than_the_column_scroll_sideways(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call(), orders_call()]);
        // In a wide column a row fills the list, so the status stays at the right edge.
        let list = stage.width("client-endpoints");
        assert_eq!(stage.width("client-endpoint-post-users"), list);
        stage.store.update(stage.cx, |store, cx| {
            store.set_columns(SITES_W, MIN_COLUMN_W);
            cx.notify();
        });
        stage.cx.run_until_parked();
        // In a narrow one it is laid out whole, wider than the list, and every row is
        // as wide as the widest.
        let list = stage.width("client-endpoints");
        let row = stage.width("client-endpoint-post-users");
        assert!(row > list, "row {row} in a list of {list}");
        assert_eq!(stage.width("client-endpoint-get-orders"), row);
    }

    #[gpui::test]
    fn wheel_moves_the_endpoint_list_sideways_and_down(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call(), orders_call()]);
        stage.store.update(stage.cx, |store, cx| {
            store.set_columns(SITES_W, MIN_COLUMN_W);
            cx.notify();
        });
        stage.cx.simulate_resize(gpui::size(px(1200.0), px(150.0)));
        stage.cx.run_until_parked();
        let row = |stage: &mut Stage<'_>| {
            stage
                .cx
                .debug_bounds("client-endpoint-post-users")
                .unwrap()
                .origin
        };
        let list = stage.cx.debug_bounds("client-endpoints").unwrap();
        let wheel = |stage: &mut Stage<'_>, x: f32, y: f32| {
            stage.cx.simulate_event(gpui::ScrollEvent {
                position: list.center(),
                delta: gpui::ScrollDelta::Pixels(gpui::point(px(x), px(y))),
                ..Default::default()
            });
            stage.cx.run_until_parked();
        };
        let start = row(&mut stage);
        wheel(&mut stage, -30.0, 0.0);
        assert_eq!(row(&mut stage), gpui::point(start.x - px(30.0), start.y));
        wheel(&mut stage, 0.0, -10.0);
        assert_eq!(
            row(&mut stage),
            gpui::point(start.x - px(30.0), start.y - px(10.0))
        );
    }

    #[gpui::test]
    fn window_narrower_than_the_columns_scrolls_the_page_sideways(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        stage.cx.simulate_resize(gpui::size(px(500.0), px(600.0)));
        stage.cx.run_until_parked();
        // The columns keep their least widths: the page is wider than the window.
        assert_eq!(stage.width("client-page"), 500.0);
        assert!(stage.width("client-editor") >= MIN_EDITOR_W);
        let sites = stage.cx.debug_bounds("client-column-sites").unwrap();
        let editor = stage.cx.debug_bounds("client-editor").unwrap();
        assert_eq!(f32::from(editor.right() - sites.left()), MIN_PAGE_W);
        // A sideways move of the wheel brings the rest into view. A move down does not
        // move the page.
        let wheel = |stage: &mut Stage<'_>, x: f32, y: f32| {
            stage.cx.simulate_event(gpui::ScrollEvent {
                position: gpui::point(px(480.0), px(590.0)),
                delta: gpui::ScrollDelta::Pixels(gpui::point(px(x), px(y))),
                ..Default::default()
            });
            stage.cx.run_until_parked();
        };
        wheel(&mut stage, 0.0, -50.0);
        let left =
            |stage: &mut Stage<'_>| stage.cx.debug_bounds("client-column-sites").unwrap().left();
        assert_eq!(left(&mut stage), sites.left());
        wheel(&mut stage, -100.0, 0.0);
        assert_eq!(left(&mut stage), sites.left() - px(100.0));
        // And it stops at the end of the page.
        wheel(&mut stage, -5_000.0, 0.0);
        let editor = stage.cx.debug_bounds("client-editor").unwrap();
        assert_eq!(f32::from(editor.right()), 500.0);
    }

    #[gpui::test]
    fn dragging_the_bar_under_the_endpoint_list_scrolls_it_sideways(cx: &mut TestAppContext) {
        let stage = open(cx, vec![users_call(), orders_call()]);
        stage.store.update(stage.cx, |store, cx| {
            store.set_columns(SITES_W, MIN_COLUMN_W);
            cx.notify();
        });
        stage.cx.run_until_parked();
        let list = stage.cx.debug_bounds("client-endpoints").unwrap();
        let row = stage.cx.debug_bounds("client-endpoint-post-users").unwrap();
        assert!(row.right() > list.right());
        // The thumb starts at the left end of the bar along the bottom of the list.
        let from = gpui::point(list.left() + px(6.0), list.bottom() - px(BAR / 2.0));
        let (button, none) = (gpui::MouseButton::Left, Modifiers::default());
        stage.cx.simulate_mouse_down(from, button, none);
        for dx in [20.0, 400.0] {
            let to = gpui::point(from.x + px(dx), from.y);
            stage.cx.simulate_mouse_move(to, button, none);
            stage.cx.run_until_parked();
        }
        stage.cx.simulate_mouse_up(from, button, none);
        stage.cx.run_until_parked();
        // Dragged past the end: the last of the row is at the edge of the list.
        let row = stage.cx.debug_bounds("client-endpoint-post-users").unwrap();
        assert_eq!(row.right(), list.right());
    }

    #[gpui::test]
    fn endpoint_list_taller_than_its_column_still_scrolls_down(cx: &mut TestAppContext) {
        let stage = open(cx, vec![users_call(), orders_call()]);
        let row = stage.cx.debug_bounds("client-endpoint-get-orders").unwrap();
        stage.cx.simulate_resize(gpui::size(px(1200.0), px(150.0)));
        stage.cx.run_until_parked();
        // The rows keep their height and run past the end of the list.
        let list = stage.cx.debug_bounds("client-endpoints").unwrap();
        let short = stage.cx.debug_bounds("client-endpoint-get-orders").unwrap();
        assert_eq!(short.size.height, row.size.height);
        assert!(short.bottom() > list.bottom(), "{short:?} in {list:?}");
    }

    #[gpui::test]
    fn search_field_is_as_wide_as_its_column(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        // The column less its border line and the 10px of padding on each side.
        let room = stage.width("client-column-endpoints") - 1.0 - 20.0;
        assert_eq!(stage.width("client-search"), room);
    }

    #[gpui::test]
    fn new_traffic_adds_endpoints_while_the_panel_is_open(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        assert!(!stage.shown("client-endpoint-get-orders"));
        stage.traffic.lock().unwrap().upsert(orders_call(), 9_000);
        stage.refresh("https://app.test/");
        assert!(stage.shown("client-endpoint-get-orders"));
    }
}
