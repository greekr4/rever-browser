//! The Client shelf panel: the sites on the left, the endpoints of the site in view in
//! the middle, and on the right the repeater's editor, which sends through the host's
//! native transport instead of the page's `fetch`.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{
    ClickEvent, Context, Div, ElementId, Entity, FontWeight, Rgba, SharedString, Stateful,
    Subscription, Window, div, prelude::*, px, rgb,
};
use rever_cli_spec::shelf::{ShelfEndpoint, ShelfSite};
use rever_core::traffic::{StoredRequest, TrafficStore};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::theme::{Theme, ThemeMode};
use rever_ui_repeater::{RepeaterPanel, RepeaterSender, RepeaterStore};

use crate::store::ClientStore;

/// Stands in for the CSS `ui-monospace, monospace`.
const MONO: &str = ".AppleSystemUIFontMonospaced";
const SANS: &str = ".SystemUIFont";

const SITES_W: f32 = 200.0;
const ENDPOINTS_W: f32 = 360.0;
const METHOD_W: f32 = 52.0;

/// What the shelf asks of the app: the transport its editor sends through
/// ([`RepeaterSender::send_raw`]), which is this process and not the page, so no CORS
/// rule applies and the captured session headers go out as typed.
pub trait ClientHost: RepeaterSender {
    /// Whether the transport sends a request header as typed. It writes `Host`,
    /// `Content-Length` and a few more itself, so the editor leaves those out: an edit
    /// to one would change nothing.
    fn sends_header(&self, name: &str) -> bool;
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

pub struct ClientPanel {
    store: Entity<ClientStore>,
    editor_store: Entity<RepeaterStore>,
    editor: Entity<RepeaterPanel>,
    traffic: Arc<Mutex<TrafficStore>>,
    host: Arc<dyn ClientHost>,
    lang: Lang,
    theme_mode: ThemeMode,
    /// The picked endpoint's captured call is no longer in the capture.
    example_gone: bool,
    _subscription: Subscription,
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
        let subscription = cx.observe(&store, |_, _, cx| cx.notify());
        Self {
            store,
            editor_store,
            editor,
            traffic,
            host,
            lang,
            theme_mode,
            example_gone: false,
            _subscription: subscription,
        }
    }

    /// Traffic arrived: take the new API calls in. `page_url` is the page in front,
    /// whose sites are listed first.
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

    /// Picks an endpoint and loads its newest captured call into the editor.
    fn pick_endpoint(&mut self, name: &str, cx: &mut Context<Self>) {
        self.store.update(cx, |store, cx| {
            store.select_endpoint(name);
            cx.notify();
        });
        let example = self
            .store
            .read(cx)
            .selected_endpoint()
            .and_then(ShelfEndpoint::example_request_id)
            .and_then(|id| self.example(id));
        self.example_gone = example.is_none();
        self.editor_store.update(cx, |editor, cx| {
            match &example {
                Some(request) => editor.load_from_traffic(&request.request_id, Some(request)),
                None => editor.clear(),
            }
            cx.notify();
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
            ..StoredRequest::default()
        })
    }

    // ── rendering ───────────────────────────────────────────────────────────

    fn column(id: &'static str, width: f32, theme: &Theme) -> Stateful<Div> {
        clickable(id)
            .w(px(width))
            .flex_none()
            .min_h_0()
            .h_full()
            .overflow_y_scroll()
            .border_r_1()
            .border_color(theme.border)
    }

    fn site_list(
        &self,
        sites: &[&ShelfSite],
        current: Option<&ShelfSite>,
        theme: &Theme,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let hover = theme.chrome_hover;
        Self::column("client-sites", SITES_W, theme)
            .py(px(4.0))
            .children(sites.iter().map(|site| {
                let selected = current.is_some_and(|current| current.base_url == site.base_url);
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
                    .on_click(
                        cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.pick_site(&base_url, cx)
                        }),
                    )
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
            }))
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
                    .child(command.method.clone()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .font_family(MONO)
                    .text_size(px(11.0))
                    .child(command.path.clone()),
            )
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

    fn endpoint_list(
        &self,
        site: &ShelfSite,
        picked: Option<&ShelfEndpoint>,
        theme: &Theme,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let count = self
            .lang
            .t(if site.endpoints.len() == 1 {
                "apimap.endpoint"
            } else {
                "apimap.endpoints"
            })
            .replace("{n}", &site.endpoints.len().to_string());
        Self::column("client-endpoints", ENDPOINTS_W, theme)
            .child(
                div()
                    .px(px(10.0))
                    .py(px(6.0))
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .border_b_1()
                    .border_color(theme.border)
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
            .when(self.example_gone && picked.is_some(), |list| {
                list.child(
                    div()
                        .debug_selector(|| "client-no-example".into())
                        .px(px(10.0))
                        .py(px(6.0))
                        .text_size(px(11.0))
                        .text_color(theme.text_dim)
                        .child(self.lang.t("client.noExample")),
                )
            })
            .children(site.endpoints.iter().map(|endpoint| {
                let selected =
                    picked.is_some_and(|picked| picked.command.name == endpoint.command.name);
                self.endpoint_row(endpoint, selected, theme, cx)
            }))
    }
}

impl Render for ClientPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::resolve(self.theme_mode, window.appearance());
        let root = div()
            .size_full()
            .min_h_0()
            .flex()
            .bg(theme.bg)
            .text_color(theme.text)
            .font_family(SANS)
            .text_size(px(12.0));
        let store = self.store.read(cx);
        let sites = store.sites();
        let Some(current) = store.current_site() else {
            return root.child(
                div()
                    .debug_selector(|| "client-empty".into())
                    .flex_1()
                    .px(px(12.0))
                    .py(px(24.0))
                    .text_center()
                    .text_size(px(11.0))
                    .text_color(theme.text_dim)
                    .child(self.lang.t("client.empty")),
            );
        };
        root.child(self.site_list(&sites, Some(current), &theme, cx))
            .child(self.endpoint_list(current, store.selected_endpoint(), &theme, cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .child(self.editor.clone()),
            )
    }
}

#[cfg(test)]
mod tests {
    use gpui::{Modifiers, TestAppContext, VisualTestContext};
    use rever_core::traffic::RequestPatch;
    use rever_ui_repeater::{RepeaterRequestSpec, RepeaterResponse};

    use super::*;
    use crate::store::tests::{answered, capture};

    /// The transport: records what was sent and answers 200.
    #[derive(Default)]
    struct FakeHost {
        sent: Mutex<Vec<RepeaterRequestSpec>>,
    }

    impl RepeaterSender for FakeHost {
        fn send_raw(&self, spec: RepeaterRequestSpec) -> Result<RepeaterResponse, String> {
            self.sent.lock().unwrap().push(spec);
            Ok(RepeaterResponse {
                status: 200,
                body: "{\"ok\":true}".into(),
                ..RepeaterResponse::default()
            })
        }
    }

    impl ClientHost for FakeHost {
        fn sends_header(&self, name: &str) -> bool {
            !name.eq_ignore_ascii_case("host")
        }
    }

    struct Stage<'a> {
        panel: Entity<ClientPanel>,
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

        fn refresh(&mut self, page_url: &str) {
            self.panel
                .update(self.cx, |panel, cx| panel.refresh(page_url, cx));
            self.cx.run_until_parked();
        }

        fn active(&mut self) -> Option<RepeaterRequestSpec> {
            self.editor_store
                .read_with(self.cx, |store, _| store.active().cloned())
        }
    }

    fn users_call() -> RequestPatch {
        RequestPatch {
            request_headers: Some(
                [
                    ("Host", "api.test"),
                    ("Cookie", "sid=abc"),
                    ("Origin", "https://app.test"),
                ]
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            ),
            request_post_data: Some("{\"name\":\"kim\"}".to_owned()),
            ..answered("1", "POST", "https://api.test/users", "XHR")
        }
    }

    fn open(cx: &mut TestAppContext, patches: Vec<RequestPatch>) -> Stage<'_> {
        cx.update(rever_ui_kit::text_input::bind_keys);
        let traffic = Arc::new(capture(patches));
        let host = Arc::new(FakeHost::default());
        let store = cx.new(|_| ClientStore::new(None));
        let editor_store = cx.new(|_| RepeaterStore::new());
        let (panel, cx) = cx.add_window_view({
            let (editor_store, traffic, host) =
                (editor_store.clone(), traffic.clone(), host.clone());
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
            editor_store,
            traffic,
            host,
            cx,
        };
        stage.refresh("https://app.test/");
        stage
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
        let in_view = stage.panel.read_with(stage.cx, |panel, cx| {
            panel.store.read(cx).current_site().unwrap().title.clone()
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
                "https://api.test/users",
                &[
                    ("Cookie".to_owned(), "sid=abc".to_owned()),
                    ("Origin".to_owned(), "https://app.test".to_owned()),
                ][..],
                Some("{\"name\":\"kim\"}"),
            )
        );
        assert!(!stage.shown("client-no-example"));
        assert!(stage.shown("repeater-send"));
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
            ("https://api.test/users?dry=1", Some("sid=abc"))
        );
        assert!(stage.shown("repeater-status"));
    }

    #[gpui::test]
    fn endpoint_whose_call_left_the_capture_says_so_and_clears_the_editor(cx: &mut TestAppContext) {
        let mut stage = open(
            cx,
            vec![
                users_call(),
                answered("2", "GET", "https://api.test/users/7", "XHR"),
            ],
        );
        stage.click("client-endpoint-post-users");
        stage.traffic.lock().unwrap().clear();
        stage.click("client-endpoint-get-users-id0");
        assert!(stage.shown("client-no-example"));
        assert_eq!(stage.active(), None);
    }

    #[gpui::test]
    fn new_traffic_adds_endpoints_while_the_panel_is_open(cx: &mut TestAppContext) {
        let mut stage = open(cx, vec![users_call()]);
        assert!(!stage.shown("client-endpoint-get-orders"));
        stage.traffic.lock().unwrap().upsert(
            answered("9", "GET", "https://api.test/orders", "XHR"),
            9_000,
        );
        stage.refresh("https://app.test/");
        assert!(stage.shown("client-endpoint-get-orders"));
    }
}
