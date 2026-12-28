//! The WASM panel: every WebAssembly module the tabs loaded, read from the captured
//! traffic. A module opens to its imports and exports, or to its text format, and can
//! go to the chat. The host calls [`WasmPanel::refresh`] when traffic arrives.

use std::sync::{Arc, Mutex, PoisonError};

use gpui::{ClickEvent, Context, EventEmitter, SharedString, Window, div, prelude::*, px};
use rever_core::traffic::TrafficStore;
use rever_tools_scripts::wasm_analysis::{
    body_byte_length, get_wasm_buffer, list_wasm, wasm_objdump, wasm_to_wat,
};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::theme::{Theme, ThemeMode};

use crate::{MONO, panel_empty};

/// The text format of a large module runs to megabytes; the panel shows its start.
const WAT_LIMIT: usize = 200_000;

#[derive(Clone, Debug, PartialEq)]
pub struct WasmModule {
    pub request_id: String,
    pub url: String,
    pub bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WasmView {
    Summary,
    Wat,
}

/// Put this text in the chat composer ("Send to chat").
#[derive(Clone, Debug, PartialEq)]
pub struct PushDraft(pub String);

pub struct WasmPanel {
    store: Arc<Mutex<TrafficStore>>,
    lang: Lang,
    theme_mode: ThemeMode,
    modules: Vec<WasmModule>,
    selected: Option<String>,
    view: WasmView,
    /// What the open module shows: (request id, view, text).
    detail: Option<(String, WasmView, SharedString)>,
}

impl EventEmitter<PushDraft> for WasmPanel {}

/// The last path segment of a module's URL, without its query.
pub fn module_name(url: &str) -> &str {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    path.rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or(path)
}

/// The draft "Send to chat" puts in the composer.
pub fn draft(module: &WasmModule) -> String {
    format!(
        "Analyze this WebAssembly module: {} (id: {}, {} bytes)\n\nQuestion: ",
        module.url, module.request_id, module.bytes
    )
}

/// Cut `text` at `limit` bytes on a line break and say so.
fn clip(mut text: String, limit: usize) -> String {
    if text.len() > limit {
        let end = text[..limit].rfind('\n').unwrap_or(limit);
        text.truncate(end);
        text.push_str("\n;; (cut here: ask the agent for the rest)");
    }
    text
}

impl WasmPanel {
    pub fn new(
        store: Arc<Mutex<TrafficStore>>,
        lang: Lang,
        theme_mode: ThemeMode,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut this = Self {
            store,
            lang,
            theme_mode,
            modules: Vec::new(),
            selected: None,
            view: WasmView::Summary,
            detail: None,
        };
        this.refresh(cx);
        this
    }

    pub fn modules(&self) -> &[WasmModule] {
        &self.modules
    }

    /// Read the captured modules again.
    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let next: Vec<WasmModule> = list_wasm(&store, None)
            .into_iter()
            .map(|request| WasmModule {
                request_id: request.request_id.clone(),
                url: request.url.clone(),
                bytes: body_byte_length(request),
            })
            .collect();
        drop(store);
        if next != self.modules {
            self.modules = next;
            cx.notify();
        }
    }

    pub fn select(&mut self, request_id: &str, cx: &mut Context<Self>) {
        self.selected = Some(request_id.to_owned());
        self.load(cx);
    }

    pub fn show(&mut self, view: WasmView, cx: &mut Context<Self>) {
        self.view = view;
        self.load(cx);
    }

    /// Disassemble the open module for the chosen view, once per (module, view).
    fn load(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        if self
            .detail
            .as_ref()
            .is_some_and(|(shown, view, _)| *shown == id && *view == self.view)
        {
            return;
        }
        let bytes = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            get_wasm_buffer(&store, &id)
        };
        let text = bytes
            .and_then(|bytes| match self.view {
                WasmView::Summary => wasm_objdump(&bytes),
                WasmView::Wat => wasm_to_wat(&bytes).map(|wat| clip(wat, WAT_LIMIT)),
            })
            .unwrap_or_else(|error| error);
        self.detail = Some((id, self.view, text.into()));
        cx.notify();
    }

    fn send_to_chat(&mut self, cx: &mut Context<Self>) {
        let module = self
            .selected
            .as_ref()
            .and_then(|id| self.modules.iter().find(|module| &module.request_id == id));
        if let Some(module) = module {
            cx.emit(PushDraft(draft(module)));
        }
    }
}

fn size_text(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

impl Render for WasmPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::resolve(self.theme_mode, window.appearance());
        let lang = self.lang;
        if self.modules.is_empty() {
            return div()
                .size_full()
                .bg(theme.bg)
                .child(panel_empty(lang.t("panel.noWasm"), &theme));
        }
        let rows = self.modules.iter().map(|module| {
            let id = module.request_id.clone();
            let picked = self.selected.as_deref() == Some(module.request_id.as_str());
            div()
                .id(SharedString::from(format!(
                    "wasm-module:{}",
                    module.request_id
                )))
                .debug_selector(|| "wasm-module".into())
                .px(px(10.0))
                .py(px(6.0))
                .border_b_1()
                .border_color(theme.border)
                .cursor_pointer()
                .when(picked, |row| row.bg(theme.surface_2))
                .hover(|row| row.bg(theme.chrome_hover))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.select(&id, cx)))
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .child(module_name(&module.url).to_owned()),
                        )
                        .child(
                            div()
                                .flex_none()
                                .text_color(theme.text_dim)
                                .child(size_text(module.bytes)),
                        ),
                )
                .child(
                    div()
                        .truncate()
                        .text_size(px(10.0))
                        .text_color(theme.text_dim)
                        .child(module.url.clone()),
                )
        });
        let tab =
            |id: &'static str, label: &'static str, view: WasmView, cx: &mut Context<Self>| {
                let on = self.view == view;
                div()
                    .id(id)
                    .debug_selector(move || id.into())
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(px(4.0))
                    .cursor_pointer()
                    .when(on, |tab| tab.bg(theme.surface_3).text_color(theme.text))
                    .when(!on, |tab| tab.text_color(theme.text_2))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.show(view, cx)))
                    .child(lang.t(label))
            };
        let detail = match &self.detail {
            Some((_, _, text)) => div()
                .id("wasm-detail")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .px(px(10.0))
                .py(px(8.0))
                .font_family(MONO)
                .text_size(px(11.0))
                .line_height(px(14.0))
                .whitespace_nowrap()
                .child(text.clone()),
            None => div()
                .id("wasm-detail")
                .flex_1()
                .child(panel_empty(lang.t("panel.selectWasm"), &theme)),
        };
        div()
            .size_full()
            .flex()
            .bg(theme.bg)
            .text_color(theme.text)
            .text_size(px(11.0))
            .child(
                div()
                    .id("wasm-modules")
                    .w(px(300.0))
                    .flex_none()
                    .h_full()
                    .overflow_y_scroll()
                    .border_r_1()
                    .border_color(theme.border)
                    .font_family(MONO)
                    .children(rows),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .when(self.selected.is_some(), |column| {
                        column.child(
                            div()
                                .flex()
                                .flex_none()
                                .items_center()
                                .gap(px(4.0))
                                .px(px(8.0))
                                .py(px(5.0))
                                .border_b_1()
                                .border_color(theme.border)
                                .child(tab("wasm-summary", "wasm.summary", WasmView::Summary, cx))
                                .child(tab("wasm-wat", "wasm.wat", WasmView::Wat, cx))
                                .child(div().flex_1())
                                .child(
                                    div()
                                        .id("wasm-send")
                                        .debug_selector(|| "wasm-send".into())
                                        .px(px(8.0))
                                        .py(px(3.0))
                                        .rounded(px(4.0))
                                        .cursor_pointer()
                                        .bg(theme.surface_2)
                                        .hover(|button| button.bg(theme.chrome_hover))
                                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                            this.send_to_chat(cx)
                                        }))
                                        .child(lang.t("drawer.sendToChat")),
                                ),
                        )
                    })
                    .child(detail),
            )
    }
}

#[cfg(test)]
mod tests {
    use gpui::{Modifiers, TestAppContext};
    use rever_core::traffic::RequestPatch;
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;

    /// `(module (func (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add))`
    const ADD_WASM: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f,
        0x01, 0x7f, 0x03, 0x02, 0x01, 0x00, 0x07, 0x07, 0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
        0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
    ];

    fn store_with_module() -> Arc<Mutex<TrafficStore>> {
        use base64::Engine as _;
        let mut store = TrafficStore::default();
        for (id, url, mime, body) in [
            (
                "w1",
                "https://a.test/pkg/sign.wasm?v=2",
                "application/wasm",
                Some(base64::engine::general_purpose::STANDARD.encode(ADD_WASM)),
            ),
            (
                "j1",
                "https://a.test/app.js",
                "application/javascript",
                Some("1".to_owned()),
            ),
        ] {
            store.upsert(
                RequestPatch {
                    request_id: id.into(),
                    url: Some(url.into()),
                    method: Some("GET".into()),
                    status: Some(200),
                    mime_type: Some(mime.into()),
                    response_body_base64: Some(id == "w1"),
                    response_body: body,
                    ..RequestPatch::default()
                },
                1_000,
            );
        }
        Arc::new(Mutex::new(store))
    }

    #[test]
    fn module_name_is_the_last_path_segment() {
        assert_eq!(module_name("https://a.test/pkg/sign.wasm?v=2"), "sign.wasm");
        assert_eq!(module_name("https://a.test/dir/"), "dir");
    }

    #[test]
    fn clip_cuts_on_a_line_break_and_says_so() {
        let text = clip("aaa\nbbb\nccc".into(), 9);
        assert!(text.starts_with("aaa\nbbb\n;;"), "{text}");
        assert_eq!(clip("short".into(), 9), "short");
    }

    #[test]
    fn the_tabs_have_a_name_and_not_a_key() {
        for lang in [Lang::En, Lang::Ko] {
            assert_ne!(lang.t("wasm.summary"), "wasm.summary");
            assert_ne!(lang.t("wasm.wat"), "wasm.wat");
        }
    }

    #[gpui::test]
    fn lists_only_wasm_and_opens_its_exports(cx: &mut TestAppContext) {
        let (panel, cx) = cx.add_window_view(|_, cx| {
            WasmPanel::new(store_with_module(), Lang::En, ThemeMode::Light, cx)
        });
        let ids: Vec<String> = panel.read_with(cx, |panel, _| {
            panel
                .modules()
                .iter()
                .map(|m| m.request_id.clone())
                .collect()
        });
        assert_eq!(ids, ["w1"]);
        // The list reads the size off the base64 length, padding and all.
        let bytes = panel.read_with(cx, |panel, _| panel.modules()[0].bytes);
        assert!(bytes.abs_diff(ADD_WASM.len()) <= 2, "{bytes}");

        let at = cx
            .debug_bounds("wasm-module")
            .expect("the module row")
            .center();
        cx.simulate_click(at, Modifiers::none());
        let summary = panel.read_with(cx, |panel, _| panel.detail.clone().unwrap().2);
        assert!(summary.contains("add"), "{summary}");

        let at = cx.debug_bounds("wasm-wat").expect("the WAT tab").center();
        cx.simulate_click(at, Modifiers::none());
        let wat = panel.read_with(cx, |panel, _| panel.detail.clone().unwrap().2);
        assert!(wat.contains("i32.add"), "{wat}");

        let drafts = Rc::new(RefCell::new(Vec::new()));
        cx.update(|_, cx| {
            let drafts = drafts.clone();
            cx.subscribe(&panel, move |_, event: &PushDraft, _| {
                drafts.borrow_mut().push(event.0.clone())
            })
            .detach();
        });
        let at = cx.debug_bounds("wasm-send").expect("send to chat").center();
        cx.simulate_click(at, Modifiers::none());
        assert!(drafts.borrow()[0].starts_with(
            "Analyze this WebAssembly module: https://a.test/pkg/sign.wasm?v=2 (id: w1,"
        ));
    }
}
