//! How the window is drawn. Layout follows the Electron app's `src/renderer/src/App.tsx`:
//! the tab strip across the top; under it the toolbar with the bookmark bar, the page,
//! the bottom panel and the chip bar on the left, and the chat panel on the right.

mod chat;
mod chip_bar;
mod client;
pub(crate) mod collaborator;
pub(crate) mod comparer;
pub(crate) mod decoder;
pub(crate) mod find;
pub(crate) mod findings_list;
pub(crate) mod intruder;
pub(crate) mod match_replace;
pub(crate) mod page;
pub(crate) mod palette;
pub(crate) mod preedit;
mod redteam;
pub(crate) mod report;
mod scan_view;
pub(crate) mod scope_editor;
pub(crate) mod sequencer;
pub(crate) mod shortcuts;
mod spaces;
mod tab_strip;

pub(crate) use scan_view::{BrowserWindow, SCAN_LOG_SHARE, ScanMark, WatchAreas, keep_marks};
pub(crate) use tab_strip::STRIP_HEIGHT;
mod toolbar;

use std::borrow::Cow;

use gpui::{
    AnyElement, AnyView, App, AssetSource, Context, Div, Focusable, Rgba, SharedString, Stateful,
    Window, div, prelude::*, px, svg,
};
use rever_ui_kit::theme::Theme;

pub(crate) use self::chat::{CHAT_MIN_WIDTH, CHAT_WIDTH};
use self::chat::{CHAT_SLIDE, chat_panel_width, slide_width};
use crate::app::{Browser, Layout, TabKind};

/// The bookmark star of App.tsx's address bar.
const STAR: &str = "12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2";

/// A globe: a circle, one meridian and the equator.
const GLOBE: &str = "<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20\"/><path d=\"M2 12h20\"/>";

/// The kit's icons plus the bookmark star, which the kit does not carry.
pub(crate) struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        let (fill, shape) = match path {
            "icons/star.svg" => ("none", format!("<polygon points=\"{STAR}\"/>")),
            "icons/star-filled.svg" => ("black", format!("<polygon points=\"{STAR}\"/>")),
            // The tab of a page without an icon, as in Chrome.
            "icons/globe.svg" => ("none", GLOBE.to_owned()),
            "icons/arrow-down.svg" => ("none", "<path d=\"M12 5v14M19 12l-7 7-7-7\"/>".to_owned()),
            // The chat panel's controls: fold it away, let it cover the page, bring it back.
            "icons/panel-right.svg" => (
                "none",
                "<rect x=\"3\" y=\"3\" width=\"18\" height=\"18\" rx=\"2\"/><path d=\"M15 3v18\"/>"
                    .to_owned(),
            ),
            "icons/chevron-right.svg" => ("none", "<path d=\"m9 18 6-6-6-6\"/>".to_owned()),
            "icons/chevron-left.svg" => ("none", "<path d=\"m15 18-6-6 6-6\"/>".to_owned()),
            "icons/expand.svg" => (
                "none",
                "<path d=\"M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7\"/>".to_owned(),
            ),
            "icons/shrink.svg" => (
                "none",
                "<path d=\"M4 14h6v6M20 10h-6V4M14 10l7-7M3 21l7-7\"/>".to_owned(),
            ),
            // Three quarters of a circle: turned, it is the chat's "working" spinner.
            // Two sheets, one behind the other: copy a message.
            "icons/copy.svg" => (
                "none",
                "<rect width=\"14\" height=\"14\" x=\"8\" y=\"8\" rx=\"2\"/>\
                 <path d=\"M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2\"/>"
                    .to_owned(),
            ),
            // Four squares: the grid view of the spaces.
            "icons/grid.svg" => (
                "none",
                "<rect x=\"3\" y=\"3\" width=\"7\" height=\"7\" rx=\"1\"/>\
                 <rect x=\"14\" y=\"3\" width=\"7\" height=\"7\" rx=\"1\"/>\
                 <rect x=\"3\" y=\"14\" width=\"7\" height=\"7\" rx=\"1\"/>\
                 <rect x=\"14\" y=\"14\" width=\"7\" height=\"7\" rx=\"1\"/>"
                    .to_owned(),
            ),
            "icons/loader.svg" => (
                "none",
                "<path d=\"M21 12a9 9 0 1 1-6.219-8.56\"/>".to_owned(),
            ),
            // A queued row's controls: the grip to drag it, edit, delete, an image
            // marker, and the return arrow that sends it now.
            "icons/grip.svg" => ("none", "<path d=\"M5 9h14M5 15h14\"/>".to_owned()),
            "icons/pencil.svg" => (
                "none",
                "<path d=\"M12 20h9\"/><path d=\"M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z\"/>"
                    .to_owned(),
            ),
            "icons/trash.svg" => (
                "none",
                "<path d=\"M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2m2 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6\"/>"
                    .to_owned(),
            ),
            "icons/send-now.svg" => (
                "none",
                "<path d=\"M9 10 4 15l5 5\"/><path d=\"M20 4v7a4 4 0 0 1-4 4H4\"/>".to_owned(),
            ),
            "icons/image.svg" => (
                "none",
                "<rect x=\"3\" y=\"3\" width=\"18\" height=\"18\" rx=\"2\"/><circle cx=\"8.5\" cy=\"8.5\" r=\"1.5\"/><path d=\"M21 15l-5-5L5 21\"/>"
                    .to_owned(),
            ),
            _ => return rever_ui_kit::icons::Assets.load(path),
        };
        let svg = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\" fill=\"{fill}\" \
             stroke=\"black\" stroke-width=\"2\" stroke-linecap=\"round\" \
             stroke-linejoin=\"round\">{shape}</svg>"
        );
        Ok(Some(Cow::Owned(svg.into_bytes())))
    }

    fn list(&self, path: &str) -> gpui::Result<Vec<SharedString>> {
        rever_ui_kit::icons::Assets.list(path)
    }
}

fn icon(name: &str, size: f32, color: Rgba) -> impl IntoElement {
    svg()
        .path(format!("icons/{name}.svg"))
        .size(px(size))
        .flex_none()
        .text_color(color)
}

/// `.chrome-icon-btn`: a round, borderless button holding one icon.
fn icon_button(
    id: &'static str,
    name: &'static str,
    diameter: f32,
    theme: &Theme,
) -> Stateful<Div> {
    let hover = theme.chrome_hover;
    div()
        .id(id)
        .size(px(diameter))
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .rounded_full()
        .cursor_pointer()
        .hover(move |style| style.bg(hover))
        .child(icon(name, diameter * 0.56, theme.text_2))
}

/// A one-line text tooltip; GPUI has no native one, so this is a small box of its own.
struct TextTip {
    text: SharedString,
    theme: Theme,
}

impl Render for TextTip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(px(8.0))
            .py(px(4.0))
            .rounded(px(4.0))
            .border_1()
            .border_color(self.theme.border_2)
            .bg(self.theme.surface_3)
            .text_size(px(11.0))
            .text_color(self.theme.text)
            .child(self.text.clone())
    }
}

/// The HTML `title` attribute for a toolbar button: a tooltip view built on demand.
fn text_tip(
    text: impl Into<SharedString>,
    theme: Theme,
) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let text = text.into();
    move |_, cx| {
        let text = text.clone();
        cx.new(|_| TextTip { text, theme }).into()
    }
}

/// The tabs, the toolbar, the bookmarks and the chip bar are 158 high together. The rest
/// of this stays for the page.
const PANEL_ROOM: f32 = 200.0;

/// How high the bottom panel is in a window `window` high: what the user dragged it to,
/// cut back so that its upper edge, which has the handle and the close button, is in sight.
pub(crate) fn panel_height_in(window: f32, wanted: f32) -> f32 {
    let most = (window - PANEL_ROOM).max(80.0);
    wanted.clamp(160.0, 900.0).min(most)
}

/// The page with the bottom panel either floating over its lower edge (the default:
/// opening, closing or resizing it never changes the page area, so the webview and its
/// layout viewport stay the same size) or docked below it, taking the page's height as
/// the old split layout did. The chip bar stays at the bottom in both.
fn panel_column(
    page: AnyElement,
    panel: Option<AnyElement>,
    chip_bar: AnyElement,
    panel_height: f32,
    sliding: bool,
    docked: bool,
    watch: Option<std::rc::Rc<WatchAreas>>,
) -> Div {
    if let Some(watch) = &watch {
        watch.panel_top.set(None);
    }
    let column = div().flex_1().min_h_0().relative().flex().flex_col();
    if docked {
        // A flex row under the page: the page shrinks to make room, as before.
        column
            .child(page)
            .when_some(panel, |column, panel| {
                // Drawn at its full height and clipped while it slides, like a drawer:
                // its rows do not squeeze at every frame.
                column.child(
                    div()
                        .h(px(panel_height))
                        .flex_none()
                        .when(sliding, |clip| clip.overflow_hidden())
                        .child(panel),
                )
            })
            .child(chip_bar)
    } else {
        // The page keeps the whole area above the chip bar; the panel floats over its
        // lower edge with its own surface and a shadow, and `occlude` keeps its clicks
        // and wheel off the page beneath while taps above it still reach the page.
        column
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .relative()
                    .flex()
                    .flex_col()
                    .child(page)
                    .when_some(panel, |area, panel| {
                        area.child(
                            div()
                                .absolute()
                                .left_0()
                                .right_0()
                                .bottom_0()
                                .h(px(panel_height))
                                .when(sliding, |clip| clip.overflow_hidden())
                                .shadow_lg()
                                .occlude()
                                // The wrapper moves while the panel inside stays at full height.
                                .when_some(watch, |panel, watch| {
                                    panel.child(
                                        gpui::canvas(
                                            move |bounds, _, _| {
                                                watch.panel_top.set(Some(bounds.top()))
                                            },
                                            |_, _, _, _| {},
                                        )
                                        .absolute()
                                        .inset_0(),
                                    )
                                })
                                .child(panel),
                        )
                    }),
            )
            .child(chip_bar)
    }
}

impl Render for Browser {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::resolve(self.theme_mode, window.appearance());
        // Keep the window shortcuts (Cmd+Shift+B and friends) alive even when nothing
        // holds focus: an action is dispatched along the focused node's path, so with no
        // focus it never reaches the root. Focusing the root whenever focus is otherwise
        // empty puts the handlers back on the path; it sets only the window's internal
        // focus (never OS focus) and gives way to the page or an input the moment one of
        // them takes focus.
        // An overlay that just opened asks for its input to be focused here, where
        // the window is in hand. Taken once.
        if let Some(handle) = self.pending_focus.take() {
            window.focus(&handle, cx);
        }
        // The queued row that was being edited is closed or gone, and its field with it.
        if self.queue_edit.is_none() && self.views.queue_editor.focus_handle(cx).is_focused(window)
        {
            window.focus(&self.views.composer.focus_handle(cx), cx);
        }
        if window.focused(cx).is_none() {
            window.focus(&self.root_focus, cx);
        }
        // The user left the address bar: it catches up with a page that went elsewhere
        // while they were in it. A change of the focus draws the window.
        if !self.views.address.focus_handle(cx).is_focused(window)
            && let Some(address) = self.address_bar.left()
        {
            self.views
                .address
                .update(cx, |input, cx| input.set_text(address, cx));
        }
        // Pages follow the app (a dark app asks them for their dark scheme) unless the
        // menu's page theme says otherwise.
        let app_dark = self.theme_mode.is_dark(window.appearance());
        self.engine.set_dark(self.page_theme.dark(app_dark));
        // The grid view of the spaces takes the whole window, as its own screen.
        if self.spaces_open {
            let root = div()
                .size_full()
                .relative()
                .text_color(theme.text)
                .text_size(px(13.0))
                .font_family(".SystemUIFont")
                .child(self.spaces_overview(&theme, window, cx));
            return self.shortcut_handlers(root, cx);
        }
        // Opening and closing the bottom panel slides to the new height, as the chat does.
        let panel_open = panel_height_in(window.viewport_size().height.into(), self.panel_height);
        let panel_target = if self.open_panel.is_some() {
            panel_open
        } else {
            0.0
        };
        let panel_height = match self.panel_slide {
            Some((started, from)) if started.elapsed() < CHAT_SLIDE => {
                window.request_animation_frame();
                let progress = started.elapsed().as_secs_f32() / CHAT_SLIDE.as_secs_f32();
                slide_width(from, panel_target, progress)
            }
            _ => {
                self.panel_slide = None;
                panel_target
            }
        };
        let panel_sliding = self.panel_slide.is_some();
        self.panel_drawn = panel_height;
        self.panel_last = self.open_panel.or(self.panel_last);
        // A panel that is sliding shut is drawn until it is gone.
        let shown_panel = self.panel_last.filter(|_| panel_height > 0.0);
        // The box App.tsx positions the bottom panel and the chip bar in.
        let page = match self.tabs[self.active].kind {
            TabKind::Web => self.page(&theme, cx),
            TabKind::Client => self.client_page(&theme),
            TabKind::ScanSetup => self.scan_setup_page(&theme, cx),
            TabKind::Scan => self.scan_page(&theme, cx),
        };
        let panel = shown_panel.map(|panel| {
            let view = self.panel(panel, panel_open, &theme, cx);
            view.into_any_element()
        });
        // The chat panel takes what the user gave it, as far as the window allows.
        let window_width: f32 = window.viewport_size().width.into();
        // A sidebar takes its width from what the page and the chat share.
        let layout = self.layout;
        let window_width = if layout.has_sidebar() {
            window_width - tab_strip::SIDEBAR_WIDTH
        } else {
            window_width
        };
        let target = chat_panel_width(
            window_width,
            self.chat_width,
            self.chat_collapsed,
            self.chat_expanded,
        );
        // Folding, opening and expanding slide to the new width instead of jumping.
        let (chat_width, sliding_from) = match self.chat_slide {
            Some((started, from)) if started.elapsed() < CHAT_SLIDE => {
                window.request_animation_frame();
                let progress = started.elapsed().as_secs_f32() / CHAT_SLIDE.as_secs_f32();
                (slide_width(from, target, progress), Some(from))
            }
            _ => {
                self.chat_slide = None;
                (target, None)
            }
        };
        self.chat_drawn = chat_width;
        // The guide of the first start covers the chat, and beside the chat a notice would lie
        // on the guide.
        let guide = self.onboarding.read(cx).is_visible();
        let beside = if guide { 0.0 } else { chat_width };
        self.page_toast
            .update(cx, |toast, _| toast.beside_chat(beside));
        let chip_bar = self
            .chip_bar(&theme, app_dark, window_width - chat_width, cx)
            .into_any_element();
        let page_box = panel_column(
            page,
            panel,
            chip_bar,
            panel_height,
            panel_sliding,
            self.panel_docked,
            (self.tabs[self.active].kind == TabKind::Scan).then(|| self.watch_areas.clone()),
        );
        // While it slides shut or open the panel keeps its open width and is clipped, so
        // its text does not rewrap at every frame; it moves like a drawer.
        let panel_width = match sliding_from {
            Some(from) if from == 0.0 || target == 0.0 => from.max(target),
            _ => chat_width,
        };
        // The two columns are placed by their edges, not as items of a flex row: a row
        // first measures each item at its narrowest, and GPUI keeps a text cut to an
        // ellipsis at that width (the history rows came out as "…").
        let left = div()
            .absolute()
            .top_0()
            .bottom_0()
            .left_0()
            .right(px(chat_width))
            .flex()
            .flex_col()
            // With everything in the sidebar only the bookmark bar stays over the page;
            // hidden, nothing sits between the sidebar and the page.
            .child(if layout == Layout::Sidebar {
                if self.show_bookmarks {
                    div()
                        .flex_none()
                        .bg(theme.chrome_toolbar)
                        .child(self.views.bookmark_bar.clone())
                        .into_any_element()
                } else {
                    div().into_any_element()
                }
            } else {
                self.toolbar(&theme, cx).into_any_element()
            })
            .child(page_box);
        let chat = (chat_width > 0.0).then(|| {
            div()
                .absolute()
                .top_0()
                .bottom_0()
                .right_0()
                .w(px(chat_width))
                // Clipped only while it slides: the handle that resizes the panel reaches
                // over its left edge, and clipped it was too thin to take hold of.
                .when(sliding_from.is_some(), |chat| chat.overflow_hidden())
                .child(self.chat_panel(&theme, panel_width, window, cx))
        });
        // The handle on the border between the page and the chat: folds the chat away,
        // and stays at the window's edge to bring it back.
        let folded = self.chat_collapsed;
        let handle = div()
            .id("chat-fold")
            .absolute()
            .top(gpui::relative(0.5))
            .mt(px(-28.0))
            .right(px((chat_width - 9.0).max(0.0)))
            .w(px(18.0))
            .h(px(56.0))
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(9.0))
            .border_1()
            .border_color(theme.border_2)
            .bg(theme.chrome_toolbar)
            .shadow_md()
            .cursor_pointer()
            .occlude()
            .hover(|style| style.bg(theme.chrome_hover))
            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _, cx| this.toggle_chat(cx)))
            .child(icon(
                if folded {
                    "chevron-left"
                } else {
                    "chevron-right"
                },
                12.0,
                theme.text_2,
            ));
        // A chat that covers the page has no border to put the handle on.
        let covers_page = chat_width >= window_width;
        let root = div()
            .size_full()
            .flex()
            .bg(theme.bg)
            .text_color(theme.text)
            .text_size(px(13.0))
            .font_family(".SystemUIFont");
        // The tabs: a strip over everything, or a sidebar beside it.
        let root = if layout.has_sidebar() {
            root.child(self.sidebar(&theme, window, cx))
        } else {
            root.flex_col().child(self.tab_strip(&theme, window, cx))
        };
        let root = root
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .when(layout.has_sidebar(), |area| area.h_full())
                    .relative()
                    // A chat that covers the page leaves the page column out; a folded
                    // chat leaves itself out.
                    .when(!covers_page, |area| area.child(left))
                    .children(chat)
                    .when(!covers_page, |area| area.child(handle)),
            )
            // Over everything: the agent's question whether a tool may run.
            .child(self.permission_prompt.clone())
            // The first run: the import offer under the agent guide it waits for.
            .child(self.browser_import.clone())
            .child(self.onboarding.clone())
            // An agent's cookie import and other notices, in the bottom right corner.
            .child(self.page_toast.clone())
            // The command palette and the two on-demand tools it opens, over all.
            .children(self.palette_overlay(&theme, cx))
            .children(self.decoder_overlay(&theme, cx))
            .children(self.scope_editor_overlay(&theme, cx))
            .children(self.match_replace_overlay(&theme, cx))
            .children(self.comparer_overlay(&theme, cx))
            .children(self.intruder_overlay(&theme, cx))
            .children(self.sequencer_overlay(&theme, cx))
            .children(self.collaborator_overlay(&theme, cx));
        self.shortcut_handlers(root, cx)
    }
}

#[cfg(test)]
mod panel_layout_tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use gpui::{Bounds, Pixels, TestAppContext, canvas};

    use super::*;

    /// Records the bounds its page canvas is laid out at, the way the real page reads
    /// the webview's area, so a test can compare it with a panel open and closed.
    struct Harness {
        page_bounds: Rc<Cell<Bounds<Pixels>>>,
        panel_height: f32,
        watch: Rc<WatchAreas>,
        sliding: bool,
        docked: bool,
    }

    impl Render for Harness {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            let cell = self.page_bounds.clone();
            let page = div()
                .flex_1()
                .min_h_0()
                .child(canvas(move |bounds, _, _| cell.set(bounds), |_, _, _, _| {}).size_full())
                .into_any_element();
            let panel = (self.panel_height > 0.).then(|| div().size_full().into_any_element());
            let chip_bar = div().h(px(30.0)).flex_none().into_any_element();
            div().size_full().flex().flex_col().child(panel_column(
                page,
                panel,
                chip_bar,
                self.panel_height,
                self.sliding,
                self.docked,
                Some(self.watch.clone()),
            ))
        }
    }

    fn page_bounds_with_panel(
        cx: &mut TestAppContext,
        docked: bool,
        panel_open: bool,
    ) -> Bounds<Pixels> {
        let cell = Rc::new(Cell::new(Bounds::default()));
        let (view, cx) = cx.add_window_view({
            let cell = cell.clone();
            move |_, _| Harness {
                page_bounds: cell,
                panel_height: 0.,
                watch: Rc::default(),
                sliding: false,
                docked,
            }
        });
        cx.run_until_parked();
        view.update(cx, |harness, cx| {
            harness.panel_height = if panel_open { 200. } else { 0. };
            cx.notify();
        });
        cx.run_until_parked();
        cell.get()
    }

    #[gpui::test]
    fn the_watch_clip_follows_the_panel_top_until_the_last_closing_frame(cx: &mut TestAppContext) {
        let watch = Rc::new(WatchAreas::default());
        let page = Rc::new(Cell::new(Bounds::default()));
        let (view, cx) = cx.add_window_view(|_, _| Harness {
            page_bounds: page.clone(),
            panel_height: 0.,
            watch: watch.clone(),
            sliding: true,
            docked: false,
        });
        for (height, docked) in [(200., false), (80., false), (0., false), (200., true)] {
            view.update(cx, |view, cx| {
                view.panel_height = height;
                view.docked = docked;
                cx.notify();
            });
            cx.run_until_parked();
            let top = (!docked && height > 0.).then(|| page.get().bottom() - px(height));
            assert_eq!(watch.panel_top.get(), top);
        }
    }

    #[gpui::test]
    fn overlay_panel_leaves_the_webview_area_unchanged(cx: &mut TestAppContext) {
        let closed = page_bounds_with_panel(cx, false, false);
        let open = page_bounds_with_panel(cx, false, true);
        assert_eq!(
            closed, open,
            "a floating panel must not resize the page area (webview)"
        );
    }

    #[gpui::test]
    fn docked_panel_still_shrinks_the_page(cx: &mut TestAppContext) {
        let closed = page_bounds_with_panel(cx, true, false);
        let open = page_bounds_with_panel(cx, true, true);
        assert!(
            open.size.height < closed.size.height,
            "docked mode takes height from the page, as before"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bottom_panel_keeps_its_upper_edge_in_the_window() {
        // It was made 800 high in a high window: a lower one shows less of it.
        assert_eq!(panel_height_in(1200.0, 800.0), 800.0);
        assert_eq!(panel_height_in(700.0, 800.0), 500.0);
        assert_eq!(panel_height_in(1200.0, 2000.0), 900.0);
        assert_eq!(panel_height_in(1200.0, 20.0), 160.0);
        assert_eq!(panel_height_in(300.0, 280.0), 100.0);
        assert!(panel_height_in(0.0, 280.0) > 0.0);
    }

    #[test]
    fn app_provides_star_icons_and_kit_provides_the_rest() {
        let outline = Assets.load("icons/star.svg").unwrap().unwrap();
        assert!(String::from_utf8_lossy(&outline).contains("fill=\"none\""));
        let filled = Assets.load("icons/star-filled.svg").unwrap().unwrap();
        assert!(String::from_utf8_lossy(&filled).contains("fill=\"black\""));
        assert!(Assets.load("icons/globe.svg").unwrap().is_some());
        assert!(Assets.load("icons/traffic.svg").unwrap().is_some());
        assert!(Assets.load("icons/missing.svg").unwrap().is_none());
    }
}
