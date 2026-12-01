//! The tabs: one per page and the "+" button, as a strip across the top or as a list
//! in a sidebar. Either one is also the window's title bar, as in Chrome: the traffic
//! lights sit at its left end and its empty part drags the window.

use gpui::{
    AnyElement, ClickEvent, Context, Entity, FontWeight, MouseButton, MouseDownEvent, SharedString,
    TextRun, Window, div, img, prelude::*, px,
};
use rever_ui_kit::theme::Theme;

use super::{icon, icon_button};
use crate::app::{Browser, Layout};
use crate::engine::TabId;
use crate::memory::{megabytes, page_bytes};

/// Height of the strip; `main.rs` centers the traffic lights in it.
pub(crate) const STRIP_HEIGHT: f32 = 40.0;
/// Room the three traffic lights take at the left end, before the first tab. The lights
/// start at x=14 (main.rs) and span ~54px at the native 20px pitch, so the green button
/// ends near 68px; 90 leaves a ~22px gap after it, the clear space Chrome and Safari keep.
const TRAFFIC_LIGHTS_WIDTH: f32 = 90.0;

/// Width of the sidebar the tabs are listed in.
pub(crate) const SIDEBAR_WIDTH: f32 = 240.0;

/// The widest a tab grows on the strip; a longer title is cut with an ellipsis.
const TAB_MAX_WIDTH: f32 = 240.0;

/// The room a title gets inside a tab: the tab's width less the favicon, the gaps, the
/// close button and the padding around them. GPUI shapes a line once, at the width of
/// its first measurement, so it ellipsizes a title only inside a box of a *set* width
/// (see `bookmark_bar::title_width`); a `max-width` or a flex child alone clips it bare.
fn tab_title_budget(side: bool, closable: bool) -> f32 {
    // Capped on the strip; the sidebar's inner width (its 8px padding on each side) beside it.
    let tab_width = if side {
        SIDEBAR_WIDTH - 16.0
    } else {
        TAB_MAX_WIDTH
    };
    // The close button rides in a 18px circle after an 8px gap, only when a tab can close.
    let close = if closable { 8.0 + 18.0 } else { 0.0 };
    // tab padding (12 left, 8 right) + favicon (16) + the 8px gap after it + the close column.
    tab_width - (12.0 + 8.0 + 16.0 + 8.0 + close)
}

/// The explicit box width a title needs to end in an ellipsis, or `None` when it already
/// fits and the tab may shrink to it.
fn tab_title_width(natural: f32, side: bool, closable: bool) -> Option<f32> {
    let budget = tab_title_budget(side, closable);
    (natural > budget).then_some(budget)
}

impl Browser {
    pub(super) fn tab_strip(
        &self,
        theme: &Theme,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        // Full screen hides the traffic lights, so their room goes too.
        let left = if window.is_fullscreen() {
            8.0
        } else {
            TRAFFIC_LIGHTS_WIDTH
        };
        let tabs: Vec<_> = self
            .space_tabs()
            .into_iter()
            .map(|index| self.tab(index, false, theme, window, cx))
            .collect();
        div()
            .h(px(STRIP_HEIGHT))
            .flex()
            .flex_none()
            .items_end()
            .gap(px(2.0))
            .pl(px(left))
            .pr(px(8.0))
            .bg(theme.chrome_frame)
            // The tabs of the space that is shown.
            .children(tabs)
            .child(div().pb(px(3.0)).pl(px(4.0)).child(
                icon_button("new-tab", "plus", 28.0, theme).on_click(
                    cx.listener(|this, _: &ClickEvent, window, cx| this.new_tab(window, cx)),
                ),
            ))
            // The empty rest of the strip: a double click zooms the window, as a title bar's does.
            .child(title_bar_room("tab-strip-empty"))
            // The way to the grid view of the spaces.
            .child(div().pb(px(3.0)).child(self.spaces_button(theme, cx)))
    }

    /// The sidebar of the two layouts that list the tabs at the side. In
    /// [`Layout::Sidebar`] it holds the toolbar's parts as well.
    pub(super) fn sidebar(
        &self,
        theme: &Theme,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let everything = self.layout == Layout::Sidebar;
        let left = if window.is_fullscreen() {
            8.0
        } else {
            TRAFFIC_LIGHTS_WIDTH
        };
        let tabs: Vec<_> = self
            .space_tabs()
            .into_iter()
            .map(|index| self.tab(index, true, theme, window, cx))
            .collect();
        let (hover, dim) = (theme.chrome_hover, theme.text_dim);
        let new_tab = div()
            .id("new-tab")
            .h(px(34.0))
            .px(px(12.0))
            .flex()
            .flex_none()
            .items_center()
            .gap(px(8.0))
            .rounded(px(8.0))
            .text_size(px(12.0))
            .text_color(theme.text_2)
            .cursor_pointer()
            .hover(move |style| style.bg(hover))
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.new_tab(window, cx)))
            .child(icon("plus", 14.0, dim))
            .child(self.lang.t("tab.new"));
        let mut bar = div()
            .w(px(SIDEBAR_WIDTH))
            .h_full()
            .flex()
            .flex_col()
            .flex_none()
            .bg(theme.chrome_frame)
            .border_r_1()
            .border_color(theme.border)
            // The traffic lights sit in this row, which is the title bar here.
            .child(
                div()
                    .h(px(STRIP_HEIGHT))
                    .flex()
                    .flex_none()
                    .items_center()
                    .pl(px(left))
                    .pr(px(8.0))
                    .child(title_bar_room("sidebar-empty"))
                    .child(self.spaces_button(theme, cx)),
            );
        if everything {
            bar = bar
                .child(
                    div()
                        .px(px(8.0))
                        .flex()
                        .flex_none()
                        .items_center()
                        .child(self.nav_buttons(theme, cx))
                        .child(div().flex_1())
                        .children(self.window_badge(theme))
                        .child(self.proxy_button.clone())
                        .children(self.profile_menu.clone())
                        .child(self.menu.clone()),
                )
                .child(
                    div()
                        .px(px(8.0))
                        .pt(px(4.0))
                        .pb(px(8.0))
                        .flex_none()
                        .child(self.omnibox(theme, cx)),
                );
        }
        bar = bar.child(
            div()
                .id("side-tabs")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .px(px(8.0))
                .flex()
                .flex_col()
                .gap(px(2.0))
                .children(tabs)
                .child(new_tab),
        );
        if everything {
            bar = bar.child(
                div()
                    .h(px(STRIP_HEIGHT))
                    .px(px(8.0))
                    .flex()
                    .flex_none()
                    .items_center()
                    .border_t_1()
                    .border_color(theme.border)
                    .child(self.ip_badge.clone()),
            );
        }
        bar
    }

    /// The way to the grid view of the spaces.
    fn spaces_button(&self, theme: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        icon_button("spaces", "grid", 28.0, theme).on_click(
            cx.listener(|this, _: &ClickEvent, window, cx| this.toggle_spaces(window, cx)),
        )
    }

    /// One tab: `side` draws it as a row of the sidebar, otherwise as a tab of the strip.
    fn tab(
        &self,
        index: usize,
        side: bool,
        theme: &Theme,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let tab = &self.tabs[index];
        let active = index == self.active;
        let closable = self.tabs.len() > 1;
        let (browser, id) = (cx.entity(), tab.id);
        let (hover, dim) = (theme.chrome_hover, theme.text_dim);
        let label: SharedString = if tab.title.is_empty() {
            self.lang.t("tab.new").into()
        } else {
            tab.title.clone()
        };
        // A title wider than its room is drawn in a box of a set width so GPUI ends it
        // with an ellipsis; one that fits keeps its natural width and the tab shrinks to it.
        let title_width = {
            let run = TextRun {
                len: label.len(),
                font: window.text_style().font(),
                color: theme.text.into(),
                background_color: None,
                underline: None,
                strikethrough: None,
            };
            let line = window
                .text_system()
                .shape_line(label.clone(), px(12.0), &[run], None);
            tab_title_width(f32::from(line.width), side, closable)
        };
        div()
            .id(("tab", index))
            // A sleeping tab is drawn faint: its page loads again when it is picked.
            .when(tab.asleep, |tab| tab.opacity(0.55))
            .h(px(34.0))
            .pl(px(12.0))
            .pr(px(8.0))
            .flex()
            .flex_none()
            .items_center()
            .gap(px(8.0))
            .text_size(px(12.0))
            .cursor_pointer()
            .when(side, |tab| tab.rounded(px(8.0)))
            .when(!side, |tab| {
                tab.min_w(px(120.0)).max_w(px(240.0)).rounded_t(px(8.0))
            })
            .when(active, |tab| {
                tab.bg(theme.chrome_toolbar).text_color(theme.text)
            })
            .when(!active, |tab| {
                tab.text_color(theme.text_2)
                    .hover(move |style| style.bg(hover))
            })
            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                this.select_tab(index, window, cx)
            }))
            // The wheel button closes the tab, as in Chrome.
            .when(closable, |tab| {
                tab.on_mouse_down(
                    MouseButton::Middle,
                    cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                        this.close_tab(index, window, cx)
                    }),
                )
            })
            .on_hover(cx.listener(|this, hovered: &bool, _, _| {
                if *hovered {
                    this.measure_page_memory();
                }
            }))
            .tooltip(move |_, cx| {
                let browser = browser.clone();
                cx.new(|_| TabCard { browser, tab: id }).into()
            })
            .child(match tab.favicon.clone() {
                Some(favicon) => img(favicon).size(px(16.0)).flex_none().into_any_element(),
                None => icon("globe", 16.0, dim).into_any_element(),
            })
            // Right padding keeps the ellipsis off the tab's edge and the close
            // button, so a long title fades out with clear space instead of a hard cut.
            .child(match title_width {
                // A long title is drawn in a box of a set width so GPUI cuts it with an
                // ellipsis. The width goes one level below the flex item: a flex item is
                // measured at its content size first, ignoring its own width, which would
                // shape the title full-length and clip it bare (see bookmark_bar).
                Some(width) => div()
                    .flex_none()
                    .child(div().w(px(width)).pr(px(8.0)).truncate().child(label)),
                // A title that fits grows to fill the tab; there is nothing to cut.
                None => div().flex_1().min_w_0().pr(px(8.0)).truncate().child(label),
            })
            // The agent's mark: a tool is driving this tab.
            .when(self.agent_on(tab), |tab| {
                tab.child(
                    div()
                        .size(px(6.0))
                        .flex_none()
                        .rounded_full()
                        .bg(theme.accent),
                )
            })
            .when(closable, |tab| {
                tab.child(
                    div()
                        .id(("tab-close", index))
                        .size(px(18.0))
                        .flex()
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .rounded_full()
                        .hover(move |style| style.bg(hover))
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            cx.stop_propagation();
                            this.close_tab(index, window, cx);
                        }))
                        .child(icon("close", 11.0, dim)),
                )
            })
            .into_any_element()
    }
}

/// The empty part of the row the traffic lights sit in: a double click zooms the
/// window, as a title bar's does.
fn title_bar_room(id: &'static str) -> impl IntoElement {
    div()
        .id(id)
        .flex_1()
        .h_full()
        .on_click(|event: &ClickEvent, window, _| {
            if event.click_count() == 2 {
                window.titlebar_double_click();
            }
        })
}

/// The card a hovered tab shows, as Chrome's does: the page's title, its site, and
/// the memory it holds. It reads the browser on every draw, so the memory line
/// appears when the measurement the hover asked for arrives.
struct TabCard {
    browser: Entity<Browser>,
    tab: TabId,
}

impl Render for TabCard {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let browser = self.browser.read(cx);
        let theme = Theme::resolve(browser.theme_mode, window.appearance());
        let card = div()
            .w(px(260.0))
            .p(px(10.0))
            .flex()
            .flex_col()
            .gap(px(4.0))
            .rounded(px(8.0))
            .bg(theme.bg)
            .border_1()
            .border_color(theme.border)
            .shadow_md()
            .text_size(px(12.0));
        let Some(tab) = browser.tabs.iter().find(|tab| tab.id == self.tab) else {
            return card;
        };
        let title: SharedString = if tab.title.is_empty() {
            browser.lang.t("tab.new").into()
        } else {
            tab.title.clone()
        };
        let site = url::Url::parse(&tab.url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_else(|| tab.url.clone());
        // A sleeping tab has no page: an older report must not speak for it.
        let memory = (!tab.asleep)
            .then(|| page_bytes(&browser.page_memory, &tab.url))
            .flatten();
        card.child(
            div()
                .text_color(theme.text)
                .font_weight(FontWeight::SEMIBOLD)
                .child(title),
        )
        .child(div().text_color(theme.text_dim).truncate().child(site))
        .children(memory.map(|bytes| {
            div()
                .mt(px(4.0))
                .pt(px(6.0))
                .border_t_1()
                .border_color(theme.border_2)
                .text_color(theme.text_2)
                .child(format!(
                    "{}: {}",
                    browser.lang.t("tab.memory"),
                    megabytes(bytes)
                ))
        }))
    }
}

#[cfg(test)]
mod title_width_tests {
    use super::{SIDEBAR_WIDTH, TAB_MAX_WIDTH, tab_title_budget, tab_title_width};

    #[test]
    fn a_title_that_fits_keeps_its_natural_width() {
        // Narrower than the budget: no set width, the tab shrinks to the title.
        assert_eq!(tab_title_width(40.0, false, true), None);
        assert_eq!(tab_title_width(40.0, true, true), None);
    }

    #[test]
    fn a_long_title_is_boxed_to_the_budget_so_it_ends_in_an_ellipsis() {
        let budget = tab_title_budget(false, true);
        assert_eq!(tab_title_width(10_000.0, false, true), Some(budget));
        // The box leaves the title clear of the tab edge and the close button.
        assert!(budget > 0.0 && budget < TAB_MAX_WIDTH);
    }

    #[test]
    fn a_closable_tab_leaves_the_title_less_room_than_a_lone_tab() {
        assert!(tab_title_budget(false, true) < tab_title_budget(false, false));
        // The sidebar's narrower tab gives the title less room than the strip's.
        assert!(tab_title_budget(true, true) < tab_title_budget(false, true));
        assert_eq!(tab_title_budget(true, true), (SIDEBAR_WIDTH - 16.0) - 70.0);
    }
}
