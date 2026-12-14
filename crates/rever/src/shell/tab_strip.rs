//! The tabs: one per page and the "+" button, as a strip across the top or as a list
//! in a sidebar. Either one is also the window's title bar, as in Chrome: the traffic
//! lights sit at its left end and its empty part drags the window.

use gpui::{
    AnyElement, ClickEvent, Context, Entity, FontWeight, MouseButton, MouseDownEvent, SharedString,
    TextRun, Window, div, img, prelude::*, px,
};
use rever_ui_kit::theme::Theme;

use super::{icon, icon_button};
use crate::app::{Browser, Layout, TabKind};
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
/// The narrowest a strip tab shrinks to: room for the favicon and the close
/// button with their padding, the title dropped. Below this the strip scrolls.
const TAB_MIN_WIDTH: f32 = 44.0;
/// Below this width a strip tab hides its title and shows the favicon only.
const TAB_TITLE_MIN: f32 = 72.0;
/// The active tab keeps at least this width while the others shrink, so it stays
/// readable, as long as there is room for the rest at their minimum.
const ACTIVE_MIN_WIDTH: f32 = 120.0;
/// Room the "+" new-tab button and the spaces button each take at the strip ends,
/// kept clear when the tabs are sized so they do not push those off the strip.
const STRIP_END_ROOM: f32 = 40.0;

/// How wide each of `n` strip tabs is drawn so they share `available` px, and
/// whether the strip must scroll because even the minimum did not fit. Every tab
/// is clamped to `[TAB_MIN_WIDTH, TAB_MAX_WIDTH]`; when they have shrunk below a
/// comfortable width the active tab (at `active`) keeps `ACTIVE_MIN_WIDTH` while
/// the rest take what is left, never under the minimum. Chrome's tab strip.
fn strip_tab_widths(n: usize, available: f32, active: usize) -> (Vec<f32>, bool) {
    if n == 0 {
        return (Vec::new(), false);
    }
    let n_f = n as f32;
    let share = available / n_f;
    // Plenty of room: cap at the maximum, the empty strip holds the rest.
    if share >= TAB_MAX_WIDTH {
        return (vec![TAB_MAX_WIDTH; n], false);
    }
    // Not even the minimum fits for all: every tab at the minimum, the strip scrolls.
    if share < TAB_MIN_WIDTH {
        return (vec![TAB_MIN_WIDTH; n], true);
    }
    // One tab, or still comfortable: share the width equally.
    if n == 1 || share >= ACTIVE_MIN_WIDTH {
        return (vec![share; n], false);
    }
    // Shrunk below comfort: widen the active tab, split the rest among the others.
    let active_w = ACTIVE_MIN_WIDTH
        .min(available - (n_f - 1.0) * TAB_MIN_WIDTH)
        .max(share);
    let rest = ((available - active_w) / (n_f - 1.0)).max(TAB_MIN_WIDTH);
    let widths = (0..n)
        .map(|index| if index == active { active_w } else { rest })
        .collect();
    (widths, false)
}

/// The room on the strip the tabs share: the window width less the traffic-light
/// inset, the right padding, the two end buttons and the gaps between tabs.
fn strip_available(window_width: f32, left: f32, n: usize) -> f32 {
    let gaps = n.saturating_sub(1) as f32 * 2.0;
    (window_width - left - 8.0 - STRIP_END_ROOM * 2.0 - gaps).max(0.0)
}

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
    tab_title_budget_for(tab_width, closable)
}

/// The title room inside a tab of a given width: the width less the favicon, the
/// gaps, the close button and the padding around them.
fn tab_title_budget_for(tab_width: f32, closable: bool) -> f32 {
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

/// As [`tab_title_width`] but for a strip tab of an explicit computed width.
fn tab_title_width_for(natural: f32, tab_width: f32, closable: bool) -> Option<f32> {
    let budget = tab_title_budget_for(tab_width, closable);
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
        let order = self.space_tabs();
        // The active tab's position within this space, for the width split.
        let active_pos = order
            .iter()
            .position(|&index| index == self.active)
            .unwrap_or(0);
        let window_width: f32 = window.viewport_size().width.into();
        let available = strip_available(window_width, left, order.len());
        let (widths, scroll) = strip_tab_widths(order.len(), available, active_pos);
        let tabs: Vec<_> = order
            .into_iter()
            .zip(widths)
            .map(|(index, width)| self.tab(index, Some(width), theme, window, cx))
            .collect();
        div()
            .h(px(STRIP_HEIGHT))
            .flex()
            .flex_none()
            .items_end()
            .pl(px(left))
            .pr(px(8.0))
            .bg(theme.chrome_frame)
            // The tabs share the strip: they shrink to fit, and only scroll here
            // when even the minimum width did not. The "+" button rides with them.
            .child(
                div()
                    .id("tab-strip-scroll")
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .items_end()
                    .gap(px(2.0))
                    .when(scroll, |row| row.overflow_x_scroll())
                    .children(tabs)
                    .child(div().pb(px(3.0)).pl(px(4.0)).flex_none().child(
                        icon_button("new-tab", "plus", 28.0, theme).on_click(cx.listener(
                            |this, _: &ClickEvent, window, cx| {
                                // A click here is not an empty-area title-bar click: it must
                                // not count as the first half of a window-zoom double-click.
                                this.strip_titlebar_armed = false;
                                this.new_tab(window, cx);
                            },
                        )),
                    ))
                    // The empty rest of the strip: a double click zooms the window.
                    .child(self.title_bar_room("tab-strip-empty", cx)),
            )
            // The way to the grid view of the spaces, always at the right end.
            .child(
                div()
                    .pb(px(3.0))
                    .flex_none()
                    .child(self.spaces_button(theme, cx)),
            )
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
            .map(|index| self.tab(index, None, theme, window, cx))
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
                    .child(self.title_bar_room("sidebar-empty", cx))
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

    /// One tab. `strip_width` is `Some(w)` for a tab of the top strip, drawn at
    /// that computed width; `None` draws it as a row of the sidebar.
    fn tab(
        &self,
        index: usize,
        strip_width: Option<f32>,
        theme: &Theme,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let side = strip_width.is_none();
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
        // Below a width a strip tab hides its title and shows the favicon only;
        // the active one keeps its title (it is widened to stay readable).
        let show_title = strip_width.is_none_or(|width| width >= TAB_TITLE_MIN || active);
        // A title wider than its room is drawn in a box of a set width so GPUI ends it
        // with an ellipsis; one that fits keeps its natural width and the tab shrinks to it.
        let title_width = show_title.then(|| {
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
            let natural = f32::from(line.width);
            match strip_width {
                Some(width) => tab_title_width_for(natural, width, closable),
                None => tab_title_width(natural, side, closable),
            }
        });
        // The close button shows on the sidebar and on wide strip tabs; on a
        // narrow favicon-only tab it shows on the active tab only.
        let show_close = closable && (show_title || active);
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
            .when_some(strip_width, |tab, width| {
                tab.w(px(width)).rounded_t(px(8.0))
            })
            .when(active, |tab| {
                tab.bg(theme.chrome_toolbar).text_color(theme.text)
            })
            .when(!active, |tab| {
                tab.text_color(theme.text_2)
                    .hover(move |style| style.bg(hover))
            })
            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                // A click on a tab is not an empty-area title-bar click (a tab can
                // shift under the cursor as others open), so clear the zoom arm.
                this.strip_titlebar_armed = false;
                this.select_tab(index, window, cx);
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
                None if tab.kind == TabKind::Client => icon("client", 16.0, dim).into_any_element(),
                None if tab.kind == TabKind::Scan => icon("shield", 16.0, dim).into_any_element(),
                None => icon("globe", 16.0, dim).into_any_element(),
            })
            // The title, unless the tab is too narrow and shows its favicon only.
            // Right padding keeps the ellipsis off the tab's edge and the close
            // button, so a long title fades out with clear space instead of a hard cut.
            .when_some(title_width, move |tab, inner| {
                tab.child(match inner {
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
            .when(show_close, |tab| {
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

/// Whether an empty-strip click of this `click_count` should zoom the window, and
/// the armed state to carry to the next click. A title-bar double-click only zooms
/// when its first click also landed on the empty area (`armed`): GPUI's click_count
/// is the OS count by screen position, so a double-click that began on the "+"
/// button or a tab — which then shifted the layout, exposing the empty area under
/// the second click — would otherwise reach the zoom. The "+" and tab handlers
/// clear `armed`, so only a genuine empty-area double-click zooms.
fn titlebar_zoom(click_count: usize, armed: bool) -> (bool, bool) {
    (click_count >= 2 && armed, click_count == 1)
}

impl Browser {
    /// The empty part of the row the traffic lights sit in: a double click zooms
    /// the window, as a title bar's does, but only when the first click of the
    /// pair landed here too (see [`titlebar_zoom`]).
    fn title_bar_room(&self, id: &'static str, cx: &mut Context<Self>) -> impl IntoElement {
        div().id(id).flex_1().h_full().on_click(cx.listener(
            |this, event: &ClickEvent, window, _| {
                let (zoom, armed) = titlebar_zoom(event.click_count(), this.strip_titlebar_armed);
                this.strip_titlebar_armed = armed;
                if zoom {
                    window.titlebar_double_click();
                }
            },
        ))
    }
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

#[cfg(test)]
mod strip_width_tests {
    use super::{ACTIVE_MIN_WIDTH, TAB_MAX_WIDTH, TAB_MIN_WIDTH, strip_tab_widths};

    #[test]
    fn plenty_of_room_caps_each_tab_at_the_maximum_without_scrolling() {
        let (widths, scroll) = strip_tab_widths(10, 4000.0, 0);
        assert_eq!(widths, vec![TAB_MAX_WIDTH; 10]);
        assert!(!scroll);
    }

    #[test]
    fn tabs_shrink_to_share_the_width_and_never_below_the_minimum() {
        let (widths, scroll) = strip_tab_widths(10, 1000.0, 0);
        assert!(!scroll);
        assert_eq!(widths.len(), 10);
        // Every tab is within bounds and the total fits the available width.
        assert!(
            widths
                .iter()
                .all(|&w| (TAB_MIN_WIDTH..=TAB_MAX_WIDTH).contains(&w))
        );
        let total: f32 = widths.iter().sum();
        assert!(total <= 1000.0 + 0.5, "tabs must fit the available width");
    }

    #[test]
    fn the_active_tab_stays_wider_when_tabs_have_shrunk_below_comfort() {
        // 1000px over 10 tabs is ~100px each, below the comfortable width.
        let (widths, _) = strip_tab_widths(10, 1000.0, 3);
        assert!(widths[3] >= ACTIVE_MIN_WIDTH);
        assert!(
            widths[3] > widths[0],
            "the active tab must be wider than the rest"
        );
    }

    #[test]
    fn below_the_minimum_every_tab_is_minimum_and_the_strip_scrolls() {
        let (widths, scroll) = strip_tab_widths(10, 300.0, 0);
        assert_eq!(widths, vec![TAB_MIN_WIDTH; 10]);
        assert!(scroll);
    }

    #[test]
    fn no_tabs_or_a_lone_tab_are_handled() {
        assert_eq!(strip_tab_widths(0, 1000.0, 0), (Vec::new(), false));
        let (widths, scroll) = strip_tab_widths(1, 1000.0, 0);
        assert_eq!(widths, vec![TAB_MAX_WIDTH]);
        assert!(!scroll);
    }
}

#[cfg(test)]
mod titlebar_zoom_tests {
    use super::titlebar_zoom;

    #[test]
    fn a_first_click_on_the_empty_area_arms_but_does_not_zoom() {
        assert_eq!(titlebar_zoom(1, false), (false, true));
    }

    #[test]
    fn a_double_click_zooms_only_when_the_first_click_was_on_the_empty_area() {
        // Armed: the first click of the pair landed here too → zoom.
        assert_eq!(titlebar_zoom(2, true), (true, false));
        // Not armed: the first click landed on the "+" button or a tab (which
        // shifted the layout), so the second click here must not zoom.
        assert_eq!(titlebar_zoom(2, false), (false, false));
    }

    #[test]
    fn a_triple_click_while_armed_still_counts_as_a_double_click_zoom() {
        assert_eq!(titlebar_zoom(3, true), (true, false));
    }
}
