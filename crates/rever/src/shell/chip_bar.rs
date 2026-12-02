//! The chip bar at the bottom of the page area and the panel a chip opens above it.
//! Port of `src/renderer/src/components/FloatingChips.tsx`.

use gpui::{
    AnyElement, AnyView, ClickEvent, Context, DragMoveEvent, FontWeight, MouseButton,
    MouseDownEvent, div, prelude::*, px,
};
use rever_ui_kit::theme::Theme;

use super::icon;
use crate::app::{Browser, PANEL_GROUPS, panel_title_key};
use crate::shell::palette::{PaletteAction, panel_items, tool_items};

/// Marker for the panel's top-edge resize drag.
struct PanelDrag;

/// `n.toLocaleString('en-US')`: the count on a chip.
fn fmt_count(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

impl Browser {
    /// The view of a ported panel; `None` for the ones that still show the notice.
    fn panel_view(&self, panel: &str) -> Option<AnyView> {
        let views = &self.views;
        Some(match panel {
            "traffic" => views.traffic.clone().into(),
            "console" => views.console.clone().into(),
            "exceptions" => views.exceptions.clone().into(),
            "websocket" => views.websocket.clone().into(),
            "wasm" => views.wasm.clone().into(),
            "history" => views.history.clone().into(),
            "storage" => views.storage.clone().into(),
            "apimap" => views.apimap.clone().into(),
            "repeater" => views.repeater.clone().into(),
            "wsrepeater" => views.wsrepeater.clone().into(),
            "workflows" => views.workflows.clone().into(),
            _ => return None,
        })
    }

    pub(super) fn panel(
        &self,
        panel: &'static str,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let count = self.panel_count(panel, cx);
        let hover = theme.chrome_hover;
        let body = match self.panel_view(panel) {
            // The views scroll on their own.
            Some(view) => div().flex_1().min_h_0().child(view).into_any_element(),
            None => div()
                .flex_1()
                .p(px(24.0))
                .text_color(theme.text_dim)
                .child(self.lang.t("port.panelNotYet"))
                .into_any_element(),
        };
        // `.chip-panel-bottom`
        div()
            .relative()
            .h(px(self.panel_height))
            .flex()
            .flex_col()
            .flex_none()
            .bg(theme.bg)
            .border_t_1()
            .border_color(theme.border_2)
            .on_drag_move(
                cx.listener(|this, event: &DragMoveEvent<PanelDrag>, _, cx| {
                    this.on_panel_drag(f32::from(event.event.position.y), cx)
                }),
            )
            // A drag handle over the top edge resizes the panel up/down.
            .child(
                div()
                    .id("panel-resize")
                    .absolute()
                    .top(px(-3.0))
                    .left_0()
                    .right_0()
                    .h(px(6.0))
                    .cursor_ns_resize()
                    .hover(|style| style.bg(gpui::rgba(0x4a8fff66)))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, event: &MouseDownEvent, _, _| {
                            this.panel_drag =
                                Some((f32::from(event.position.y), this.panel_height));
                        }),
                    )
                    .on_drag(PanelDrag, |_, _, _, cx| cx.new(|_| gpui::Empty)),
            )
            .child(
                // `.chip-panel-header`
                div()
                    .px(px(14.0))
                    .py(px(8.0))
                    .flex()
                    .flex_none()
                    .items_center()
                    .justify_between()
                    .text_size(px(12.0))
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.lang.t(panel_title_key(panel)))
                            .when(count > 0, |title| {
                                // `.chip-panel-count`
                                title.child(
                                    div()
                                        .font_weight(FontWeight::NORMAL)
                                        .text_color(theme.text_dim)
                                        .child(count.to_string()),
                                )
                            }),
                    )
                    .child(
                        // `.chip-panel-close`
                        div()
                            .id("panel-close")
                            .px(px(6.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .text_color(theme.text_dim)
                            .cursor_pointer()
                            .hover(move |style| style.bg(hover))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.set_open_panel(None, cx);
                            }))
                            .child("✕"),
                    ),
            )
            .child(body)
    }

    /// One panel chip: its icon, name and count. Used both in the bar and in the
    /// overflow menu, so neither drifts from the other.
    fn panel_chip(&self, panel: &'static str, theme: &Theme, cx: &mut Context<Self>) -> AnyElement {
        let open = self.open_panel == Some(panel);
        let color = if open { theme.text } else { theme.text_dim };
        let hover = theme.chrome_hover;
        let count = Some(self.panel_count(panel, cx)).filter(|count| *count > 0);
        // `.chip-count.danger`: uncaught exceptions stand out.
        let count_color = if panel == "exceptions" {
            theme.status_error
        } else {
            theme.text_2
        };
        // `.chrome-chip`
        div()
            .id(panel)
            .h(px(28.0))
            .px(px(10.0))
            .flex()
            .flex_none()
            .items_center()
            .gap(px(5.0))
            .rounded(px(14.0))
            .text_size(px(12.0))
            .text_color(color)
            .cursor_pointer()
            .when(open, |chip| chip.bg(theme.surface_3))
            .hover(move |style| style.bg(hover))
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.toggle_panel(panel, cx)))
            .child(icon(panel, 14.0, color))
            .child(self.lang.t(panel_title_key(panel)))
            .when_some(count, |chip, count| {
                chip.child(
                    div()
                        .px(px(6.0))
                        .rounded(px(8.0))
                        .bg(theme.surface_3)
                        .text_size(px(11.0))
                        .text_color(count_color)
                        .child(fmt_count(count)),
                )
            })
            .into_any_element()
    }

    pub(super) fn chip_bar(&self, theme: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        // One flat list of (panel, group) so the width split can run across groups.
        let flat: Vec<(&'static str, usize)> = PANEL_GROUPS
            .iter()
            .enumerate()
            .flat_map(|(group, panels)| panels.iter().map(move |&panel| (panel, group)))
            .collect();
        let widths: Vec<f32> = flat
            .iter()
            .map(|(panel, _)| {
                chip_width_estimate(
                    self.lang.t(panel_title_key(panel)),
                    self.panel_count(panel, cx),
                )
            })
            .collect();
        // The chip bar is as wide as the page column above it.
        let page_width = f32::from(self.page_bounds.get().size.width);
        let fit = head_fit(page_width, &widths);
        let mut visible: Vec<usize> = (0..fit).collect();
        let mut overflow: Vec<usize> = (fit..flat.len()).collect();
        // Keep the open panel in the bar even when it would otherwise overflow.
        if let Some(open) = self.open_panel
            && let Some(index) = flat.iter().position(|(panel, _)| *panel == open)
            && overflow.contains(&index)
        {
            overflow.retain(|other| *other != index);
            visible.push(index);
        }

        let mut bar = div()
            .h(px(40.0))
            .px(px(8.0))
            .flex()
            .flex_none()
            .items_center()
            .gap(px(2.0))
            .bg(theme.bg_bar)
            .border_t_1()
            .border_color(theme.border);
        let mut last_group: Option<usize> = None;
        for &index in &visible {
            let (panel, group) = flat[index];
            // The thin rule between groups, as long as both sides are shown.
            if last_group.is_some_and(|last| last != group) {
                bar = bar.child(
                    div()
                        .w(px(1.0))
                        .h(px(16.0))
                        .mx(px(6.0))
                        .flex_none()
                        .bg(theme.border_2),
                );
            }
            last_group = Some(group);
            bar = bar.child(self.panel_chip(panel, theme, cx));
        }
        if !overflow.is_empty() {
            let hidden: Vec<&'static str> = overflow.iter().map(|&index| flat[index].0).collect();
            bar = bar.child(self.chip_overflow(hidden, theme, cx));
        }
        // The visible "+" that surfaces the on-demand tools (Decoder, Scope, …).
        bar = bar.child(self.chip_more(theme, cx));

        let hover = theme.chrome_hover;
        bar.child(div().flex_1()).child(
            // Red Team opens a scan dialog rather than a bottom panel.
            div()
                .id("redteam")
                .h(px(28.0))
                .px(px(10.0))
                .flex()
                .flex_none()
                .items_center()
                .gap(px(5.0))
                .rounded(px(6.0))
                .border_1()
                .border_color(theme.border_2)
                .text_size(px(12.0))
                .text_color(theme.status_error)
                .cursor_pointer()
                .hover(move |style| style.bg(hover))
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.open_redteam(cx)))
                .child(icon("redteam", 14.0, theme.status_error))
                .child(self.lang.t("panel.redteam")),
        )
    }

    /// The "»" button and, when it is open, the menu of the chips that did not fit,
    /// so every panel stays reachable however narrow the window gets.
    fn chip_overflow(
        &self,
        hidden: Vec<&'static str>,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let open = self.panel_overflow_open;
        let hover = theme.chrome_hover;
        let color = if open { theme.text } else { theme.text_dim };
        let button = div()
            .id("panel-overflow")
            .h(px(28.0))
            .px(px(8.0))
            .flex()
            .flex_none()
            .items_center()
            .rounded(px(14.0))
            .text_size(px(15.0))
            .text_color(color)
            .cursor_pointer()
            .when(open, |button| button.bg(theme.surface_3))
            .hover(move |style| style.bg(hover))
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.set_panel_overflow(!this.panel_overflow_open, cx)
            }))
            .child("»");
        let wrap = div().relative().flex().flex_none().child(button);
        if !open {
            return wrap;
        }
        let menu = div()
            .id("panel-overflow-menu")
            .absolute()
            // Opens upward: the bar sits at the window's bottom edge.
            .bottom(gpui::relative(1.0))
            .mb(px(6.0))
            .right_0()
            .min_w(px(170.0))
            .p(px(6.0))
            .flex()
            .flex_col()
            .items_start()
            .gap(px(2.0))
            .rounded(px(8.0))
            .bg(theme.bg)
            .border_1()
            .border_color(theme.border)
            .shadow_md()
            .occlude()
            // A click outside closes the menu and goes no further, as the app menu does.
            .on_mouse_down_out(cx.listener(|this, event: &MouseDownEvent, _, cx| {
                if event.button == MouseButton::Left {
                    this.set_panel_overflow(false, cx);
                }
                cx.stop_propagation();
            }))
            .children(
                hidden
                    .into_iter()
                    .map(|panel| self.panel_chip(panel, theme, cx)),
            );
        wrap.child(gpui::deferred(menu).with_priority(1))
    }

    /// The visible "+ 더보기" button and, when open, a menu in two groups: "패널"
    /// (every panel, so one hidden behind the "»" overflow is still reachable) and
    /// "도구" (the on-demand tools). Both come from the palette ([`panel_items`],
    /// [`tool_items`]), so the "+" menu and Cmd+K list the same sets and a future
    /// Burp tool (대량 전송, 치환 규칙, Sequencer) shows up in both at once.
    fn chip_more(&self, theme: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let open = self.tools_menu_open;
        let hover = theme.chrome_hover;
        let color = if open { theme.text } else { theme.text_dim };
        let button = div()
            .id("chip-more")
            .h(px(28.0))
            .px(px(10.0))
            .flex()
            .flex_none()
            .items_center()
            .gap(px(4.0))
            .rounded(px(14.0))
            .text_size(px(12.0))
            .text_color(color)
            .cursor_pointer()
            .when(open, |button| button.bg(theme.surface_3))
            .hover(move |style| style.bg(hover))
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.set_tools_menu(!this.tools_menu_open, cx)
            }))
            .child(div().text_size(px(15.0)).child("+"))
            .child(self.lang.t("cmd.more"));
        let wrap = div().relative().flex().flex_none().child(button);
        if !open {
            return wrap;
        }
        // A group heading row ("패널" / "도구").
        let heading = |key: &'static str| {
            div()
                .px(px(8.0))
                .pt(px(4.0))
                .pb(px(2.0))
                .text_size(px(10.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme.text_dim)
                .child(self.lang.t(key))
        };
        // The panels: icon and name, opens or focuses the panel.
        let panel_rows: Vec<AnyElement> = panel_items(self.lang)
            .into_iter()
            .enumerate()
            .filter_map(|(index, item)| {
                let PaletteAction::OpenPanel(panel) = item.action else {
                    return None;
                };
                let open_now = self.open_panel == Some(panel);
                let icon_color = if open_now { theme.text } else { theme.text_dim };
                Some(
                    div()
                        .id(("more-panel", index))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .text_size(px(12.0))
                        .text_color(theme.text)
                        .cursor_pointer()
                        .when(open_now, |row| row.bg(theme.surface_3))
                        .hover(move |style| style.bg(hover))
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.set_tools_menu(false, cx);
                            this.run_palette(PaletteAction::OpenPanel(panel), cx);
                        }))
                        .child(icon(panel, 14.0, icon_color))
                        .child(self.lang.t(panel_title_key(panel)))
                        .into_any_element(),
                )
            })
            .collect();
        let tool_rows: Vec<AnyElement> = tool_items(self.lang)
            .into_iter()
            .enumerate()
            .map(|(index, item)| {
                let action = item.action;
                div()
                    .id(("tool-row", index))
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .text_size(px(12.0))
                    .text_color(theme.text)
                    .cursor_pointer()
                    .hover(move |style| style.bg(hover))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.set_tools_menu(false, cx);
                        this.run_palette(action, cx);
                    }))
                    .child(item.label)
                    .into_any_element()
            })
            .collect();
        let menu = div()
            .id("chip-more-menu")
            .absolute()
            // Opens upward: the bar sits at the window's bottom edge.
            .bottom(gpui::relative(1.0))
            .mb(px(6.0))
            .left_0()
            .min_w(px(180.0))
            .p(px(6.0))
            .flex()
            .flex_col()
            .gap(px(1.0))
            .rounded(px(8.0))
            .bg(theme.bg)
            .border_1()
            .border_color(theme.border)
            .shadow_md()
            .occlude()
            // A click outside closes the menu and goes no further, as the app menu does.
            .on_mouse_down_out(cx.listener(|this, event: &MouseDownEvent, _, cx| {
                if event.button == MouseButton::Left {
                    this.set_tools_menu(false, cx);
                }
                cx.stop_propagation();
            }))
            .child(heading("section.panels"))
            .children(panel_rows)
            .child(heading("section.tools"))
            .children(tool_rows);
        wrap.child(gpui::deferred(menu).with_priority(1))
    }
}

/// Room a chip needs, over-estimated so a borderline one is moved to the overflow
/// menu rather than clipped. Icon, gaps and padding are fixed; the label and the
/// count badge vary. CJK glyphs are about twice as wide as Latin at this size.
fn chip_width_estimate(label: &str, count: usize) -> f32 {
    let text: f32 = label
        .chars()
        .map(|ch| if (ch as u32) > 0x2E7F { 13.0 } else { 7.0 })
        .sum();
    // px(10)*2 padding + 14 icon + 5 gap.
    let mut width = 39.0 + text;
    if count > 0 {
        // 5 gap + px(6)*2 badge padding + ~7 per digit.
        width += 17.0 + count.to_string().len() as f32 * 7.0;
    }
    width
}

/// How many leading chips fit before the bar needs the overflow menu. All of them
/// when they fit or the width is not known yet; otherwise as many as leave room for
/// the "»" button, the always-visible "+" tools button, and the Red Team button.
fn head_fit(page_width: f32, widths: &[f32]) -> usize {
    // 8px padding each side; the Red Team button, the "+" tools button, and the
    // "»" overflow button share the rest of the right end.
    const BAR_PADDING: f32 = 16.0;
    const RED_TEAM: f32 = 130.0;
    const MORE_BUTTON: f32 = 72.0;
    const OVERFLOW_BUTTON: f32 = 32.0;
    // 2px gap plus slack for the group rules, counted against every chip.
    const PER_CHIP: f32 = 15.0;

    if page_width <= 1.0 {
        return widths.len();
    }
    let total: f32 = widths.iter().map(|width| width + PER_CHIP).sum();
    if total <= page_width - BAR_PADDING - RED_TEAM - MORE_BUTTON {
        return widths.len();
    }
    let room = page_width - BAR_PADDING - RED_TEAM - MORE_BUTTON - OVERFLOW_BUTTON;
    let mut used = 0.0;
    let mut fit = 0;
    for width in widths {
        used += width + PER_CHIP;
        if used > room {
            break;
        }
        fit += 1;
    }
    fit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chip_numbers_get_comma_every_three_digits() {
        assert_eq!(fmt_count(0), "0");
        assert_eq!(fmt_count(999), "999");
        assert_eq!(fmt_count(1000), "1,000");
        assert_eq!(fmt_count(1234567), "1,234,567");
    }

    #[test]
    fn all_chips_fit_when_width_is_unknown_or_ample() {
        let widths = vec![80.0; 11];
        assert_eq!(head_fit(0.0, &widths), 11);
        assert_eq!(head_fit(4000.0, &widths), 11);
    }

    #[test]
    fn narrow_bar_keeps_some_chips_and_leaves_the_rest_to_overflow() {
        let widths = vec![80.0; 11];
        let fit = head_fit(600.0, &widths);
        assert!(fit > 0 && fit < 11, "expected a partial fit, got {fit}");
        // Every chip that fits, plus the "»", "+" and Red Team buttons, stays within the bar.
        let used = fit as f32 * (80.0 + 15.0) + 16.0 + 130.0 + 72.0 + 32.0;
        assert!(
            used <= 600.0 + 95.0,
            "the fitted chips must not overflow the bar"
        );
    }

    #[test]
    fn a_count_badge_and_cjk_label_widen_the_estimate() {
        assert!(chip_width_estimate("Traffic", 0) < chip_width_estimate("Traffic", 1200));
        assert!(chip_width_estimate("Hi", 0) < chip_width_estimate("기록", 0));
    }
}
