//! The chip bar at the bottom of the page area and the panel a chip opens above it.
//! Port of `src/renderer/src/components/FloatingChips.tsx`.

use gpui::{
    AnyElement, AnyView, ClickEvent, Context, DragMoveEvent, FontWeight, Hsla, MouseButton,
    MouseDownEvent, div, prelude::*, px, rgb,
};
use rever_ui_kit::theme::Theme;

use super::icon;
use super::redteam::{CRT_GREEN, CRT_PANEL, MONO};
use crate::app::{Browser, PANEL_GROUPS, panel_title_key};
use crate::shell::palette::tool_items;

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

    pub(super) fn chip_bar(
        &self,
        theme: &Theme,
        dark: bool,
        page_width: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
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
        let open = flat
            .iter()
            .position(|(panel, _)| Some(*panel) == self.open_panel);
        let (visible, overflow) = chip_split(page_width, &widths, open);

        let mut bar = chip_row()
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

        let (green, fill, border, hover) = if dark {
            let green = Hsla::from(rgb(CRT_GREEN));
            let panel = Hsla::from(rgb(CRT_PANEL));
            (
                green,
                panel.blend(green.opacity(0.07)),
                panel.blend(green.opacity(0.32)),
                panel.blend(green.opacity(0.16)),
            )
        } else {
            let green = Hsla::from(rgb(0x15_80_3d));
            let fill = Hsla::from(rgb(0xec_fd_f3));
            (
                green,
                fill,
                rgb(0x86_ef_ac).into(),
                fill.blend(green.opacity(0.02)),
            )
        };
        bar.child(div().flex_1()).child(
            div()
                .id("scan")
                .h(px(28.0))
                .px(px(10.0))
                .flex()
                .flex_none()
                .items_center()
                .gap(px(6.0))
                .rounded(px(4.0))
                .border_1()
                .border_color(border)
                .bg(fill)
                .font_family(MONO)
                .font_weight(FontWeight::BOLD)
                .text_size(px(12.0))
                .text_color(green)
                .cursor_pointer()
                .hover(move |style| style.bg(hover))
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.open_scan_tab(cx)))
                .child("❯ scan")
                .child(div().flex_none().w(px(7.0)).h(px(13.0)).bg(green)),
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

    /// The visible "+ 더보기" button and, when open, the "도구" group: the
    /// on-demand tools (Decoder, Scope, Match & Replace, Comparer). It holds tools
    /// only — the panels are reached by their bottom tabs and the "»" overflow.
    /// The rows come from the palette ([`tool_items`]), so the "+" menu and Cmd+K
    /// list the same tools and a new one shows up in both at once.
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
        // The single "도구" group heading.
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
            .child(heading("section.tools"))
            .children(tool_rows);
        wrap.child(gpui::deferred(menu).with_priority(1))
    }
}

// If even the fixed controls do not fit, keep the Scan button at the right edge.
fn chip_row() -> gpui::Div {
    div()
        .h(px(40.0))
        .px(px(8.0))
        .flex()
        .flex_none()
        .items_center()
        .justify_end()
        .gap(px(2.0))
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

/// Keep the open panel if it fits. The other chips take the remaining room in order.
fn chip_split(page_width: f32, widths: &[f32], open: Option<usize>) -> (Vec<usize>, Vec<usize>) {
    // 8px padding each side; the Scan button, the "+" tools button, and the
    // "»" overflow button share the rest of the right end.
    const BAR_PADDING: f32 = 16.0;
    const SCAN_BUTTON: f32 = 90.0;
    const MORE_BUTTON: f32 = 72.0;
    const OVERFLOW_BUTTON: f32 = 32.0;
    // 2px gap plus slack for the group rules, counted against every chip.
    const PER_CHIP: f32 = 15.0;

    let total: f32 = widths.iter().map(|width| width + PER_CHIP).sum();
    let available = page_width - BAR_PADDING - SCAN_BUTTON - MORE_BUTTON;
    if page_width <= 1.0 || total <= available {
        return ((0..widths.len()).collect(), Vec::new());
    }

    let mut room = available - OVERFLOW_BUTTON;
    let pinned = open.filter(|&i| widths[i] + PER_CHIP <= room);
    if let Some(i) = pinned {
        room -= widths[i] + PER_CHIP;
    }
    (0..widths.len()).partition(|&i| {
        if Some(i) == pinned {
            return true;
        }
        room -= widths[i] + PER_CHIP;
        room >= 0.0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[gpui::test]
    fn scan_setup_chip_keeps_the_right_edge_even_if_the_left_controls_overflow(
        cx: &mut gpui::TestAppContext,
    ) {
        use std::{cell::Cell, rc::Rc};
        let cx = cx.add_empty_window();
        for width in [100.0, 420.0, 840.0] {
            let bounds = Rc::new(Cell::new(gpui::Bounds::default()));
            cx.draw(
                gpui::point(px(0.), px(0.)),
                gpui::size(px(width), px(40.)),
                |_, _| {
                    let cell = bounds.clone();
                    chip_row()
                        .w(px(width))
                        .child(div().flex_none().w(px(480.)))
                        .child(div().flex_1())
                        .child(
                            gpui::canvas(move |area, _, _| cell.set(area), |_, _, _, _| {})
                                .flex_none()
                                .w(px(80.))
                                .h(px(28.)),
                        )
                        .into_any_element()
                },
            );
            assert_eq!(bounds.get().right(), px(width - 8.0));
            assert_eq!(bounds.get().size.width, px(80.));
        }
    }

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
        assert_eq!(chip_split(0.0, &widths, None).0.len(), 11);
        assert_eq!(chip_split(4000.0, &widths, None).0.len(), 11);
    }

    #[test]
    fn scan_setup_open_panel_does_not_push_other_chips_off_the_bar() {
        let widths = [
            chip_width_estimate("Traffic", 1234),
            chip_width_estimate("API Map", 0),
            chip_width_estimate("WS Repeater", 0),
        ];
        assert_eq!(chip_split(360.0, &widths, None).0, [0]);
        assert_eq!(chip_split(360.0, &widths, Some(2)), (vec![2], vec![0, 1]));
        for width in [240.0, 360.0, 420.0, 520.0, 840.0] {
            for open in 0..widths.len() {
                let (visible, overflow) = chip_split(width, &widths, Some(open));
                let fixed = 16.0 + 90.0 + 72.0 + if overflow.is_empty() { 0.0 } else { 32.0 };
                let used: f32 = visible.iter().map(|&i| widths[i] + 15.0).sum();
                assert!(used + fixed <= width);
                for i in 0..widths.len() {
                    assert_ne!(visible.contains(&i), overflow.contains(&i));
                }
            }
        }
    }

    #[test]
    fn narrow_bar_keeps_some_chips_and_leaves_the_rest_to_overflow() {
        let widths = vec![80.0; 11];
        let fit = chip_split(600.0, &widths, None).0.len();
        assert!(fit > 0 && fit < 11, "expected a partial fit, got {fit}");
        // Every chip that fits, plus the "»", "+" and Scan buttons, stays within the bar.
        let used = fit as f32 * (80.0 + 15.0) + 16.0 + 90.0 + 72.0 + 32.0;
        assert!(used <= 600.0, "the fitted chips must not overflow the bar");
    }

    #[test]
    fn a_count_badge_and_cjk_label_widen_the_estimate() {
        assert!(chip_width_estimate("Traffic", 0) < chip_width_estimate("Traffic", 1200));
        assert!(chip_width_estimate("Hi", 0) < chip_width_estimate("기록", 0));
    }
}
