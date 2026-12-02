//! The chip bar at the bottom of the page area and the panel a chip opens above it.
//! Port of `src/renderer/src/components/FloatingChips.tsx`.

use gpui::{
    AnyElement, AnyView, ClickEvent, Context, DragMoveEvent, FontWeight, MouseButton,
    MouseDownEvent, div, prelude::*, px,
};
use rever_ui_kit::theme::Theme;

use super::icon;
use crate::app::{Browser, DEFAULT_VISIBLE, PANEL_SECTIONS, all_panels, panel_title_key};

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

        // Which chips sit in the bar, and which fold into the "»" menu.
        let (visible, hidden, grouped) = self.chip_split(cx);
        let mut last_section: Option<usize> = None;
        for &panel in &visible {
            // In flat mode a thin rule separates one section from the next.
            let section = section_of(panel);
            if last_section.is_some_and(|last| last != section) {
                bar = bar.child(
                    div()
                        .w(px(1.0))
                        .h(px(16.0))
                        .mx(px(6.0))
                        .flex_none()
                        .bg(theme.border_2),
                );
            }
            last_section = Some(section);
            bar = bar.child(self.panel_chip(panel, theme, cx));
        }
        if !hidden.is_empty() {
            bar = bar.child(self.chip_overflow(hidden, grouped, theme, cx));
        }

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

    /// Which panels sit in the bar and which fold into the overflow menu, plus
    /// whether the menu groups them by section. Grouped mode (the default) shows
    /// a small fixed set and folds the rest, so the strip stays short however
    /// wide the window is; flat mode falls back to the old width-driven split.
    fn chip_split(&self, cx: &mut Context<Self>) -> (Vec<&'static str>, Vec<&'static str>, bool) {
        if self.flat_strip {
            let order: Vec<&'static str> = all_panels().collect();
            let widths: Vec<f32> = order
                .iter()
                .map(|panel| {
                    chip_width_estimate(
                        self.lang.t(panel_title_key(panel)),
                        self.panel_count(panel, cx),
                    )
                })
                .collect();
            let page_width = f32::from(self.page_bounds.get().size.width);
            let fit = head_fit(page_width, &widths);
            let mut visible: Vec<&'static str> = order[..fit].to_vec();
            let mut hidden: Vec<&'static str> = order[fit..].to_vec();
            // Keep the open panel in the bar even when it would otherwise overflow.
            if let Some(open) = self.open_panel
                && let Some(at) = hidden.iter().position(|panel| *panel == open)
            {
                hidden.remove(at);
                visible.push(open);
            }
            return (visible, hidden, false);
        }
        // Grouped mode: the default-visible watch panels, plus the open panel.
        let mut visible: Vec<&'static str> = DEFAULT_VISIBLE.to_vec();
        if let Some(open) = self.open_panel
            && !visible.contains(&open)
        {
            visible.push(open);
        }
        let hidden: Vec<&'static str> = all_panels()
            .filter(|panel| !visible.contains(panel))
            .collect();
        (visible, hidden, true)
    }

    /// The "»" button and, when it is open, the menu of the panels not in the
    /// bar, so every panel stays reachable. `grouped` lists them under their
    /// section headings; otherwise it is one flat list (the narrow-window split).
    fn chip_overflow(
        &self,
        hidden: Vec<&'static str>,
        grouped: bool,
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
            }));
        let menu = if grouped {
            // One block per section: a heading, then that section's hidden chips.
            let mut menu = menu;
            for &(label_key, panels) in PANEL_SECTIONS {
                let in_section: Vec<&'static str> = panels
                    .iter()
                    .copied()
                    .filter(|panel| hidden.contains(panel))
                    .collect();
                if in_section.is_empty() {
                    continue;
                }
                menu = menu
                    .child(
                        div()
                            .px(px(8.0))
                            .pt(px(6.0))
                            .pb(px(2.0))
                            .text_size(px(10.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.text_dim)
                            // label_key is &&str from the const; t wants &'static str.
                            .child(self.lang.t(label_key)),
                    )
                    .children(
                        in_section
                            .into_iter()
                            .map(|panel| self.panel_chip(panel, theme, cx)),
                    );
            }
            menu
        } else {
            menu.children(
                hidden
                    .into_iter()
                    .map(|panel| self.panel_chip(panel, theme, cx)),
            )
        };
        wrap.child(gpui::deferred(menu).with_priority(1))
    }
}

/// The index of the section a panel belongs to, for the dividers in flat mode.
fn section_of(panel: &str) -> usize {
    PANEL_SECTIONS
        .iter()
        .position(|(_, panels)| panels.contains(&panel))
        .unwrap_or(0)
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
/// the "»" button and the Red Team button at the right end.
fn head_fit(page_width: f32, widths: &[f32]) -> usize {
    // 8px padding each side; the Red Team button and the "»" button at the right end.
    const BAR_PADDING: f32 = 16.0;
    const RED_TEAM: f32 = 130.0;
    const OVERFLOW_BUTTON: f32 = 32.0;
    // 2px gap plus slack for the group rules, counted against every chip.
    const PER_CHIP: f32 = 15.0;

    if page_width <= 1.0 {
        return widths.len();
    }
    let total: f32 = widths.iter().map(|width| width + PER_CHIP).sum();
    if total <= page_width - BAR_PADDING - RED_TEAM {
        return widths.len();
    }
    let room = page_width - BAR_PADDING - RED_TEAM - OVERFLOW_BUTTON;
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
        // Every chip that fits, plus the "»" and Red Team buttons, stays within the bar.
        let used = fit as f32 * (80.0 + 15.0) + 16.0 + 130.0 + 32.0;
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
