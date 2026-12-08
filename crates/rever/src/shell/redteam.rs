//! The Red Team scan dialog — a movable popup ported from the renderer's
//! `ScanPopup.tsx`: pick a target, page budget and intensity, then Start hands
//! the run to the scan orchestrator. While it runs the config rows collapse to
//! a stats line (pages / findings / elapsed); the finished report opens in its
//! own window (`shell::report`), with Copy / Save / Send-to-chat here.
//!
//! The panel wears a fixed "Green CRT" terminal skin (black ground, green
//! phosphor, DOS monospace, an ASCII `REVER / REDTEAM` banner that types in
//! line by line when a scan starts). The skin stays dark in both themes.

use gpui::{
    Animation, AnimationExt, AnyElement, ClickEvent, Context, Div, DragMoveEvent, FontWeight, Hsla,
    MouseButton, MouseDownEvent, div, prelude::*, px, relative, rgb,
};
use std::time::Duration;

use rever_ui_kit::theme::Theme;

use crate::app::Browser;

/// Marker for the dialog's header move-drag.
struct RedteamDrag;

/// Marker for the dialog's bottom-right resize-drag.
struct RedteamResize;

// ── Green CRT skin ────────────────────────────────────────────────────────
// Fixed light-on-dark phosphor palette; the dialog stays dark in both themes.
const CRT_BG: u32 = 0x07_08_0b;
const CRT_PANEL: u32 = 0x0c_0f_14;
const CRT_PANEL_2: u32 = 0x11_15_1c;
const CRT_EDGE: u32 = 0x1d_24_30;
const CRT_FG: u32 = 0xc9_d4_e3;
const CRT_DIM: u32 = 0x5b_6b_80;
const CRT_FAINT: u32 = 0x38_41_4f;
const CRT_GREEN: u32 = 0x39_ff_14;
const CRT_VULN: u32 = 0xff_4d_4d;
const CRT_INFO: u32 = 0x5c_c8_ff;
const CRT_TOOL: u32 = 0xb6_bd_c8;
const CRT_HOVER: u32 = 0x16_1c_18;
/// DOS-terminal feel: Menlo, the macOS monospace the rest of the app already
/// uses (no bundled font asset). The generic "monospace" is not resolved by
/// GPUI here and falls back to a proportional face, which breaks the banner's
/// column alignment.
const MONO: &str = "Menlo";

/// figlet "REVER" (green phosphor line of the banner).
const BANNER_R: [&str; 7] = [
    "  ######## ######## ##     ## ######## ########",
    " ##     ## ##       ##     ## ##       ##     ##",
    " ##     ## ##       ##     ## ##       ##     ##",
    "  ######## ######   ##     ## ######   ########",
    "   ##   ## ##        ##   ##  ##       ##   ##",
    "  ##    ## ##         ## ##   ##       ##    ##",
    " ##     ## ########    ###    ######## ##     ##",
];

/// figlet "REDTEAM" (red line of the banner).
const BANNER_RT: [&str; 7] = [
    "########  ######## ########     ######## ########    ###    ##     ##",
    "##     ## ##       ##     ##       ##    ##         ## ##   ###   ###",
    "##     ## ##       ##     ##       ##    ##        ##   ##  #### ####",
    "########  ######   ##     ##       ##    ######   ##     ## ## ### ##",
    "##   ##   ##       ##     ##       ##    ##       ######### ##     ##",
    "##    ##  ##       ##     ##       ##    ##       ##     ## ##     ##",
    "##     ## ######## ########        ##    ######## ##     ## ##     ##",
];

/// `MM:SS`, the log's timestamp and the stats row's clock.
fn mmss(secs: u32) -> String {
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

// The diagonal slash cut carved through the banner glyphs, echoing the logo
// (resources/icon.svg: a -32° slash sliced across the reversed R). The phase is
// the projection of a glyph cell onto the slash normal, in pixels: a Menlo cell
// at 9px is ~5.4px wide and ~9px tall, so sin(32°)·5.4 and cos(32°)·9.
const SLASH_COL: f32 = 2.862;
const SLASH_ROW: f32 = 7.632;
/// Where the slash crosses, and the half-width of the cut (in the same pixels).
/// Only the green REVER word carries the cut, as a thin hairline through its
/// centre; REDTEAM stays whole. A wider cut on REDTEAM had blanked its glyphs
/// to the point the word could not be read, so the cut moved to REVER and
/// shrank to a sliver that nicks the negative space between letters.
const SLASH_C: f32 = 88.0;
const SLASH_W: f32 = 2.2;

/// One banner row with the diagonal slash carved out of its glyphs: a `#` that
/// falls inside the slash band becomes a space, so the cut reads as negative
/// space without disturbing the monospace column alignment.
fn slash_row(line: &str, row: usize) -> String {
    line.chars()
        .enumerate()
        .map(|(col, ch)| {
            let phase = SLASH_COL * col as f32 + SLASH_ROW * row as f32;
            if ch == '#' && (phase - SLASH_C).abs() < SLASH_W {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

/// The ASCII banner with only its first `visible` lines printed (the rest not
/// yet typed). `visible >= 14` shows the whole thing.
fn banner(visible: usize) -> Div {
    let mut col = div()
        .flex()
        .flex_col()
        .w_full()
        // Centre the banner in the panel; each word centres on the same axis.
        .items_center()
        .font_family(MONO)
        .text_size(px(9.0))
        .line_height(relative(1.0))
        .pb(px(8.0))
        .mb(px(2.0))
        .border_b_1()
        .border_color(rgb(CRT_FAINT));
    // The thin diagonal slash crosses REVER; REDTEAM stays whole.
    for (i, line) in BANNER_R.iter().enumerate() {
        if i < visible {
            col = col.child(
                div()
                    .whitespace_nowrap()
                    .text_color(rgb(CRT_GREEN))
                    .child(slash_row(line, i)),
            );
        }
    }
    // REDTEAM reads cleanly; its first row carries the vertical gap between the
    // two words.
    for (i, line) in BANNER_RT.iter().enumerate() {
        if BANNER_R.len() + i < visible {
            col = col.child(
                div()
                    .whitespace_nowrap()
                    .when(i == 0, |row| row.mt(px(6.0)))
                    .text_color(rgb(CRT_VULN))
                    .child(*line),
            );
        }
    }
    col
}

impl Browser {
    /// The risk colour + label key for a scan intensity.
    fn risk(&self, intensity: &str, _theme: &Theme) -> (Hsla, &'static str) {
        match intensity {
            "readonly" => (rgb(0x5f_d0_7a).into(), "scan.risk.safe"),
            "probe" => (rgb(0xe0_a3_3e).into(), "scan.risk.caution"),
            _ => (rgb(CRT_VULN).into(), "scan.risk.danger"),
        }
    }

    pub(super) fn redteam_dialog(
        &self,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        if !self.redteam_open {
            return None;
        }
        let lang = self.lang;
        let (rx, ry) = self.redteam_pos;
        let hover = rgb(CRT_HOVER);
        let running = self.redteam_running;
        let scan = self.scan.as_ref();

        // One intensity button: a risk dot + label, highlighted when selected.
        let intensity_btn =
            |level: &'static str, label_key: &'static str, color: u32, cx: &mut Context<Self>| {
                let selected = self.redteam_intensity == level;
                let dot: Hsla = if level == "redteam" {
                    rgb(CRT_VULN).into()
                } else {
                    rgb(color).into()
                };
                div()
                    .id(level)
                    .px(px(8.0))
                    .py(px(3.0))
                    .flex()
                    .items_center()
                    .gap(px(5.0))
                    .rounded(px(5.0))
                    .border_1()
                    .border_color(if selected {
                        rgb(CRT_GREEN)
                    } else {
                        rgb(CRT_EDGE)
                    })
                    .text_color(if selected { rgb(CRT_FG) } else { rgb(CRT_DIM) })
                    .when(selected, |b| b.bg(rgb(CRT_PANEL_2)))
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.set_redteam_intensity(level, cx)
                    }))
                    .child(div().w(px(7.0)).h(px(7.0)).rounded(px(7.0)).bg(dot))
                    .child(lang.t(label_key))
            };

        let (risk_color, risk_key) = self.risk(self.redteam_intensity, theme);

        // A small bordered action button (Copy, Save, Send to chat).
        let action_btn = |id: &'static str, label: &str| {
            div()
                .id(id)
                .px(px(10.0))
                .py(px(4.0))
                .rounded(px(5.0))
                .border_1()
                .border_color(rgb(CRT_EDGE))
                .text_size(px(12.0))
                .text_color(rgb(CRT_FG))
                .cursor_pointer()
                .hover(move |s| s.bg(hover))
                .child(label.to_owned())
        };

        // CRT titlebar: traffic-light dots, the green "rever redteam" identity,
        // a running badge, and the close button. The whole bar is the drag grip.
        let dot = |color: u32| {
            div()
                .w(px(10.0))
                .h(px(10.0))
                .rounded(px(10.0))
                .bg(rgb(color))
        };
        let header = div()
            .id("redteam-header")
            .flex()
            .items_center()
            .gap(px(8.0))
            .px(px(12.0))
            .py(px(8.0))
            .bg(rgb(CRT_PANEL_2))
            .border_b_1()
            .border_color(rgb(CRT_EDGE))
            .font_family(MONO)
            .cursor(gpui::CursorStyle::OpenHand)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, event: &MouseDownEvent, _, _| {
                    this.redteam_drag = Some((
                        f32::from(event.position.x) - this.redteam_pos.0,
                        f32::from(event.position.y) - this.redteam_pos.1,
                    ));
                }),
            )
            .on_drag(RedteamDrag, |_, _, _, cx| cx.new(|_| gpui::Empty))
            .child(
                div()
                    .flex()
                    .gap(px(6.0))
                    .child(dot(0xff_5f_57))
                    .child(dot(0xfe_bc_2e))
                    .child(dot(0x28_c8_40)),
            )
            .child(
                div()
                    .flex_1()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(CRT_GREEN))
                    .child("▌ rever redteam"),
            )
            .when(running, |header| {
                header.child(
                    div()
                        .text_size(px(11.0))
                        .text_color(rgb(CRT_GREEN))
                        .child(format!("◉ {}", lang.t("scan.panel.running"))),
                )
            })
            .child(
                div()
                    .id("redteam-close")
                    .px(px(6.0))
                    .rounded(px(4.0))
                    .text_color(rgb(CRT_DIM))
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.close_redteam(cx)))
                    .child("✕"),
            );

        // ── Config (idle or after a finished run) / stats (while running) ──────
        let top: AnyElement = if running {
            let (pages_seen, findings, elapsed) = scan.map_or((0, 0, 0), |scan| {
                (scan.pages_seen(), scan.findings, scan.elapsed_secs())
            });
            let stat = |dim: &str, value: String| {
                div()
                    .flex()
                    .items_baseline()
                    .gap(px(4.0))
                    .child(div().text_color(rgb(CRT_DIM)).child(dim.to_owned()))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(CRT_GREEN))
                            .child(value),
                    )
            };
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(px(14.0))
                .font_family(MONO)
                .child(stat(
                    lang.t("scan.panel.pages"),
                    format!("{pages_seen}/{}", self.redteam_pages),
                ))
                .child(stat(lang.t("scan.panel.findings"), findings.to_string()))
                .child(div().text_color(rgb(CRT_DIM)).child(mmss(elapsed)))
                .child(div().flex_1())
                .child(
                    div()
                        .id("redteam-stop")
                        .px(px(12.0))
                        .py(px(5.0))
                        .rounded(px(6.0))
                        .border_1()
                        .border_color(rgb(CRT_VULN))
                        .text_color(rgb(CRT_VULN))
                        .font_weight(FontWeight::SEMIBOLD)
                        .cursor_pointer()
                        .hover(move |s| s.bg(hover))
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.stop_redteam(cx)))
                        .child(format!("■ {}", lang.t("scan.panel.stop"))),
                )
                .into_any_element()
        } else {
            let target_row = div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .text_color(rgb(CRT_DIM))
                        .child(lang.t("scan.panel.target")),
                )
                .child(div().flex_1().child(self.views.redteam_target.clone()))
                .child(
                    div()
                        .text_color(rgb(CRT_DIM))
                        .child(lang.t("scan.bar.pages")),
                )
                .child(div().w(px(54.0)).child(self.views.redteam_pages.clone()))
                .child(
                    div()
                        .id("redteam-start")
                        .px(px(14.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(rgb(CRT_GREEN))
                        .text_color(rgb(CRT_BG))
                        .font_weight(FontWeight::SEMIBOLD)
                        .cursor_pointer()
                        .hover(move |s| s.opacity(0.9))
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.start_redteam(cx)))
                        .child(format!("▶ {}", lang.t("scan.panel.start"))),
                );

            let intensity_row = div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .text_color(rgb(CRT_DIM))
                        .child(lang.t("scan.panel.intensity")),
                )
                .child(intensity_btn(
                    "readonly",
                    "scan.panel.intensity.readonly",
                    0x5f_d0_7a,
                    cx,
                ))
                .child(intensity_btn(
                    "probe",
                    "scan.panel.intensity.probe",
                    0xe0_a3_3e,
                    cx,
                ))
                .child(intensity_btn(
                    "redteam",
                    "scan.panel.intensity.redteam",
                    0,
                    cx,
                ))
                // The scan's model chip; the sessions spawn on this model.
                .child(self.scan_model_picker.clone());

            let risk_row = div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .text_color(rgb(CRT_DIM))
                        .child(lang.t("scan.panel.risk")),
                )
                .child(div().w(px(8.0)).h(px(8.0)).rounded(px(8.0)).bg(risk_color))
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(risk_color)
                        .child(lang.t(risk_key)),
                );

            div()
                .flex()
                .flex_none()
                .flex_col()
                .gap(px(10.0))
                .child(target_row)
                .child(intensity_row)
                .child(risk_row)
                .into_any_element()
        };

        // ── The finished report: open it in its own window, or hand it over ───
        let actions: Option<AnyElement> = if !running {
            scan.map(|scan| {
                if scan.report.is_empty() {
                    return div()
                        .text_color(rgb(CRT_DIM))
                        .child(lang.t("scan.report.empty"))
                        .into_any_element();
                }
                let report = scan.report.clone();
                let copy_text = report.clone();
                let draft_text = report.clone();
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .pt(px(2.0))
                    .child(
                        div()
                            .id("redteam-report")
                            .px(px(12.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
                            .bg(rgb(CRT_GREEN))
                            .text_color(rgb(CRT_BG))
                            .font_weight(FontWeight::SEMIBOLD)
                            .cursor_pointer()
                            .hover(move |s| s.opacity(0.9))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.open_report_window(cx)
                            }))
                            .child(lang.t("scan.panel.report")),
                    )
                    .child(
                        action_btn("redteam-copy", lang.t("scan.panel.copy")).on_click(
                            cx.listener(move |_, _: &ClickEvent, _, cx| {
                                cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                    copy_text.clone(),
                                ));
                            }),
                        ),
                    )
                    .child(
                        action_btn("redteam-save", lang.t("scan.panel.save")).on_click(
                            cx.listener(move |this, _: &ClickEvent, _, _| {
                                if let Some(scan) = this.scan.as_ref()
                                    && let Ok(path) = crate::shell::report::save_report_markdown(
                                        scan.target(),
                                        &scan.report,
                                    )
                                {
                                    #[cfg(target_os = "macos")]
                                    std::process::Command::new("open")
                                        .arg("-R")
                                        .arg(&path)
                                        .spawn()
                                        .ok();
                                }
                            }),
                        ),
                    )
                    .child(
                        action_btn("redteam-send", lang.t("scan.panel.sendChat")).on_click(
                            cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.push_draft(&draft_text, cx);
                                this.close_redteam(cx);
                            }),
                        ),
                    )
                    .into_any_element()
            })
        } else {
            None
        };

        // ── Terminal-style activity log, collapsible like the TS popup ─────────
        // Green-phosphor palette, fixed dark regardless of theme.
        let mut lines: Vec<AnyElement> = Vec::new();
        if let Some(scan) = scan {
            for line in &scan.log {
                // A tool line whose text is a bare shell command reads with a `$`
                // prompt; every other action reads with a `›`, like a CLI.
                let is_cmd =
                    matches!(line.kind, crate::scan::LineKind::Tool) && line.text.starts_with("$ ");
                let (glyph, color) = match line.kind {
                    crate::scan::LineKind::Phase => ("»", rgb(CRT_GREEN)),
                    _ if is_cmd => ("$", rgb(CRT_GREEN)),
                    crate::scan::LineKind::Tool => ("›", rgb(CRT_INFO)),
                    crate::scan::LineKind::Finding => ("+", rgb(CRT_GREEN)),
                    crate::scan::LineKind::Error => ("✕", rgb(CRT_VULN)),
                };
                let body = if is_cmd {
                    line.text[2..].to_owned()
                } else {
                    line.text.clone()
                };
                let tag = line
                    .tab
                    .as_ref()
                    .map(|tab| format!("[{tab}]"))
                    .unwrap_or_default();
                lines.push(
                    div()
                        .flex()
                        .items_start()
                        .gap(px(6.0))
                        .child(
                            div()
                                .flex_none()
                                .text_color(rgb(CRT_DIM))
                                .child(mmss(line.at)),
                        )
                        .child(div().flex_none().text_color(color).child(glyph))
                        .when(!tag.is_empty(), |row| {
                            row.child(
                                div()
                                    .flex_none()
                                    .max_w(px(110.0))
                                    .truncate()
                                    .text_color(rgb(0x6a_8f_6a))
                                    .child(tag),
                            )
                        })
                        .child(
                            div()
                                .flex_1()
                                .text_color(match line.kind {
                                    crate::scan::LineKind::Tool => rgb(CRT_TOOL),
                                    _ => color,
                                })
                                .line_height(relative(1.4))
                                .child(body),
                        )
                        .into_any_element(),
                );
            }
            // A live, blinking prompt caret at the foot of the log.
            lines.push(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(div().flex_none().text_color(rgb(CRT_GREEN)).child("$"))
                    .child(div().text_color(rgb(CRT_GREEN)).child("█").with_animation(
                        "redteam-cursor",
                        Animation::new(Duration::from_millis(1060)).repeat(),
                        |el, delta| el.opacity(if delta < 0.5 { 1.0 } else { 0.0 }),
                    ))
                    .into_any_element(),
            );
        }
        let log_open = self.redteam_log_open;
        let log_count = scan.map_or(0, |scan| scan.log.len());
        let log_section = scan
            .filter(|scan| !scan.log.is_empty())
            .map(|_| {
                div()
                    .id("redteam-log")
                    // As tall as its lines. Once the dialog is at its maximum height the
                    // box gives way and scrolls instead.
                    .overflow_y_scroll()
                    .track_scroll(&self.redteam_log_scroll)
                    .p(px(8.0))
                    .rounded(px(6.0))
                    .bg(rgb(CRT_PANEL))
                    .text_size(px(11.0))
                    .font_family(MONO)
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .children(lines)
            })
            .map(|body| {
                div()
                    .flex()
                    .flex_col()
                    // May shrink below its log, so the log box is what gives way.
                    .min_h_0()
                    .gap(px(4.0))
                    .child(
                        div()
                            .id("redteam-log-toggle")
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .text_size(px(11.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(CRT_DIM))
                            .cursor_pointer()
                            .hover(move |s| s.opacity(0.8))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.redteam_log_open = !this.redteam_log_open;
                                cx.notify();
                            }))
                            .child(if log_open { "▾" } else { "▸" })
                            .child(lang.t("scan.panel.log"))
                            .child(
                                div()
                                    .text_color(rgb(CRT_DIM))
                                    .child(format!("({log_count})")),
                            ),
                    )
                    .when(log_open, |section| section.child(body))
            });

        // The banner heads the terminal screen and types in line by line on
        // open (a one-shot ~1.6s reveal, self-driven by the animation frame
        // request). The animation state is keyed by the element id, so it plays
        // once each time the dialog is opened and then stands fully printed;
        // reopening the dialog replays it.
        let total = BANNER_R.len() + BANNER_RT.len();
        let banner_el: AnyElement = banner(total)
            .with_animation(
                "redteam-banner",
                Animation::new(Duration::from_millis(1600)),
                move |_, delta| banner(((delta * total as f32).ceil() as usize).max(1)),
            )
            .into_any_element();

        let dialog = div()
            .absolute()
            .left(px(rx))
            .top(px(ry))
            .w(px(self.redteam_w))
            // As tall as its content (the config rows plus the open log). Past 70% of
            // the window the log box scrolls instead of the dialog growing.
            .max_h(relative(0.7))
            .occlude()
            .flex()
            .flex_col()
            .bg(rgb(CRT_BG))
            .border_1()
            .border_color(rgb(CRT_EDGE))
            .rounded(px(8.0))
            .shadow_lg()
            .text_size(px(12.0))
            .text_color(rgb(CRT_FG))
            .font_family(MONO)
            .on_drag_move(
                cx.listener(|this, event: &DragMoveEvent<RedteamDrag>, _, cx| {
                    this.on_redteam_drag(
                        f32::from(event.event.position.x),
                        f32::from(event.event.position.y),
                        cx,
                    )
                }),
            )
            .on_drag_move(
                cx.listener(|this, event: &DragMoveEvent<RedteamResize>, _, cx| {
                    this.on_redteam_resize(f32::from(event.event.position.x), cx);
                }),
            )
            .child(header)
            .child(
                div()
                    .id("redteam-body")
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .flex_col()
                    .gap(px(10.0))
                    .overflow_y_scroll()
                    .p(px(12.0))
                    .child(banner_el)
                    .child(top)
                    .children(actions)
                    .children(log_section),
            )
            // Bottom-right corner: drag to resize the width; the height follows the content.
            .child(
                div()
                    .id("redteam-resize")
                    .absolute()
                    .bottom_0()
                    .right_0()
                    .w(px(14.0))
                    .h(px(14.0))
                    .cursor(gpui::CursorStyle::ResizeUpLeftDownRight)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, event: &MouseDownEvent, _, _| {
                            this.redteam_size_drag =
                                Some((f32::from(event.position.x), this.redteam_w));
                        }),
                    )
                    .on_drag(RedteamResize, |_, _, _, cx| cx.new(|_| gpui::Empty)),
            );
        Some(dialog.into_any_element())
    }
}
