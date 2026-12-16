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
    KeyDownEvent, MouseButton, MouseDownEvent, ScrollEvent, div, prelude::*, px, relative, rgb,
};
use std::time::Duration;

use rever_ui_kit::theme::Theme;

use crate::app::Browser;
use crate::scan::ScanPurpose;

/// Marker for the dialog's header move-drag.
struct RedteamDrag;

/// Marker for the dialog's bottom-right resize-drag.
struct RedteamResize;

// ── Terminal skin ─────────────────────────────────────────────────────────
// Sampled from a macOS Terminal reference: a soft dark charcoal background
// (not pure black), light-grey body text, and a modern green prompt rather
// than a neon one. Fixed light-on-dark; the dialog stays dark in both themes.
pub(super) const CRT_BG: u32 = 0x14_19_1e; // terminal background, soft dark charcoal
pub(super) const CRT_PANEL: u32 = 0x11_16_1b; // log box, a hair below the background
pub(super) const CRT_PANEL_2: u32 = 0x20_27_2f; // selected chip fill, a step lighter
pub(super) const CRT_EDGE: u32 = 0x2b_33_3d; // soft borders
pub(super) const CRT_FG: u32 = 0xca_cb_cb; // body text, light grey
pub(super) const CRT_DIM: u32 = 0x6a_75_80; // labels, timestamps
const CRT_FAINT: u32 = 0x27_2f_38; // faint divider under the banner
pub(super) const CRT_GREEN: u32 = 0x2b_bf_52; // modern prompt green (sampled #04c500, eased)
pub(super) const CRT_VULN: u32 = 0xee_5a_5a; // red, toned to the soft background
pub(super) const CRT_INFO: u32 = 0x5f_9e_c8; // tool action marker, calm steel blue
const CRT_TOOL: u32 = 0xb6_bd_c8;
pub(super) const CRT_HOVER: u32 = 0x1c_23_2b;
/// DOS-terminal feel: Menlo, the macOS monospace the rest of the app already
/// uses (no bundled font asset). The generic "monospace" is not resolved by
/// GPUI here and falls back to a proportional face, which breaks the banner's
/// column alignment.
pub(super) const MONO: &str = "Menlo";

// A flat block font: every glyph is 6 rows tall and sits on one flat
// baseline, so the words read level with no wave. Each "R" is mirrored
// left-to-right into the reversed "Я" of the logo (resources/icon.svg).

/// "REVER", with both R's mirrored to Я (green phosphor line of the banner).
const BANNER_R: [&str; 6] = [
    " ##### ###### #    # ######  #####",
    "#    # #      #    # #      #    #",
    "#    # #####  #    # #####  #    #",
    " ##### #      #    # #       #####",
    " #   # #       #  #  #       #   #",
    "#    # ######   ##   ###### #    #",
];

/// "RED TEAM", with the R mirrored to Я (red line of the banner).
const BANNER_RT: [&str; 6] = [
    " ##### ###### #####         ###### ######  ####  #    #",
    "#    # #      #    #          ##   #      #    # ##  ##",
    "#    # #####  #    #          ##   #####  #    # # ## #",
    " ##### #      #    #          ##   #      ###### #    #",
    " #   # #      #    #          ##   #      #    # #    #",
    "#    # ###### #####           ##   ###### #    # #    #",
];

/// "API SCAN", the banner's second line for an API scan (steel blue).
const BANNER_API: [&str; 6] = [
    " ####  #####  ######          #####  ####   ####  #    #",
    "#    # #    #   ##           #      #    # #    # ##   #",
    "#    # #    #   ##            ####  #      #    # # #  #",
    "###### #####    ##                # #      ###### #  # #",
    "#    # #        ##           #    # #    # #    # #   ##",
    "#    # #      ######          ####   ####  #    # #    #",
];

/// `MM:SS`, the log's timestamp and the stats row's clock.
pub(super) fn mmss(secs: u32) -> String {
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

/// The ASCII banner with only its first `visible` lines printed (the rest not
/// yet typed). `visible >= 14` shows the whole thing. An API scan's second word is
/// API SCAN in blue in place of the red RED TEAM.
fn banner(visible: usize, api: bool) -> Div {
    let mut col = div()
        .flex()
        .flex_col()
        .w_full()
        // Fixed height so the open-time typing reveal only fills this box and
        // never pushes the config rows and log below it. Derivation: 12 glyph
        // rows (6 + 6) at 9px line height = 108, + the 6px gap before RED TEAM
        // + 8px padding-bottom + 1px divider = 123. Lines reveal from the top
        // (flex-col default), so idle and mid-typing keep the same height.
        .h(px(123.0))
        // Centre the banner in the panel; each word centres on the same axis.
        .items_center()
        .font_family(MONO)
        .text_size(px(9.0))
        .line_height(relative(1.0))
        .pb(px(8.0))
        .mb(px(2.0))
        .border_b_1()
        .border_color(rgb(CRT_FAINT));
    // Both words are plain figlet, no slash carve, so the letters read cleanly
    // and never look as if they wobble.
    for (i, line) in BANNER_R.iter().enumerate() {
        if i < visible {
            col = col.child(
                div()
                    .whitespace_nowrap()
                    .text_color(rgb(CRT_GREEN))
                    .child(*line),
            );
        }
    }
    // The second word's first row carries the vertical gap between the two words.
    let (second, color) = if api {
        (BANNER_API, CRT_INFO)
    } else {
        (BANNER_RT, CRT_VULN)
    };
    for (i, line) in second.iter().enumerate() {
        if BANNER_R.len() + i < visible {
            col = col.child(
                div()
                    .whitespace_nowrap()
                    .when(i == 0, |row| row.mt(px(6.0)))
                    .text_color(rgb(color))
                    .child(*line),
            );
        }
    }
    col
}

/// The dialog's place in the window area. It does not grow with its content: it is
/// 560px tall, or only as tall as the space under its top when that is shorter, so
/// its bottom rows never run past the window. The log takes the height under the
/// config rows and scrolls there.
fn dialog_frame(rx: f32, ry: f32, w: f32) -> Div {
    div()
        .absolute()
        .left(px(rx))
        .top(px(ry))
        .w(px(w))
        .bottom(px(8.0))
        .max_h(px(560.0))
        .min_h(px(200.0))
}

/// The intensity an API scan of `target` works at, for its Risk row. Model workers
/// click and type on a loopback target, or on a public or lab one the user said yes
/// to for the scan on screen (`yes`) ("probe"). Any other target is only opened and
/// watched ("readonly").
fn api_scan_intensity(target: &str, yes: bool) -> &'static str {
    if crate::scan::may_explore(target, yes) {
        "probe"
    } else {
        "readonly"
    }
}

/// The locale keys of the two lines that ask before exploring `target`: what the host
/// is, and what a yes does to it.
fn ask_keys(target: &str) -> (&'static str, &'static str) {
    if crate::scan::holds_write_fence(target) {
        ("scan.ask.public", "scan.ask.explore")
    } else {
        ("scan.ask.lab", "scan.ask.exploreLab")
    }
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
        // Non-loopback target: the fence held the active probes off, so a zero count
        // means "fenced", not "clean". Surfaced as a header badge and a notice.
        let fenced = scan.is_some_and(|scan| scan.fenced());
        let findings = scan.map_or(0, |scan| scan.findings);
        // The dialog wears the purpose of the scan on screen, or of the next one.
        let api = match scan.filter(|_| running) {
            Some(scan) => scan.purpose() == ScanPurpose::ApiScan,
            None => self.redteam_purpose == ScanPurpose::ApiScan,
        };

        // An API scan's risk is the level of what it does to the target it would scan.
        let intensity = if api {
            let target = self.views.redteam_target.read(cx).text().trim().to_owned();
            // The scan on screen explored this public target: the user said yes to it.
            let yes = scan.is_some_and(|scan| {
                scan.purpose() == ScanPurpose::ApiScan && scan.explores() && scan.target() == target
            });
            api_scan_intensity(&target, yes)
        } else {
            self.redteam_intensity
        };
        let (risk_color, risk_key) = self.risk(intensity, theme);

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

        // CRT titlebar: the green "rever redteam" identity, a running badge,
        // and the close button. The whole bar is the drag grip.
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
                    .flex_1()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(CRT_GREEN))
                    .child(if api {
                        "▌ rever api scan"
                    } else {
                        "▌ rever redteam"
                    }),
            )
            .when(running, |header| {
                header.child(
                    div()
                        .text_size(px(11.0))
                        .text_color(rgb(CRT_GREEN))
                        .child(format!("◉ {}", lang.t("scan.panel.running"))),
                )
            })
            .when(fenced, |header| {
                header.child(
                    div()
                        .px(px(6.0))
                        .py(px(1.0))
                        .rounded(px(4.0))
                        .text_size(px(10.0))
                        .border_1()
                        .border_color(theme.status_warn)
                        .text_color(theme.status_warn)
                        .child(format!("🛡 {}", lang.t("scan.panel.fenced"))),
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
            let (pages_seen, limit, findings, elapsed) =
                scan.map_or((0, self.redteam_pages, 0, 0), |scan| {
                    let count = if api {
                        scan.site_endpoints() as u32
                    } else {
                        scan.findings
                    };
                    (scan.pages_seen(), scan.pages(), count, scan.elapsed_secs())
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
                    crate::scan::pages_label(pages_seen, limit),
                ))
                .child(stat(
                    lang.t(if api {
                        "scan.panel.endpoints"
                    } else {
                        "scan.panel.findings"
                    }),
                    findings.to_string(),
                ))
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
            let target_row =
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_color(rgb(CRT_DIM))
                            .child(lang.t("scan.panel.target")),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .child(self.views.redteam_target.clone()),
                    )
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
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.ask_or_start_redteam(cx)
                            }))
                            .child(format!("▶ {}", lang.t("scan.panel.start"))),
                    );

            // No mode/intensity picker: the panel always runs the full scan (all
            // probes, all permissions). The intensity is shown read-only; the
            // safety fence still keeps aggressive probes to loopback/lab hosts.
            // An API scan has the same row with its own name. Its model workers explore
            // a local or lab target on the chip's model.
            let intensity_row = div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .text_color(rgb(CRT_DIM))
                        .child(lang.t("scan.panel.intensity")),
                )
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(CRT_FG))
                        .child(if api {
                            "API Scan"
                        } else {
                            lang.t("scan.panel.intensity.redteam")
                        }),
                )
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

            // Two buttons side by side, one per purpose. The labels are names and stay
            // in English in every language.
            let purpose_button = |id: &'static str, purpose: ScanPurpose, label: &'static str| {
                let on = self.redteam_purpose == purpose;
                div()
                    .id(id)
                    .flex_1()
                    .flex()
                    .justify_center()
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .border_1()
                    .border_color(rgb(if on { CRT_GREEN } else { CRT_EDGE }))
                    .when(on, |button| {
                        button
                            .bg(rgb(CRT_PANEL_2))
                            .font_weight(FontWeight::SEMIBOLD)
                    })
                    .text_color(rgb(if on { CRT_FG } else { CRT_DIM }))
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.set_scan_purpose(purpose, cx);
                        cx.notify();
                    }))
                    .child(label)
            };
            let purpose_row = div()
                .flex()
                .gap(px(8.0))
                .child(purpose_button(
                    "scan-purpose-redteam",
                    ScanPurpose::RedTeam,
                    "Red Team",
                ))
                .child(purpose_button(
                    "scan-purpose-api",
                    ScanPurpose::ApiScan,
                    "API Scan",
                ));

            div()
                .flex()
                .flex_none()
                .flex_col()
                .gap(px(10.0))
                .child(purpose_row)
                .child(target_row)
                .child(intensity_row)
                .child(risk_row)
                .children(
                    self.redteam_notice
                        .map(|key| div().text_color(rgb(CRT_VULN)).child(lang.t(key))),
                )
                .into_any_element()
        };

        // ── The finished report: open it in its own window, or hand it over ───
        let actions: Option<AnyElement> = if !running {
            scan.map(|scan| {
                if scan.purpose() == ScanPurpose::ApiScan {
                    return self.api_scan_actions(cx);
                }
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
                        action_btn("redteam-html", lang.t("scan.panel.html")).on_click(
                            cx.listener(|this, _: &ClickEvent, _, cx| this.open_report_html(cx)),
                        ),
                    )
                    .child(
                        action_btn("redteam-send", lang.t("scan.panel.sendChat")).on_click(
                            cx.listener(move |this, _: &ClickEvent, window, cx| {
                                this.send_report_to_chat(&draft_text, window, cx);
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
        let lines = scan.map(log_rows).unwrap_or_default();
        let log_open = self.redteam_log_open;
        let log_count = scan.map_or(0, |scan| scan.log.len());
        // Auto-follow is decided when new lines arrive (see the scan pump in
        // app.rs), never here: pinning on every repaint would fight the user's
        // scroll, since the typing caret repaints continuously.
        let log_section = scan
            .filter(|scan| !scan.log.is_empty())
            .map(|_| {
                div()
                    .id("redteam-log")
                    // Fills the space left under the config rows and scrolls
                    // within it, so the dialog's height stays fixed.
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.redteam_log_scroll)
                    // The user's own scroll latches auto-follow off (any upward
                    // move) or back on (reaching the bottom). The scan pump then
                    // only pins while that latch is set, so it never fights a
                    // reader who scrolled up.
                    .on_scroll(cx.listener(|this, event: &ScrollEvent, window, _| {
                        let dy = f32::from(event.delta.pixel_delta(window.line_height()).y);
                        this.redteam_log_stick = crate::app::stick_after_scroll(
                            this.redteam_log_scroll.offset().y.into(),
                            this.redteam_log_scroll.max_offset().y.into(),
                            dy,
                            this.redteam_log_stick,
                        );
                    }))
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
                    // Takes the remaining dialog height; the log box inside gives way.
                    .flex_1()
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

        // A public or lab target off loopback asks once before its API scan, as prompt
        // lines in the log box: y explores, n or Enter keeps the watch only scan.
        let ask_section: Option<AnyElement> = self
            .scan_public_ask
            .as_deref()
            .filter(|_| api && !running)
            .map(|asked| {
                let host = url::Url::parse(&rever_core::address::normalize_address(asked))
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_owned))
                    .unwrap_or_else(|| asked.to_owned());
                let (host_key, explore_key) = ask_keys(asked);
                let line = |glyph: &'static str| {
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(div().flex_none().text_color(rgb(CRT_DIM)).child(mmss(0)))
                        .child(div().flex_none().text_color(rgb(CRT_GREEN)).child(glyph))
                };
                let key = |id: &'static str, label: &'static str, yes: bool| {
                    div()
                        .id(id)
                        .flex_none()
                        .px(px(5.0))
                        .rounded(px(4.0))
                        .border_1()
                        .border_color(rgb(if yes { CRT_GREEN } else { CRT_EDGE }))
                        .text_color(rgb(if yes { CRT_GREEN } else { CRT_FG }))
                        .cursor_pointer()
                        .hover(move |s| s.bg(hover))
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.answer_public_ask(yes, cx)
                        }))
                        .child(label)
                };
                let caret = div()
                    .flex_none()
                    .text_color(rgb(CRT_GREEN))
                    .child("█")
                    .with_animation(
                        "scan-ask-cursor",
                        Animation::new(Duration::from_millis(1060)).repeat(),
                        |el, delta| el.opacity(if delta < 0.5 { 1.0 } else { 0.0 }),
                    );
                div()
                    .id("scan-ask")
                    .track_focus(&self.scan_ask_focus)
                    .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                        if event.keystroke.modifiers.modified() {
                            return;
                        }
                        match event.keystroke.key.as_str() {
                            "y" => this.answer_public_ask(true, cx),
                            "n" | "enter" => this.answer_public_ask(false, cx),
                            _ => return,
                        }
                        cx.stop_propagation();
                    }))
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .p(px(8.0))
                    .rounded(px(6.0))
                    .bg(rgb(CRT_PANEL))
                    .text_size(px(11.0))
                    .child(
                        line("»").child(
                            div()
                                .text_color(rgb(CRT_FG))
                                .child(lang.t(host_key).replace("{host}", &host)),
                        ),
                    )
                    .child(
                        line("$").items_start().child(
                            div()
                                .flex_1()
                                .text_color(rgb(CRT_FG))
                                .line_height(relative(1.4))
                                .child(lang.t(explore_key)),
                        ),
                    )
                    .child(
                        line("$")
                            .child(key("scan-ask-yes", "y", true))
                            .child(lang.t("scan.ask.yes"))
                            .child(key("scan-ask-no", "n", false))
                            .child(lang.t("scan.ask.no"))
                            .child(caret),
                    )
                    .into_any_element()
            });
        // The question stands where the log would.
        let log_section = if ask_section.is_some() {
            ask_section
        } else {
            log_section.map(IntoElement::into_any_element)
        };

        // The banner heads the terminal screen and types in line by line on
        // open (a one-shot ~1.6s reveal, self-driven by the animation frame
        // request). The animation state is keyed by the element id, so it plays
        // once each time the dialog is opened and then stands fully printed;
        // reopening the dialog replays it.
        let total = BANNER_R.len() + BANNER_RT.len();
        let banner_el: AnyElement = banner(total, api)
            .with_animation(
                "redteam-banner",
                Animation::new(Duration::from_millis(1600)),
                move |_, delta| banner(((delta * total as f32).ceil() as usize).max(1), api),
            )
            .into_any_element();

        // Fenced run with nothing found: say plainly that 0 is "fenced off", not clean.
        let red_team_scan = scan.is_some_and(|scan| scan.purpose() == ScanPurpose::RedTeam);
        let fence_notice: Option<AnyElement> =
            (red_team_scan && fenced && findings == 0).then(|| {
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .p(px(8.0))
                    .rounded(px(6.0))
                    .border_1()
                    .border_color(theme.status_warn)
                    .bg(theme.surface_3)
                    .text_size(px(11.0))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.status_warn)
                            .child(format!("🛡 {}", lang.t("scan.panel.fenced"))),
                    )
                    .child(
                        div()
                            .text_color(theme.text_dim)
                            .child(lang.t("scan.panel.fencedNote")),
                    )
                    .into_any_element()
            });

        let dialog = dialog_frame(rx, ry, self.redteam_w)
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
                    .p(px(12.0))
                    // The banner and the config rows keep their size and the
                    // activity log below scrolls. Only a dialog too short for them
                    // scrolls them too, so the last row is never cut off.
                    .child(
                        div()
                            .id("redteam-head")
                            .min_h_0()
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .gap(px(10.0))
                            .child(banner_el)
                            .child(top)
                            .children(fence_notice)
                            .children(actions),
                    )
                    .children(log_section),
            )
            // Bottom-right corner: drag to resize the width; the height is fixed.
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
    /// What a finished API scan offers: its HTML report, the two exports and its map,
    /// the sign-in choice for the exports, and what the last export did.
    fn api_scan_actions(&self, cx: &Context<Self>) -> AnyElement {
        let lang = self.lang;
        let hover = rgb(CRT_HOVER);
        let button = |id: &'static str, key: &'static str| {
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
                .child(lang.t(key))
        };
        let sign_in = self.scan_sign_in;
        let buttons = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(6.0))
            .child(
                div()
                    .id("apiscan-report")
                    .px(px(12.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(rgb(CRT_GREEN))
                    .text_color(rgb(CRT_BG))
                    .font_weight(FontWeight::SEMIBOLD)
                    .cursor_pointer()
                    .hover(move |s| s.opacity(0.9))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.open_report_html(cx)))
                    .child(lang.t("scan.panel.report")),
            )
            .child(
                button("apiscan-export-cli", "scan.panel.exportCli").on_click(
                    cx.listener(|this, _: &ClickEvent, _, cx| this.export_api_scan(true, cx)),
                ),
            )
            .child(
                button("apiscan-export-mcp", "scan.panel.exportMcp").on_click(
                    cx.listener(|this, _: &ClickEvent, _, cx| this.export_api_scan(false, cx)),
                ),
            )
            .child(
                button("apiscan-copy-map", "scan.panel.copyMap")
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.copy_api_map(cx))),
            )
            .child(
                div()
                    .id("apiscan-sign-in")
                    .flex()
                    .items_center()
                    .gap(px(5.0))
                    .text_size(px(12.0))
                    .text_color(rgb(if sign_in { CRT_FG } else { CRT_DIM }))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.scan_sign_in = !this.scan_sign_in;
                        cx.notify();
                    }))
                    .child(if sign_in { "[x]" } else { "[ ]" })
                    .child(lang.t("scan.panel.signIn")),
            );
        div()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .pt(px(2.0))
            .child(buttons)
            .children(self.scan_export_notice.clone().map(|notice| {
                div()
                    .text_size(px(11.0))
                    .text_color(rgb(CRT_DIM))
                    .child(notice)
            }))
            .into_any_element()
    }
}

/// The tag a log line wears and its colour: its agent as `A2` in the agent's colour,
/// else the tab or worker it came from.
fn line_tag(agent: Option<u32>, tab: Option<&str>) -> (String, u32) {
    match (agent, tab) {
        (Some(number), _) => (format!("A{number}"), super::scan_view::agent_color(number)),
        (None, Some(tab)) => (format!("[{tab}]"), 0x6a_8f_6a),
        (None, None) => (String::new(), 0x6a_8f_6a),
    }
}

/// The scan log as terminal lines: every line but the newest whole, then the newest
/// typing in at the `$` prompt with a blinking caret.
pub(super) fn log_rows(scan: &crate::scan::ScanRun) -> Vec<AnyElement> {
    let mut lines: Vec<AnyElement> = Vec::new();
    let n = scan.log.len();
    // History: every line but the newest, printed whole. A tool line
    // that is a bare shell command reads with a `$`, every other action
    // with a `›`, like a CLI.
    for line in scan.log.iter().take(n.saturating_sub(1)) {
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
        let (tag, tag_color) = line_tag(line.agent, line.tab.as_deref());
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
                            .text_color(rgb(tag_color))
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
    // The newest line sits at the bottom `$` prompt and types in there,
    // char by char (~0.3s, the one-shot reveal the banner uses, keyed by
    // its index so it plays once). When the next line arrives this one
    // joins the history above and the new line types at the prompt, like
    // pressing enter in a terminal. A block caret blinks at the typing
    // end; with no lines yet the prompt just blinks on its own.
    let caret = div()
        .flex_none()
        .text_color(rgb(CRT_GREEN))
        .child("█")
        .with_animation(
            "redteam-cursor",
            Animation::new(Duration::from_millis(1060)).repeat(),
            |el, delta| el.opacity(if delta < 0.5 { 1.0 } else { 0.0 }),
        );
    let mut prompt = div()
        .flex()
        .items_center()
        .gap(px(6.0))
        .child(div().flex_none().text_color(rgb(CRT_GREEN)).child("$"));
    if let Some(line) = scan.log.last() {
        let is_cmd =
            matches!(line.kind, crate::scan::LineKind::Tool) && line.text.starts_with("$ ");
        let full = if is_cmd {
            line.text[2..].to_owned()
        } else {
            line.text.clone()
        };
        let chars = full.chars().count().max(1);
        prompt = prompt.child(
            div()
                .flex_none()
                .text_color(rgb(CRT_FG))
                .line_height(relative(1.4))
                .with_animation(
                    ("redteam-logtype", (n - 1) as u64),
                    Animation::new(Duration::from_millis(300)),
                    move |el, delta| {
                        let shown = ((delta * chars as f32).ceil() as usize).max(1);
                        el.child(full.chars().take(shown).collect::<String>())
                    },
                ),
        );
    }
    lines.push(prompt.child(caret).into_any_element());
    lines
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use gpui::{Bounds, Pixels, TestAppContext, Window, canvas};

    use super::*;

    /// A window area of a given height with the dialog frame at (40, 90).
    struct Area {
        height: f32,
        dialog: Rc<Cell<Bounds<Pixels>>>,
    }

    impl Render for Area {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            let cell = self.dialog.clone();
            div().relative().w(px(1000.0)).h(px(self.height)).child(
                dialog_frame(40.0, 90.0, 720.0).child(
                    canvas(move |bounds, _, _| cell.set(bounds), |_, _, _, _| {})
                        .absolute()
                        .size_full(),
                ),
            )
        }
    }

    fn dialog_bounds(cx: &mut TestAppContext, height: f32) -> Bounds<Pixels> {
        let dialog = Rc::new(Cell::new(Bounds::default()));
        let (_, cx) = cx.add_window_view({
            let dialog = dialog.clone();
            move |_, _| Area { height, dialog }
        });
        cx.run_until_parked();
        dialog.get()
    }

    #[test]
    fn api_scan_risk_is_caution_where_it_explores_and_safe_elsewhere() {
        assert_eq!(api_scan_intensity("http://127.0.0.1:8120/", false), "probe");
        assert_eq!(api_scan_intensity("localhost:3000", false), "probe");
        assert_eq!(
            api_scan_intensity("https://example.com/", false),
            "readonly"
        );
        assert_eq!(api_scan_intensity("", false), "readonly");
    }

    #[test]
    fn a_public_api_scan_answered_yes_is_caution() {
        assert_eq!(api_scan_intensity("https://example.com/", true), "probe");
    }

    #[test]
    fn a_lab_host_off_loopback_is_safe_until_a_yes() {
        let lab = crate::scan::LAB_OFF_LOOPBACK;
        let _lab = crate::scan::lab_hosts_for_test(&[lab]);
        assert_eq!(
            (
                api_scan_intensity(lab, false),
                api_scan_intensity(lab, true)
            ),
            ("readonly", "probe")
        );
    }

    #[test]
    fn the_question_about_a_lab_host_does_not_say_public_or_held() {
        let lab = crate::scan::LAB_OFF_LOOPBACK;
        let _lab = crate::scan::lab_hosts_for_test(&[lab]);
        assert_eq!(
            (ask_keys(lab), ask_keys("https://shop.example.com/")),
            (
                ("scan.ask.lab", "scan.ask.exploreLab"),
                ("scan.ask.public", "scan.ask.explore")
            )
        );
    }

    #[test]
    fn a_yes_does_not_raise_a_private_target_to_caution() {
        assert_eq!(api_scan_intensity("http://192.168.0.10/", true), "readonly");
    }

    #[gpui::test]
    fn dialog_is_560_tall_in_a_tall_area(cx: &mut TestAppContext) {
        let bounds = dialog_bounds(cx, 900.0);
        assert_eq!(f32::from(bounds.origin.y), 90.0);
        assert_eq!(f32::from(bounds.size.height), 560.0);
    }

    #[gpui::test]
    fn dialog_ends_inside_a_short_area(cx: &mut TestAppContext) {
        let bounds = dialog_bounds(cx, 500.0);
        assert_eq!(f32::from(bounds.origin.y), 90.0);
        assert_eq!(f32::from(bounds.bottom()), 492.0);
    }

    #[test]
    fn a_log_line_of_an_agent_wears_its_number_in_its_colour() {
        assert_eq!(
            [
                line_tag(Some(2), Some("users")),
                line_tag(None, Some("users")),
                line_tag(None, None)
            ],
            [
                ("A2".to_owned(), CRT_INFO),
                ("[users]".to_owned(), 0x6a_8f_6a),
                (String::new(), 0x6a_8f_6a)
            ]
        );
    }
}
