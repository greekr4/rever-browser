//! Setup and results in the Scan tab. The watch page takes over during a run.
//!
//! The panel wears a fixed "Green CRT" terminal skin (black ground, green
//! phosphor, DOS monospace, an ASCII `REVER / REDTEAM` banner that types in
//! line by line when a scan starts). The skin stays dark in both themes.

use gpui::{
    Animation, AnimationExt, AnyElement, ClickEvent, Context, Div, FontWeight, Hsla, KeyDownEvent,
    ScrollEvent, SharedString, div, prelude::*, px, relative, rgb,
};
use std::time::Duration;

use rever_ui_kit::theme::Theme;

use crate::app::Browser;
use crate::app::redteam::{TrustVerify, VerifyStatus};
use crate::scan::ScanPurpose;
use rever_scope::fence::TrustTier;
use rever_scope::owned::{VerifyMethod, well_known_url};

// ── Terminal skin ─────────────────────────────────────────────────────────
// Sampled from a macOS Terminal reference: a soft dark charcoal background
// (not pure black), light-grey body text, and a modern green prompt rather
// than a neon one. Fixed light-on-dark; the page stays dark in both themes.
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

fn setup_column() -> Div {
    div()
        .flex()
        .flex_col()
        .flex_none()
        .w_full()
        .max_w(px(680.0))
        .gap(px(14.0))
}

/// The intensity an API scan of `target` works at, for its Risk row. Model workers
/// click and type on a loopback target, or on a public or lab one the user said yes
/// to for the scan on screen (`yes`) ("probe"). Any other target is only opened and
/// watched ("readonly"). The user's own site is explored whatever the answer is.
fn api_scan_intensity(target: &str, yes: bool) -> &'static str {
    if crate::scan::may_explore(target, yes || crate::scan::is_own_site(target)) {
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

/// The locale keys of the whole question: the lines of [`ask_keys`] and what the yes and
/// the no are called. The user's own site has a question for each kind of scan.
fn question_keys(purpose: ScanPurpose, target: &str) -> [&'static str; 4] {
    if !crate::scan::is_own_site(target) {
        let (host, explore) = ask_keys(target);
        return [host, explore, "scan.ask.yes", "scan.ask.no"];
    }
    match purpose {
        ScanPurpose::RedTeam => [
            "scan.ask.own",
            "scan.ask.ownChecks",
            "scan.ask.ownChecksYes",
            "scan.ask.ownChecksNo",
        ],
        ScanPurpose::ApiScan => [
            "scan.ask.own",
            "scan.ask.ownForms",
            "scan.ask.ownFormsYes",
            "scan.ask.ownFormsNo",
        ],
    }
}

/// The host the question names, with its port when the address has one: a yes counts for
/// that host and port only ([`crate::scan::ScanRun::allow_own_site`]).
pub(super) fn asked_host(asked: &str) -> String {
    let address = rever_core::address::normalize_address(asked);
    rever_scope::owned::owned_key(&address).unwrap_or_else(|| asked.to_owned())
}

/// A line of the question beside its prompt sign. It wraps in the box.
pub(super) fn question_text(text: impl Into<SharedString>) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .text_color(rgb(CRT_FG))
        .child(text.into())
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

    pub(super) fn fence_badge(&self, theme: &Theme) -> Div {
        div()
            .px(px(6.0))
            .py(px(1.0))
            .rounded(px(4.0))
            .text_size(px(10.0))
            .border_1()
            .border_color(theme.status_warn)
            .text_color(theme.status_warn)
            .child(format!("🛡 {}", self.lang.t("scan.panel.fenced")))
    }

    /// The trust-tier badge for the current target: which set the host is in, and
    /// for an external host a link to prove ownership.
    fn trust_badge(&self, cx: &mut Context<Self>) -> Div {
        let (label, color, external) = match self.target_trust_tier(cx) {
            TrustTier::Loopback => ("scan.trust.loopback", CRT_GREEN, false),
            TrustTier::VerifiedOwned => ("scan.trust.owned", CRT_GREEN, false),
            TrustTier::Lab => ("scan.trust.lab", CRT_GREEN, false),
            TrustTier::External => ("scan.trust.external", CRT_DIM, true),
        };
        let pill = div()
            .px(px(6.0))
            .py(px(1.0))
            .rounded(px(4.0))
            .text_size(px(10.0))
            .border_1()
            .border_color(rgb(color))
            .text_color(rgb(color))
            .child(self.lang.t(label));
        let row = div().flex().items_center().gap(px(6.0)).child(pill);
        if external && self.trust_verify.is_none() {
            row.child(
                div()
                    .id("trust-verify-open")
                    .text_size(px(11.0))
                    .text_color(rgb(CRT_INFO))
                    .cursor_pointer()
                    .hover(move |s| s.text_color(rgb(CRT_GREEN)))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.open_trust_verify(cx)))
                    .child(self.lang.t("scan.trust.verify")),
            )
        } else {
            row
        }
    }

    /// The ownership-verification card: the token, both ways to publish it, and a
    /// Check button. Active testing is only for hosts the user owns, and the token
    /// round-trip is what proves it.
    fn verify_card(&self, verify: &TrustVerify, cx: &mut Context<Self>) -> Div {
        let (hover, lang) = (rgb(CRT_HOVER), self.lang);
        let method = verify.method;
        let token = verify.token.clone();
        let host = verify.host.clone();

        let method_button = |id: &'static str, this_method: VerifyMethod, label: &'static str| {
            let on = method == this_method;
            div()
                .id(id)
                .px(px(10.0))
                .py(px(3.0))
                .rounded(px(5.0))
                .border_1()
                .border_color(rgb(if on { CRT_GREEN } else { CRT_EDGE }))
                .when(on, |b| b.bg(rgb(CRT_PANEL_2)))
                .text_size(px(12.0))
                .text_color(rgb(if on { CRT_FG } else { CRT_DIM }))
                .cursor_pointer()
                .hover(move |s| s.bg(hover))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.set_verify_method(this_method, cx)
                }))
                .child(label)
        };

        // A boxed value the user copies out verbatim.
        let code = |text: String| {
            div()
                .px(px(8.0))
                .py(px(4.0))
                .my(px(2.0))
                .rounded(px(4.0))
                .bg(rgb(CRT_PANEL))
                .border_1()
                .border_color(rgb(CRT_EDGE))
                .text_color(rgb(CRT_GREEN))
                .child(text)
        };

        let instructions = match method {
            VerifyMethod::WellKnown => div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .text_color(rgb(CRT_FG))
                        .child(lang.t("scan.trust.file")),
                )
                .child(code(well_known_url(&host).unwrap_or_else(|| host.clone())))
                .child(
                    div()
                        .text_color(rgb(CRT_FG))
                        .child(lang.t("scan.trust.token")),
                )
                .child(code(token.clone())),
            VerifyMethod::DnsTxt => div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .text_color(rgb(CRT_FG))
                        .child(lang.t("scan.trust.dns").replace("{host}", &host)),
                )
                .child(code(format!("rever-verify={token}"))),
        };

        let status = match &verify.status {
            VerifyStatus::Idle => None,
            VerifyStatus::Checking => Some((lang.t("scan.trust.checking").to_owned(), CRT_DIM)),
            VerifyStatus::NotFound => Some((lang.t("scan.trust.notFound").to_owned(), CRT_VULN)),
            VerifyStatus::Failed(key, error) => {
                Some((lang.t(key).replace("{error}", error), CRT_VULN))
            }
        };
        let checking = verify.status == VerifyStatus::Checking;

        div()
            .flex()
            .flex_col()
            .gap(px(6.0))
            .p(px(12.0))
            .rounded(px(8.0))
            .bg(rgb(CRT_PANEL))
            .border_1()
            .border_color(rgb(CRT_EDGE))
            .text_size(px(12.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(CRT_FG))
                            .child(lang.t("scan.trust.title").replace("{host}", &host)),
                    )
                    .child(
                        div()
                            .id("trust-verify-close")
                            .px(px(6.0))
                            .text_color(rgb(CRT_DIM))
                            .cursor_pointer()
                            .hover(move |s| s.text_color(rgb(CRT_FG)))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.close_trust_verify(cx)
                            }))
                            .child("✕"),
                    ),
            )
            .child(
                div()
                    .text_color(rgb(CRT_DIM))
                    .child(lang.t("scan.trust.why")),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(method_button(
                        "verify-method-file",
                        VerifyMethod::WellKnown,
                        lang.t("scan.trust.asFile"),
                    ))
                    .child(method_button(
                        "verify-method-dns",
                        VerifyMethod::DnsTxt,
                        "DNS TXT",
                    )),
            )
            .child(instructions)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .id("trust-verify-check")
                            .px(px(12.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
                            .bg(rgb(if checking { CRT_EDGE } else { CRT_GREEN }))
                            .text_color(rgb(CRT_BG))
                            .font_weight(FontWeight::SEMIBOLD)
                            .cursor_pointer()
                            .hover(move |s| s.opacity(0.9))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.check_trust_verify(cx)
                            }))
                            .child(lang.t("scan.trust.check")),
                    )
                    .children(status.map(|(text, color)| div().text_color(rgb(color)).child(text))),
            )
    }

    /// The list of verified-owned hosts, each with a Remove button. `None` when
    /// none are verified yet.
    fn verified_hosts_list(&self, cx: &mut Context<Self>) -> Option<Div> {
        let hosts = self.trusted_hosts();
        if hosts.is_empty() {
            return None;
        }
        let hover = rgb(CRT_HOVER);
        let mut column = div()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .text_size(px(11.0))
            .child(
                div()
                    .text_color(rgb(CRT_DIM))
                    .child(self.lang.t("scan.trust.list")),
            );
        for host in hosts {
            let key = host.host.clone();
            let when = rever_core::time::to_iso_string(host.verified_ms)
                .map(|iso| iso.chars().take(10).collect::<String>())
                .unwrap_or_default();
            column = column.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_color(rgb(CRT_FG))
                            .child(host.host.clone()),
                    )
                    .child(div().text_color(rgb(CRT_DIM)).child(when))
                    .child(
                        div()
                            .id(gpui::SharedString::from(format!("trust-remove-{key}")))
                            .px(px(8.0))
                            .py(px(2.0))
                            .rounded(px(5.0))
                            .border_1()
                            .border_color(rgb(CRT_EDGE))
                            .text_color(rgb(CRT_DIM))
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover))
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.remove_trusted_host(key.clone(), cx)
                            }))
                            .child(self.lang.t("common.remove")),
                    ),
            );
        }
        Some(column)
    }

    /// A question as prompt lines in a log box: y is a yes, n and Enter are a no, and the two
    /// locale keys say what each does. The page has one question at a time, which holds
    /// `scan_ask_focus`.
    pub(super) fn question_box(
        &self,
        lines: impl IntoIterator<Item = String>,
        [yes_key, no_key]: [&'static str; 2],
        answer: fn(&mut Self, bool, &mut Context<Self>),
        cx: &Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        let hover = rgb(CRT_HOVER);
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
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| answer(this, yes, cx)))
                .child(label)
        };
        let caret = div().flex_none().text_color(rgb(CRT_GREEN)).child("█");
        div()
            .id("scan-ask")
            .track_focus(&self.scan_ask_focus)
            .on_key_down(cx.listener(move |this, event: &KeyDownEvent, _, cx| {
                if event.keystroke.modifiers.modified() {
                    return;
                }
                match event.keystroke.key.as_str() {
                    "y" => answer(this, true, cx),
                    "n" | "enter" => answer(this, false, cx),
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
            .children(lines.into_iter().enumerate().map(|(at, text)| {
                line(if at == 0 { "»" } else { "$" })
                    .items_start()
                    .child(question_text(text))
            }))
            .child(
                line("$")
                    .child(key("scan-ask-yes", "y", true))
                    .child(lang.t(yes_key))
                    .child(key("scan-ask-no", "n", false))
                    .child(lang.t(no_key))
                    .child(caret),
            )
            .into_any_element()
    }

    pub(super) fn scan_setup_page(&self, theme: &Theme, cx: &mut Context<Self>) -> AnyElement {
        let lang = self.lang;
        let hover = rgb(CRT_HOVER);
        let scan = self.scan.as_ref();
        let fenced = scan.is_some_and(|scan| scan.fenced());
        let findings = scan.map_or(0, |scan| scan.findings);
        let api = self.redteam_purpose == ScanPurpose::ApiScan;

        // An API scan's risk is the level of what it does to the target it would scan.
        let intensity = if api {
            let target = self.views.redteam_target.read(cx).text().trim().to_owned();
            // The scan on screen explored this public target: the user said yes to it.
            let yes = scan.is_some_and(|scan| {
                scan.purpose() == ScanPurpose::ApiScan
                    && scan.explores()
                    && scan.target() == rever_core::address::normalize_address(&target)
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

        let verify_card = self.trust_verify.clone().map(|v| self.verify_card(&v, cx));
        let verified_list = self.verified_hosts_list(cx);
        let top = {
            // The panel can be narrow beside the chat: the target keeps its room and the
            // rest goes to a second line.
            let target_row =
                div()
                    .flex()
                    .flex_wrap()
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
                            .min_w(px(180.0))
                            .overflow_hidden()
                            .child(self.views.redteam_target.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_color(rgb(CRT_DIM))
                                    .child(lang.t("scan.bar.pages")),
                            )
                            .child(div().w(px(54.0)).child(self.views.redteam_pages.clone())),
                    )
                    // A Red Team scan has its own number of agents.
                    .when(api, |row| {
                        row.child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .text_color(rgb(CRT_DIM))
                                        .child(lang.t("scan.bar.agents")),
                                )
                                .child(div().w(px(36.0)).child(self.views.scan_agents.clone())),
                        )
                    })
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
                .flex_wrap()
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
                .flex_wrap()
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
                )
                .when(fenced, |row| row.child(self.fence_badge(theme)))
                .child(self.trust_badge(cx));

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
                .when(self.follows_page(), |column| {
                    column.child(
                        div()
                            .text_size(px(11.0))
                            .text_color(rgb(CRT_DIM))
                            .child(lang.t("scan.panel.follows")),
                    )
                })
                .child(intensity_row)
                .child(risk_row)
                .children(verify_card)
                .children(verified_list)
                .children(
                    self.redteam_notice
                        .map(|key| div().text_color(rgb(CRT_VULN)).child(lang.t(key))),
                )
                .into_any_element()
        };

        // ── The finished report: open it in its own window, or hand it over ───
        let actions: Option<AnyElement> = scan.map(|scan| {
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
                .flex_wrap()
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
                        .on_click(
                            cx.listener(|this, _: &ClickEvent, _, cx| this.open_report_window(cx)),
                        )
                        .child(lang.t("scan.panel.report")),
                )
                .child(
                    action_btn("redteam-copy", lang.t("scan.panel.copy")).on_click(cx.listener(
                        move |_, _: &ClickEvent, _, cx| {
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                copy_text.clone(),
                            ));
                        },
                    )),
                )
                .child(
                    action_btn("redteam-save", lang.t("scan.panel.save")).on_click(cx.listener(
                        move |this, _: &ClickEvent, _, _| {
                            if let Some(scan) = this.scan.as_ref()
                                && let Ok(path) = crate::shell::report::save_report_markdown(
                                    scan.purpose(),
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
                        },
                    )),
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
        });

        let ask = self.visible_scan_ask();
        let log_open = self.redteam_log_open;
        let log_count = scan.map_or(0, |scan| scan.log.len());
        let log_body = scan
            .filter(|_| ask.is_none() && log_open && log_count != 0)
            .map(|scan| {
                div()
                    .id("redteam-log")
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
                    .children(log_rows(scan))
            });
        let log_section = (ask.is_none() && log_count != 0).then(|| {
            div()
                .flex()
                .flex_col()
                .flex_none()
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
                .when_some(log_body, |section, body| section.h(px(220.0)).child(body))
        });

        // A public or lab target off loopback asks once before its API scan, as prompt
        // lines in the log box: y explores, n or Enter keeps the watch only scan. The
        // user's own site asks before both kinds of scan ([`question_keys`]).
        let ask_section: Option<AnyElement> = ask.map(|asked| {
            let host = asked_host(asked);
            let [host_key, explore_key, yes_key, no_key] =
                question_keys(self.redteam_purpose, asked);
            let host = lang.t(host_key).replace("{host}", &host);
            self.question_box(
                [host, lang.t(explore_key).to_owned()],
                [yes_key, no_key],
                Self::answer_public_ask,
                cx,
            )
        });
        // The question stands where the log would.
        let log_section = if ask_section.is_some() {
            ask_section
        } else {
            log_section.map(IntoElement::into_any_element)
        };

        // The banner types in once when setup is shown.
        let total = BANNER_R.len() + BANNER_RT.len();
        let duration = Duration::from_millis(1600);
        let banner_el = if self
            .scan_banner_started
            .is_some_and(|at| at.elapsed() < duration)
        {
            banner(total, api)
                .with_animation(
                    "redteam-banner",
                    Animation::new(duration),
                    move |_, delta| banner(((delta * total as f32).ceil() as usize).max(1), api),
                )
                .into_any_element()
        } else {
            banner(total, api).into_any_element()
        };

        let findings_section = if api { None } else { self.findings_section(cx) };

        // Fenced or stopped run with nothing found: say plainly that 0 is not clean.
        let red_team_scan = scan.is_some_and(|scan| scan.purpose() == ScanPurpose::RedTeam);
        let unchecked = scan
            .and_then(|scan| scan.unchecked_note(lang))
            .map(|note| (lang.t("scan.view.stopped").to_owned(), note));
        let fence_notice = (red_team_scan && fenced && findings == 0).then(|| {
            let title = format!("🛡 {}", lang.t("scan.panel.fenced"));
            (title, lang.t("scan.panel.fencedNote"))
        });
        let empty_notices = [unchecked, fence_notice].into_iter().flatten();
        let empty_notices = empty_notices.map(|(title, note)| {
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
                        .child(title),
                )
                .child(div().text_color(theme.text_dim).child(note))
        });

        div()
            .id("scan-setup")
            .size_full()
            .min_h_0()
            .min_w_0()
            .bg(rgb(CRT_BG))
            .flex()
            .flex_col()
            .items_center()
            .overflow_y_scroll()
            .track_scroll(&self.scan_page_scroll)
            .gap(px(14.0))
            .text_size(px(12.0))
            .font_family(MONO)
            .text_color(rgb(CRT_FG))
            .px(px(18.0))
            .pt(px(26.0))
            .pb(px(14.0))
            .child(
                setup_column()
                    .child(banner_el)
                    .child(top)
                    .children(empty_notices)
                    .children(actions),
            )
            // A child of its own, so that the page can scroll to it (`FINDINGS_PLACE`).
            .children(findings_section.map(|section| setup_column().child(section)))
            .children(log_section.map(|section| setup_column().child(section)))
            .into_any_element()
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
                button("apiscan-export-cli", "scan.panel.exportCli")
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.export_api_scan(cx))),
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
/// typing in at the `$` prompt with a steady caret.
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
                        .min_w_0()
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
    // pressing enter in a terminal. The block caret stays steady.
    let caret = div()
        .flex_none()
        .self_end()
        .text_color(rgb(CRT_GREEN))
        .child("█");
    let mut prompt = div()
        .flex()
        .items_start()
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
                .min_w_0()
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
    use rever_ui_kit::i18n::Lang;

    use super::*;

    struct Area {
        width: f32,
        column: Rc<Cell<Bounds<Pixels>>>,
    }

    impl Render for Area {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            let cell = self.column.clone();
            div()
                .w(px(self.width))
                .flex()
                .flex_col()
                .items_center()
                .px(px(18.0))
                .child(
                    setup_column().relative().h(px(40.0)).child(
                        canvas(move |bounds, _, _| cell.set(bounds), |_, _, _, _| {})
                            .absolute()
                            .size_full(),
                    ),
                )
        }
    }

    fn setup_bounds(cx: &mut TestAppContext, width: f32) -> Bounds<Pixels> {
        let column = Rc::new(Cell::new(Bounds::default()));
        let (_, cx) = cx.add_window_view({
            let column = column.clone();
            move |_, _| Area { width, column }
        });
        cx.run_until_parked();
        column.get()
    }

    /// The tab speaks the language of the window. What a scan writes into its log is English.
    #[test]
    fn the_labels_of_the_tab_are_in_the_language_of_the_window() {
        for (key, en, ko) in [
            ("scan.panel.start", "Scan this site", "이 사이트 스캔"),
            ("scan.panel.report", "Open report", "보고서 열기"),
            ("scan.panel.sendChat", "Send to chat", "채팅으로 보내기"),
            ("scan.panel.log", "Activity log", "활동 기록"),
            ("scan.risk.caution", "Caution", "주의"),
            ("scan.trust.check", "Check now", "지금 확인"),
            ("scan.view.results", "Results", "결과"),
        ] {
            assert_eq!((Lang::En.t(key), Lang::Ko.t(key)), (en, ko));
        }
    }

    /// A text that stands in the code would be English in both languages.
    #[test]
    fn the_client_tab_and_the_scan_tab_have_no_fixed_language() {
        let panels = include_str!("../panels.rs").split("#[cfg(test)]").next();
        assert!(!panels.unwrap().contains("Lang::En"));
        assert!(!include_str!("../app/mod.rs").contains("lang: Lang::En"));
        // Names, the font, and what a scan writes between two numbers.
        let names = [
            "API Scan",
            "Red Team",
            "DNS TXT",
            "rever ❯ api scan",
            "rever ❯ red team",
            "Menlo",
            " of ",
        ];
        for (file, code) in [
            ("redteam.rs", include_str!("redteam.rs")),
            ("scan_view.rs", include_str!("scan_view.rs")),
            ("findings_list.rs", include_str!("findings_list.rs")),
        ] {
            let code = code.split("#[cfg(test)]").next().unwrap().lines();
            for line in code.filter(|line| !line.trim_start().starts_with("//")) {
                for text in line.split('"').skip(1).step_by(2) {
                    // Without the places for a value. A locale key has no space.
                    let words: String = text.split(['{', '}']).step_by(2).collect();
                    let letters = words.chars().filter(|c| c.is_alphabetic()).count() > 1;
                    let shown = words.contains(' ') || words.starts_with(char::is_uppercase);
                    assert!(
                        !(letters && shown) || names.contains(&text),
                        "{file}: {text}"
                    );
                }
            }
        }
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
    fn an_own_site_has_a_question_for_each_kind_of_scan() {
        let _own = crate::scan::own_hosts_for_test(&["notes.own-site.test"]);
        let (own, foreign) = ("https://notes.own-site.test/", "https://shop.example.com/");
        let says = |purpose| question_keys(purpose, own).map(|key| Lang::En.t(key));
        let checks = says(ScanPurpose::RedTeam);
        assert!(checks[1].starts_with("Run the machine checks too?"));
        assert_eq!(checks[2..], ["run the checks", "skip the checks"]);
        let forms = says(ScanPurpose::ApiScan);
        assert!(forms[1].starts_with("Submit forms too? This creates real entries on the site."));
        assert_eq!(forms[2..], ["submit forms", "explore and hold writes"]);
        // It is explored whatever the answer is.
        assert_eq!(api_scan_intensity(own, false), "probe");
        // A foreign site is asked about as before.
        assert_eq!(
            question_keys(ScanPurpose::ApiScan, foreign),
            [
                "scan.ask.public",
                "scan.ask.explore",
                "scan.ask.yes",
                "scan.ask.no"
            ]
        );
    }

    #[test]
    fn the_question_names_the_port_its_yes_counts_for() {
        for (target, host) in [
            ("https://notes.own-site.test/", "notes.own-site.test"),
            ("notes.own-site.test:8443/a", "notes.own-site.test:8443"),
            ("https://notes.own-site.test:443/", "notes.own-site.test"),
        ] {
            assert_eq!(asked_host(target), host, "{target}");
        }
    }

    #[gpui::test]
    fn the_question_wraps_in_its_box(cx: &mut TestAppContext) {
        struct Question;
        impl Render for Question {
            fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
                let text = question_text(Lang::En.t("scan.ask.ownChecks"));
                div()
                    .w(px(400.0))
                    .text_size(px(11.0))
                    .flex()
                    .child(text.debug_selector(|| "question".to_owned()))
            }
        }
        let (_, cx) = cx.add_window_view(|_, _| Question);
        cx.run_until_parked();
        let size = cx.debug_bounds("question").unwrap().size;
        assert_eq!(f32::from(size.width), 400.0);
        assert!(f32::from(size.height) > 30.0, "{size:?}");
    }

    #[gpui::test]
    fn every_line_of_the_log_wraps_in_its_box(cx: &mut TestAppContext) {
        struct Log(crate::scan::ScanRun);
        impl Render for Log {
            fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
                let rows = log_rows(&self.0).into_iter().enumerate();
                let rows = rows.map(|(at, row)| {
                    let row = div().flex().flex_col().child(row);
                    row.debug_selector(move || format!("line-{at}"))
                });
                div()
                    .w(px(400.0))
                    .text_size(px(11.0))
                    .flex()
                    .flex_col()
                    .children(rows)
            }
        }
        let (_, cx) = cx.add_window_view(|_, _| {
            let mut scan = crate::scan::ScanRun::new("http://127.0.0.1:8099/", 1, "full");
            for _ in 0..2 {
                scan.note("a line that goes on ".repeat(20));
            }
            Log(scan)
        });
        // The newest line types itself in.
        cx.executor().advance_clock(Duration::from_millis(301));
        cx.update(|window, _| window.refresh());
        cx.run_until_parked();
        for line in ["line-0", "line-1"] {
            let size = cx.debug_bounds(line).unwrap().size;
            assert!(f32::from(size.height) > 30.0, "{line}: {size:?}");
        }
    }

    #[test]
    fn a_yes_does_not_raise_a_private_target_to_caution() {
        assert_eq!(api_scan_intensity("http://192.168.0.10/", true), "readonly");
    }

    #[gpui::test]
    fn scan_setup_centres_the_column_in_a_wide_tab(cx: &mut TestAppContext) {
        let bounds = setup_bounds(cx, 1000.0);
        assert_eq!(f32::from(bounds.origin.x), 160.0);
        assert_eq!(f32::from(bounds.size.width), 680.0);
    }

    #[gpui::test]
    fn scan_setup_fits_a_narrow_tab(cx: &mut TestAppContext) {
        let bounds = setup_bounds(cx, 360.0);
        assert_eq!(f32::from(bounds.origin.x), 18.0);
        assert_eq!(f32::from(bounds.size.width), 324.0);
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
