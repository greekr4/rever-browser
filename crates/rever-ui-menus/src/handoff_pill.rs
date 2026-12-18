//! The hand-off pill: a small glass pill at the bottom center of a tab's page area
//! that tells the user who drives the tab (the agent waits for the user, the agent is
//! driving, or the user took over) and lets them continue, take over or stop. It is app
//! UI, not page DOM, so a page cannot press its buttons. A page can still draw a
//! look-alike inside the page area; only the favicon ring in the tab strip cannot be
//! copied. That is why agent text is shown after a fixed app label.
//!
//! The host lays this view over the page area (an absolute child as large as the page)
//! and feeds it the active tab's [`HandoffPillState`]. Only the pill takes mouse
//! presses; the rest of the overlay lets them through to the page.

use std::f32::consts::TAU;
use std::rc::Rc;
use std::time::Duration;

use gpui::{
    Animation, AnimationExt, App, BoxShadow, Context, FontWeight, Hsla, Rgba, Window, div,
    linear_color_stop, linear_gradient, point, prelude::*, px, rgb, rgba,
};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::theme::Theme;

use crate::ui::{LookFn, Tokens, shadow, text};

/// The agent's reason is cut to this many characters (plus an ellipsis).
pub const REASON_LIMIT: usize = 80;
/// Diameter of the status dot.
const DOT: f32 = 7.0;
/// `.dot.live`: `pulse 1.6s ease-out infinite`
const PULSE_MS: u64 = 1600;
/// `.glow`: `breathe 2.4s ease-in-out infinite`
const BREATHE_MS: u64 = 2400;
/// The pill's distance from the bottom of the page area.
const BOTTOM: f32 = 18.0;
/// An approval shows at most this many detail lines.
pub const DETAIL_LINES: usize = 3;
/// Each approval detail line is cut to this many characters, ellipsis included.
pub const DETAIL_LINE_LIMIT: usize = 64;
/// The main button ignores presses this long after any state change, so a click
/// meant for the page or a double click cannot press the next state's button.
pub const PRESS_DELAY_MS: u64 = 500;

/// What the pill shows for one tab. `reason` and `detail` come from the agent and
/// are untrusted: [`pill_content`] cleans them before they reach the screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandoffPillState {
    /// The agent handed the tab over (a sign-in or a CAPTCHA) and waits for Continue.
    WaitingForUser { reason: Option<String> },
    /// The agent is driving the tab.
    AgentDriving,
    /// The user clicked or typed in the agent's tab, so the agent is paused.
    UserTookOver,
    /// The agent asks to do something only the user may allow, each time.
    Approval {
        request: ApprovalRequest,
        /// Short lines split on `\n` (the site, the file, the folder). Up to
        /// [`DETAIL_LINES`] are shown, see [`approval_lines`].
        detail: Option<String>,
    },
}

/// What an agent asks the user to allow. The pill words each one with a fixed string,
/// never with agent text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalRequest {
    UploadFile,
    ClearSiteData,
}

/// What a press on the pill asks the host to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffAction {
    /// Give the tab back to the agent (Continue while waiting, Give back after a take over).
    Continue,
    /// Pause the agent and give the tab to the user.
    TakeOver,
    /// Stop the agent.
    Stop,
    Allow,
    Deny,
}

/// The dot at the left of the pill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dot {
    /// Green and pulsing: the agent works or waits.
    Live,
    /// Grey and still: the agent is paused.
    Idle,
    /// Amber and pulsing: the agent asks for an approval.
    Ask,
}

/// The text and buttons of the pill for one state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PillContent {
    /// A fixed app label drawn before agent text, so the agent's words never pass
    /// for the app's own. `None` when `text` is the app's own sentence.
    pub label: Option<&'static str>,
    pub text: String,
    /// Quieter lines under the text (the cleaned approval detail).
    pub detail: Vec<String>,
    pub dot: Dot,
    pub primary: (&'static str, HandoffAction),
    /// The quiet text buttons (Deny, Stop), in order. They work at once.
    pub secondary: Vec<(&'static str, HandoffAction)>,
}

/// Agent text as one plain line: control characters, newlines and invisible
/// characters (bidi overrides and isolates, zero width marks, Hangul fillers, the
/// braille blank, variation selectors, tag characters) are dropped and runs of space become one space.
fn clean_line(raw: &str) -> String {
    let spaced: String = raw
        .chars()
        .filter(|c| !is_invisible_format(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    spaced.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Agent text as one plain line (see [`clean_line`]) cut to `max_chars` characters
/// plus `…`. `None` when nothing is left.
pub fn clean_agent_text(raw: &str, max_chars: usize) -> Option<String> {
    let line = clean_line(raw);
    if line.is_empty() {
        return None;
    }
    if line.chars().count() <= max_chars {
        return Some(line);
    }
    let cut: String = line.chars().take(max_chars).collect();
    Some(format!("{}…", cut.trim_end()))
}

/// The lines an approval shows for `detail`: split on `\n`, each cleaned on its own,
/// empty lines dropped, the first [`DETAIL_LINES`] kept, and each cut to
/// [`DETAIL_LINE_LIMIT`] by eliding the middle so a file extension or the end of a
/// host stays visible. Tools that build a detail can test it against this.
pub fn approval_lines(detail: &str) -> Vec<String> {
    detail
        .split('\n')
        .map(clean_line)
        .filter(|line| !line.is_empty())
        .take(DETAIL_LINES)
        .map(|line| elide_middle(&line, DETAIL_LINE_LIMIT))
        .collect()
}

/// `line` with its middle replaced by `…` so it is at most `max` characters.
fn elide_middle(line: &str, max: usize) -> String {
    let chars: Vec<char> = line.chars().collect();
    if chars.len() <= max {
        return line.to_owned();
    }
    let tail = (max - 1) / 2;
    let head: String = chars[..max - 1 - tail].iter().collect();
    let end: String = chars[chars.len() - tail..].iter().collect();
    format!("{}…{}", head.trim_end(), end.trim_start())
}

/// Characters that reorder text or draw nothing, so agent text could read as
/// something else or hide a part of it.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

pub fn pill_content(lang: Lang, state: &HandoffPillState) -> PillContent {
    let stop = (lang.t("handoff.stop"), HandoffAction::Stop);
    let own = |key| PillContent {
        label: None,
        text: lang.t(key).to_owned(),
        detail: Vec::new(),
        dot: Dot::Live,
        primary: (lang.t("handoff.continue"), HandoffAction::Continue),
        secondary: vec![stop],
    };
    match state {
        HandoffPillState::WaitingForUser { reason } => {
            match reason
                .as_deref()
                .and_then(|reason| clean_agent_text(reason, REASON_LIMIT))
            {
                Some(reason) => PillContent {
                    label: Some(lang.t("handoff.agentRequest")),
                    text: reason,
                    ..own("handoff.waiting")
                },
                None => own("handoff.waiting"),
            }
        }
        HandoffPillState::AgentDriving => PillContent {
            primary: (lang.t("handoff.takeOver"), HandoffAction::TakeOver),
            secondary: Vec::new(),
            ..own("handoff.driving")
        },
        HandoffPillState::UserTookOver => PillContent {
            dot: Dot::Idle,
            primary: (lang.t("handoff.giveBack"), HandoffAction::Continue),
            ..own("handoff.paused")
        },
        HandoffPillState::Approval { request, detail } => PillContent {
            detail: approval_lines(detail.as_deref().unwrap_or_default()),
            dot: Dot::Ask,
            primary: (lang.t("handoff.allow"), HandoffAction::Allow),
            secondary: vec![(lang.t("handoff.deny"), HandoffAction::Deny), stop],
            ..own(match request {
                ApprovalRequest::UploadFile => "handoff.askUpload",
                ApprovalRequest::ClearSiteData => "handoff.askClearSite",
            })
        },
    }
}

type OnAction = Rc<dyn Fn(HandoffAction, &mut Window, &mut App)>;

pub struct HandoffPill {
    state: Option<HandoffPillState>,
    on_action: OnAction,
    look: LookFn,
    /// False for [`PRESS_DELAY_MS`] after the state changes.
    primary_armed: bool,
    /// Bumped on every state change, so an older delay cannot arm a newer state.
    arm_seq: u64,
}

impl HandoffPill {
    pub fn new(
        on_action: impl Fn(HandoffAction, &mut Window, &mut App) + 'static,
        look: LookFn,
    ) -> Self {
        Self {
            state: None,
            on_action: Rc::new(on_action),
            look,
            primary_armed: true,
            arm_seq: 0,
        }
    }

    /// `None` hides the pill (no agent works in the active tab).
    pub fn set_state(&mut self, state: Option<HandoffPillState>, cx: &mut Context<Self>) {
        if self.state == state {
            return;
        }
        self.state = state;
        self.arm_seq += 1;
        self.primary_armed = false;
        let seq = self.arm_seq;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(PRESS_DELAY_MS))
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.arm_seq == seq {
                    this.primary_armed = true;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    pub fn state(&self) -> Option<&HandoffPillState> {
        self.state.as_ref()
    }
}

/// The glass of the pill in one theme. GPUI 0.3 has no backdrop blur, so the page is
/// not blurred behind it: a translucent fill with a lighter top, an inner highlight
/// and a soft shadow stand in for the frosted look.
struct Glass {
    fill_top: Rgba,
    fill_bottom: Rgba,
    border: Rgba,
    highlight: Rgba,
    lowlight: Rgba,
    shadow: Rgba,
    ink: Rgba,
    quiet_ink: Rgba,
    primary_top: Rgba,
    primary_bottom: Rgba,
    primary_ink: Rgba,
}

fn glass(dark: bool) -> Glass {
    if dark {
        Glass {
            fill_top: rgba(0x3a3d44c7),
            fill_bottom: rgba(0x24262bb8),
            border: rgba(0xffffff26),
            highlight: rgba(0xffffff2e),
            lowlight: rgba(0x00000040),
            shadow: rgba(0x00000080),
            ink: rgb(0xf1f3f6),
            quiet_ink: rgba(0xf1f3f6a8),
            primary_top: rgba(0xf6f7f9eb),
            primary_bottom: rgba(0xdfe2e7f5),
            primary_ink: rgb(0x14171c),
        }
    } else {
        Glass {
            fill_top: rgba(0xffffffd9),
            fill_bottom: rgba(0xffffffb3),
            border: rgba(0xffffffbf),
            highlight: rgba(0xffffffe6),
            lowlight: rgba(0x0f172a0d),
            shadow: rgba(0x0f172a2e),
            ink: rgb(0x14171c),
            quiet_ink: rgba(0x14171c9e),
            primary_top: rgba(0x14171cdb),
            primary_bottom: rgba(0x14171cf5),
            primary_ink: rgb(0xffffff),
        }
    }
}

const GREEN: u32 = 0x17a34a;
const AMBER: u32 = 0xd97706;
const GREY: u32 = 0x8b93a1;
const GREEN_GLOW: u32 = 0x3ddc84;

fn inset(y: f32, blur: f32, spread: f32, color: Rgba) -> BoxShadow {
    BoxShadow {
        color: Hsla::from(color),
        offset: point(px(0.0), px(y)),
        blur_radius: px(blur),
        spread_radius: px(spread),
        inset: true,
    }
}

/// `rgb` with `alpha` in 0..1.
fn alpha(color: u32, alpha: f32) -> Rgba {
    Rgba {
        a: alpha,
        ..rgb(color)
    }
}

/// 0 at the start and end of a cycle, 1 halfway: the `50%` keyframe of `breathe`.
fn breath(progress: f32) -> f32 {
    (1.0 - (TAU * progress).cos()) / 2.0
}

impl Render for HandoffPill {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(state) = &self.state else {
            return div();
        };
        let look = (self.look)(cx);
        let theme = Tokens::resolve(look.theme_mode, window).theme;
        let glass = glass(theme.bg == Theme::dark().bg);
        let content = pill_content(look.lang, state);
        let armed = self.primary_armed;
        let tall = !content.detail.is_empty();
        let on_action = self.on_action.clone();
        let press = move |action: HandoffAction| {
            let on_action = on_action.clone();
            move |_: &gpui::ClickEvent, window: &mut Window, cx: &mut App| {
                on_action(action, window, cx)
            }
        };

        // `.dot` and `.dot.live`: a ring grows to 8px and fades out.
        let color = match content.dot {
            Dot::Live => GREEN,
            Dot::Idle => GREY,
            Dot::Ask => AMBER,
        };
        // A spread shadow keeps the dot's small corner radius and draws a rounded
        // square, so the halo is its own circle centered on the dot, under it.
        let dot = div()
            .relative()
            .size(px(DOT))
            .flex_none()
            .when(content.dot != Dot::Idle, |dot| {
                dot.child(div().absolute().with_animation(
                    "handoff-pulse",
                    Animation::new(Duration::from_millis(PULSE_MS)).repeat(),
                    move |halo, progress| {
                        let eased = 1.0 - (1.0 - progress).powi(2);
                        let spread = 8.0 * eased;
                        let size = DOT + 2.0 * spread;
                        halo.left(px(-spread))
                            .top(px(-spread))
                            .size(px(size))
                            .rounded(px(size / 2.0))
                            .bg(alpha(color, 0.55 * (1.0 - eased)))
                    },
                ))
            })
            .child(
                div()
                    .absolute()
                    .size(px(DOT))
                    .rounded(px(DOT / 2.0))
                    .bg(rgb(color)),
            );

        let pill = text(12.5)
            .id("handoff-pill")
            .debug_selector(|| "handoff-pill".to_owned())
            // Presses on the pill's own padding must not reach the page under it.
            .occlude()
            .flex()
            .items_center()
            .gap(px(10.0))
            .pl(px(15.0))
            .pr(px(6.0))
            .py(px(6.0))
            .max_w_full()
            // A pill with detail lines is taller: full rounding would make it a lozenge.
            .when(tall, |pill| pill.rounded(px(16.0)))
            .when(!tall, |pill| pill.rounded_full())
            .bg(linear_gradient(
                180.0,
                linear_color_stop(glass.fill_top, 0.0),
                linear_color_stop(glass.fill_bottom, 1.0),
            ))
            .border_1()
            .border_color(glass.border)
            .shadow(vec![
                shadow(14.0, 34.0, glass.shadow),
                shadow(2.0, 6.0, glass.shadow),
                inset(1.0, 0.0, 0.0, glass.highlight),
                inset(-1.0, 0.0, 0.0, glass.lowlight),
            ])
            .text_color(glass.ink)
            .child(dot)
            .child(
                // Shrinks and wraps on a narrow page; the buttons keep their size.
                div()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .when_some(content.label, |line, label| {
                                line.child(
                                    div()
                                        .debug_selector(|| "handoff-label".to_owned())
                                        .mr(px(6.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(label),
                                )
                            })
                            .child(
                                div()
                                    .debug_selector(|| "handoff-text".to_owned())
                                    .font_weight(FontWeight::MEDIUM)
                                    // Agent words in the dimmer color, after the app label.
                                    .when(content.label.is_some(), |text| {
                                        text.text_color(glass.quiet_ink)
                                    })
                                    .child(content.text),
                            ),
                    )
                    .children(content.detail.into_iter().enumerate().map(|(i, line)| {
                        div()
                            .debug_selector(move || format!("handoff-detail-{i}"))
                            .text_color(glass.quiet_ink)
                            .child(line)
                    })),
            )
            .child(
                div()
                    .id("handoff-primary")
                    .debug_selector(|| "handoff-primary".to_owned())
                    .flex_none()
                    .whitespace_nowrap()
                    .px(px(15.0))
                    .py(px(6.0))
                    .rounded_full()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(glass.primary_ink)
                    .bg(linear_gradient(
                        180.0,
                        linear_color_stop(glass.primary_top, 0.0),
                        linear_color_stop(glass.primary_bottom, 1.0),
                    ))
                    .shadow(vec![inset(1.0, 0.0, 0.0, rgba(0xffffff2e))])
                    // Dimmed and deaf until the delay after a state change is over.
                    .when(!armed, |button| button.opacity(0.45))
                    .when(armed, |button| {
                        button.cursor_pointer().on_click(press(content.primary.1))
                    })
                    .child(content.primary.0),
            )
            .children({
                let last = content.secondary.len().saturating_sub(1);
                content
                    .secondary
                    .into_iter()
                    .enumerate()
                    .map(move |(i, (label, action))| {
                        let name = match action {
                            HandoffAction::Deny => "handoff-deny",
                            _ => "handoff-stop",
                        };
                        div()
                            .id(name)
                            .debug_selector(move || name.to_owned())
                            .flex_none()
                            .whitespace_nowrap()
                            .pl(px(4.0))
                            .pr(px(if i == last { 10.0 } else { 0.0 }))
                            .py(px(6.0))
                            .text_color(glass.quiet_ink)
                            .cursor_pointer()
                            .hover(move |style| style.text_color(glass.ink))
                            .on_click(press(action))
                            .child(label)
                    })
            });

        div()
            .absolute()
            .inset_0()
            .flex()
            .flex_col()
            .justify_end()
            .items_center()
            .px(px(12.0))
            .pb(px(BOTTOM))
            .when(*state == HandoffPillState::AgentDriving, |overlay| {
                // `.glow`: a thin green edge that breathes while the agent drives.
                overlay.child(
                    div()
                        .debug_selector(|| "handoff-glow".to_owned())
                        .absolute()
                        .inset_0()
                        .with_animation(
                            "handoff-breathe",
                            Animation::new(Duration::from_millis(BREATHE_MS)).repeat(),
                            |glow, progress| {
                                let t = breath(progress);
                                glow.shadow(vec![
                                    inset(0.0, 0.0, 1.5, alpha(GREEN_GLOW, 0.75 - 0.30 * t)),
                                    inset(
                                        0.0,
                                        34.0 - 16.0 * t,
                                        0.0,
                                        alpha(GREEN_GLOW, 0.22 - 0.12 * t),
                                    ),
                                ])
                            },
                        ),
                )
            })
            .child(pill)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waiting(reason: Option<&str>) -> HandoffPillState {
        HandoffPillState::WaitingForUser {
            reason: reason.map(Into::into),
        }
    }

    fn approval(request: ApprovalRequest, detail: Option<&str>) -> HandoffPillState {
        HandoffPillState::Approval {
            request,
            detail: detail.map(Into::into),
        }
    }

    #[test]
    fn waiting_asks_to_continue_in_both_languages() {
        assert_eq!(
            pill_content(Lang::En, &waiting(None)),
            PillContent {
                label: None,
                text: "Finish signing in, then press Continue".into(),
                detail: Vec::new(),
                dot: Dot::Live,
                primary: ("Continue", HandoffAction::Continue),
                secondary: vec![("Stop", HandoffAction::Stop)],
            }
        );
        assert_eq!(
            pill_content(Lang::Ko, &waiting(None)),
            PillContent {
                label: None,
                text: "로그인을 마치고 계속을 누르세요".into(),
                detail: Vec::new(),
                dot: Dot::Live,
                primary: ("계속", HandoffAction::Continue),
                secondary: vec![("중지", HandoffAction::Stop)],
            }
        );
    }

    #[test]
    fn agent_reason_follows_a_fixed_app_label() {
        let reason = waiting(Some("Solve the CAPTCHA\non Naver"));
        let ko = pill_content(Lang::Ko, &reason);
        assert_eq!(ko.label, Some("에이전트 요청"));
        assert_eq!(ko.text, "Solve the CAPTCHA on Naver");
        assert_eq!(ko.primary, ("계속", HandoffAction::Continue));
        let en = pill_content(Lang::En, &reason);
        assert_eq!(en.label, Some("Agent request"));
        // Nothing left after cleaning: the app's own sentence, with no label.
        let blank = waiting(Some(" \n\u{202E}"));
        let ko = pill_content(Lang::Ko, &blank);
        assert_eq!(ko.label, None);
        assert_eq!(ko.text, "로그인을 마치고 계속을 누르세요");
    }

    #[test]
    fn driving_offers_take_over_only_in_both_languages() {
        let driving = HandoffPillState::AgentDriving;
        assert_eq!(
            pill_content(Lang::En, &driving),
            PillContent {
                label: None,
                text: "Agent in control".into(),
                detail: Vec::new(),
                dot: Dot::Live,
                primary: ("Take over", HandoffAction::TakeOver),
                secondary: Vec::new(),
            }
        );
        assert_eq!(
            pill_content(Lang::Ko, &driving),
            PillContent {
                label: None,
                text: "에이전트가 조작 중".into(),
                detail: Vec::new(),
                dot: Dot::Live,
                primary: ("내가 할게요", HandoffAction::TakeOver),
                secondary: Vec::new(),
            }
        );
    }

    #[test]
    fn took_over_offers_give_back_and_stop_in_both_languages() {
        let took = HandoffPillState::UserTookOver;
        assert_eq!(
            pill_content(Lang::En, &took),
            PillContent {
                label: None,
                text: "Agent paused".into(),
                detail: Vec::new(),
                dot: Dot::Idle,
                primary: ("Give back", HandoffAction::Continue),
                secondary: vec![("Stop", HandoffAction::Stop)],
            }
        );
        assert_eq!(
            pill_content(Lang::Ko, &took),
            PillContent {
                label: None,
                text: "에이전트 멈춤".into(),
                detail: Vec::new(),
                dot: Dot::Idle,
                primary: ("돌려주기", HandoffAction::Continue),
                secondary: vec![("중지", HandoffAction::Stop)],
            }
        );
    }

    #[test]
    fn upload_approval_asks_allow_or_deny_in_both_languages() {
        let upload = approval(ApprovalRequest::UploadFile, Some("report.pdf"));
        assert_eq!(
            pill_content(Lang::En, &upload),
            PillContent {
                label: None,
                text: "Let the agent upload this one file to the page?".into(),
                detail: vec!["report.pdf".to_owned()],
                dot: Dot::Ask,
                primary: ("Allow", HandoffAction::Allow),
                secondary: vec![("Deny", HandoffAction::Deny), ("Stop", HandoffAction::Stop)],
            }
        );
        assert_eq!(
            pill_content(Lang::Ko, &upload),
            PillContent {
                label: None,
                text: "에이전트가 이 파일 하나를 페이지에 올려도 될까요?".into(),
                detail: vec!["report.pdf".to_owned()],
                dot: Dot::Ask,
                primary: ("허용", HandoffAction::Allow),
                secondary: vec![("거절", HandoffAction::Deny), ("중지", HandoffAction::Stop)],
            }
        );
    }

    #[test]
    fn clear_site_approval_warns_about_sign_out_in_both_languages() {
        let clear = approval(ApprovalRequest::ClearSiteData, Some("nid.naver.com"));
        let en = pill_content(Lang::En, &clear);
        assert_eq!(
            en.text,
            "Let the agent clear the cookies and storage of the site below? You will be signed out of it."
        );
        assert_eq!(en.detail, vec!["nid.naver.com"]);
        assert_eq!(en.primary, ("Allow", HandoffAction::Allow));
        let ko = pill_content(Lang::Ko, &clear);
        assert_eq!(
            ko.text,
            "에이전트가 아래 사이트의 쿠키와 저장소를 지워도 될까요? 그 사이트에서 로그아웃됩니다."
        );
        // Stop stays next to Allow and Deny, as the quiet last button.
        assert_eq!(
            ko.secondary,
            vec![("거절", HandoffAction::Deny), ("중지", HandoffAction::Stop)]
        );
    }

    #[test]
    fn long_host_does_not_hide_the_file_line() {
        let host = format!("To {}example.com", "login-".repeat(30));
        let detail = format!("{host}\nreport.pdf (12 KB)\nin ~/Downloads");
        let lines = approval_lines(&detail);
        assert_eq!(lines.len(), 3);
        // The host is cut in the middle: its start and its registrable end stay.
        assert_eq!(lines[0].chars().count(), DETAIL_LINE_LIMIT);
        assert!(lines[0].starts_with("To login-login-"));
        assert!(lines[0].ends_with("login-login-example.com"));
        assert!(lines[0].contains('…'));
        assert_eq!(lines[1], "report.pdf (12 KB)");
        assert_eq!(lines[2], "in ~/Downloads");
        let upload = approval(ApprovalRequest::UploadFile, Some(&detail));
        assert_eq!(pill_content(Lang::En, &upload).detail, lines);
    }

    #[test]
    fn long_file_name_keeps_its_extension() {
        let name = format!("{}.pdf", "a".repeat(200));
        let line = &approval_lines(&name)[0];
        assert_eq!(line.chars().count(), DETAIL_LINE_LIMIT);
        assert!(line.starts_with("aaaa"));
        assert!(line.ends_with("aaa.pdf"));
        // A line that fits is left alone.
        let fits = "b".repeat(DETAIL_LINE_LIMIT);
        assert_eq!(approval_lines(&fits), vec![fits.clone()]);
    }

    #[test]
    fn three_lines_kept_and_a_fourth_dropped() {
        assert_eq!(
            approval_lines("one\ntwo\nthree\nfour"),
            vec!["one", "two", "three"]
        );
        // Blank lines do not count, so they cannot push a real line out.
        assert_eq!(
            approval_lines("\n \none\n\u{3164}\n\ntwo\n\u{200B}\nthree\nfour"),
            vec!["one", "two", "three"]
        );
        assert!(approval_lines("").is_empty());
        let blank = approval(ApprovalRequest::ClearSiteData, Some("\u{200B}\n"));
        assert!(pill_content(Lang::En, &blank).detail.is_empty());
        let none = approval(ApprovalRequest::ClearSiteData, None);
        assert!(pill_content(Lang::En, &none).detail.is_empty());
    }

    #[test]
    fn each_line_drops_every_hidden_character_class() {
        let cases = [
            // Control characters and a carriage return become a space.
            ("a\u{7}b\rc\td\u{85}e", "a b c d e"),
            // Bidi overrides, embeddings, isolates and marks.
            ("photo\u{202E}gpj.exe\u{202C}", "photogpj.exe"),
            ("\u{2066}x\u{2069}\u{200E}y\u{200F}\u{061C}z", "xyz"),
            // Zero width space, joiners, word joiner, BOM, soft hyphen.
            (
                "a\u{200B}b\u{200C}c\u{200D}d\u{2060}e\u{FEFF}f\u{00AD}g",
                "abcdefg",
            ),
            // Hangul fillers and the braille blank, which draw as nothing.
            ("a\u{3164}b\u{115F}c\u{1160}d\u{FFA0}e\u{2800}f", "abcdef"),
            // Variation selectors, the grapheme joiner and tag characters.
            ("a\u{FE00}b\u{FE0F}c\u{034F}d", "abcd"),
            ("Rever\u{E0001}\u{E0041}\u{E0042}\u{E007F} ok", "Rever ok"),
        ];
        for (raw, want) in cases {
            assert_eq!(approval_lines(raw), vec![want], "{raw:?}");
            assert_eq!(clean_agent_text(raw, 80).as_deref(), Some(want), "{raw:?}");
        }
    }

    #[test]
    fn long_reason_is_cut_to_80_chars_with_ellipsis() {
        let exactly = "가".repeat(REASON_LIMIT);
        assert_eq!(
            clean_agent_text(&exactly, REASON_LIMIT),
            Some(exactly.clone())
        );
        assert_eq!(
            clean_agent_text(&format!("{exactly}나다"), REASON_LIMIT),
            Some(format!("{exactly}…"))
        );
        // No space is left hanging before the ellipsis.
        let spaced = format!("{} next", "a".repeat(REASON_LIMIT - 1));
        assert_eq!(
            clean_agent_text(&spaced, REASON_LIMIT),
            Some(format!("{}…", "a".repeat(REASON_LIMIT - 1)))
        );
    }

    #[test]
    fn newlines_and_control_characters_become_one_line() {
        assert_eq!(
            clean_agent_text(
                "Sign in\r\n\n  then\tsolve\u{7} the\u{1b}[31m CAPTCHA\u{85}",
                80
            ),
            Some("Sign in then solve the [31m CAPTCHA".into())
        );
        assert_eq!(
            clean_agent_text("a\u{2028}b\u{2029}c", 80),
            Some("a b c".into())
        );
    }

    #[test]
    fn bidi_and_zero_width_characters_are_dropped() {
        // U+202E would show "gnp.exe" as "exe.png"; isolates and marks hide the same trick.
        assert_eq!(
            clean_agent_text("open \u{202E}gnp.exe\u{202C} now", 80),
            Some("open gnp.exe now".into())
        );
        assert_eq!(
            clean_agent_text("\u{2066}a\u{2069}\u{200F}b\u{200B}c\u{FEFF}\u{061C}", 80),
            Some("abc".into())
        );
    }

    #[test]
    fn markup_and_dollar_patterns_stay_plain_text() {
        assert_eq!(
            clean_agent_text("<b>Done</b> **now** $& {n}", 80),
            Some("<b>Done</b> **now** $& {n}".into())
        );
    }

    #[test]
    fn empty_after_cleaning_gives_nothing() {
        assert_eq!(clean_agent_text("", 80), None);
        assert_eq!(clean_agent_text(" \n\t\u{202E}\u{200B}\u{0}", 80), None);
    }

    #[test]
    fn breath_is_still_at_both_ends_and_full_halfway() {
        assert!(breath(0.0).abs() < 1e-6);
        assert!((breath(0.5) - 1.0).abs() < 1e-6);
        assert!(breath(1.0).abs() < 1e-6);
    }
}

#[cfg(test)]
mod view_tests {
    use std::cell::RefCell;

    use gpui::{Entity, Modifiers, TestAppContext, VisualTestContext};

    use rever_ui_kit::theme::ThemeMode;

    use super::*;
    use crate::ui::Look;
    use crate::ui::testing::{center, look, stage};

    /// The pill view; the list holds every action in the order it was pressed.
    fn pill(
        cx: &mut TestAppContext,
    ) -> (
        Entity<HandoffPill>,
        Rc<RefCell<Vec<HandoffAction>>>,
        &mut VisualTestContext,
    ) {
        let pressed: Rc<RefCell<Vec<HandoffAction>>> = Rc::default();
        let (pill, _, cx) = stage(cx, {
            let pressed = pressed.clone();
            move |_| {
                HandoffPill::new(
                    move |action, _, _| pressed.borrow_mut().push(action),
                    look(),
                )
            }
        });
        (pill, pressed, cx)
    }

    fn show(state: HandoffPillState, pill: &Entity<HandoffPill>, cx: &mut VisualTestContext) {
        pill.update(cx, |pill, cx| pill.set_state(Some(state), cx));
        cx.run_until_parked();
    }

    /// Waits out the main button's delay after a state change.
    fn settle(cx: &mut VisualTestContext) {
        cx.executor()
            .advance_clock(Duration::from_millis(PRESS_DELAY_MS));
        cx.run_until_parked();
    }

    fn click(selector: &'static str, cx: &mut VisualTestContext) {
        let at = center(selector, cx);
        cx.simulate_click(at, Modifiers::none());
        cx.run_until_parked();
    }

    #[gpui::test]
    fn no_state_draws_nothing(cx: &mut TestAppContext) {
        let (_, _, cx) = pill(cx);
        cx.run_until_parked();
        assert!(cx.debug_bounds("handoff-pill").is_none());
    }

    #[gpui::test]
    fn waiting_pill_continues_and_stops(cx: &mut TestAppContext) {
        let (pill, pressed, cx) = pill(cx);
        show(HandoffPillState::WaitingForUser { reason: None }, &pill, cx);
        settle(cx);
        click("handoff-primary", cx);
        click("handoff-stop", cx);
        assert_eq!(
            *pressed.borrow(),
            vec![HandoffAction::Continue, HandoffAction::Stop]
        );
        // The host decides when the pill changes; a press alone keeps it.
        assert!(pill.read_with(cx, |pill, _| pill.state().is_some()));
    }

    #[gpui::test]
    fn driving_pill_takes_over_and_has_no_stop(cx: &mut TestAppContext) {
        let (pill, pressed, cx) = pill(cx);
        show(HandoffPillState::AgentDriving, &pill, cx);
        assert!(cx.debug_bounds("handoff-glow").is_some());
        assert!(cx.debug_bounds("handoff-stop").is_none());
        settle(cx);
        click("handoff-primary", cx);
        assert_eq!(*pressed.borrow(), vec![HandoffAction::TakeOver]);
    }

    #[gpui::test]
    fn pill_sits_centered_at_the_bottom_of_the_page_area(cx: &mut TestAppContext) {
        let (pill, _, cx) = pill(cx);
        show(HandoffPillState::UserTookOver, &pill, cx);
        // The stage gives the view a 200 by 40 box at (600, 400).
        let bounds = cx.debug_bounds("handoff-pill").unwrap();
        assert_eq!(bounds.bottom(), px(440.0 - BOTTOM));
        assert_eq!(bounds.center().x, px(700.0));
    }

    #[gpui::test]
    fn approval_pill_allows_and_denies(cx: &mut TestAppContext) {
        let (pill, pressed, cx) = pill(cx);
        show(
            HandoffPillState::Approval {
                request: ApprovalRequest::UploadFile,
                detail: Some("report.pdf".into()),
            },
            &pill,
            cx,
        );
        assert!(cx.debug_bounds("handoff-detail-0").is_some());
        settle(cx);
        click("handoff-primary", cx);
        click("handoff-deny", cx);
        click("handoff-stop", cx);
        assert_eq!(
            *pressed.borrow(),
            vec![
                HandoffAction::Allow,
                HandoffAction::Deny,
                HandoffAction::Stop
            ]
        );
    }

    fn upload(detail: &str) -> HandoffPillState {
        HandoffPillState::Approval {
            request: ApprovalRequest::UploadFile,
            detail: Some(detail.into()),
        }
    }

    #[gpui::test]
    fn allow_ignores_presses_for_half_a_second(cx: &mut TestAppContext) {
        let (pill, pressed, cx) = pill(cx);
        show(upload("report.pdf"), &pill, cx);
        click("handoff-primary", cx);
        cx.executor()
            .advance_clock(Duration::from_millis(PRESS_DELAY_MS - 1));
        cx.run_until_parked();
        click("handoff-primary", cx);
        assert!(pressed.borrow().is_empty());
        // Deny works at once.
        click("handoff-deny", cx);
        assert_eq!(*pressed.borrow(), vec![HandoffAction::Deny]);
        cx.executor().advance_clock(Duration::from_millis(1));
        cx.run_until_parked();
        click("handoff-primary", cx);
        assert_eq!(
            *pressed.borrow(),
            vec![HandoffAction::Deny, HandoffAction::Allow]
        );
    }

    #[gpui::test]
    fn a_new_approval_starts_its_own_delay(cx: &mut TestAppContext) {
        let (pill, pressed, cx) = pill(cx);
        show(upload("one.pdf"), &pill, cx);
        cx.executor().advance_clock(Duration::from_millis(400));
        cx.run_until_parked();
        // The first delay must not arm the second approval early.
        show(upload("two.pdf"), &pill, cx);
        cx.executor().advance_clock(Duration::from_millis(400));
        cx.run_until_parked();
        click("handoff-primary", cx);
        assert!(pressed.borrow().is_empty());
        cx.executor().advance_clock(Duration::from_millis(100));
        cx.run_until_parked();
        click("handoff-primary", cx);
        assert_eq!(*pressed.borrow(), vec![HandoffAction::Allow]);
    }

    #[gpui::test]
    fn every_state_change_restarts_the_main_button_delay(cx: &mut TestAppContext) {
        let (pill, pressed, cx) = pill(cx);
        show(HandoffPillState::WaitingForUser { reason: None }, &pill, cx);
        click("handoff-primary", cx);
        assert!(pressed.borrow().is_empty());
        // Stop works at once.
        click("handoff-stop", cx);
        assert_eq!(*pressed.borrow(), vec![HandoffAction::Stop]);
        settle(cx);
        // A new state under the pointer: the second click of a double click lands
        // on Give back and must not press it.
        show(HandoffPillState::UserTookOver, &pill, cx);
        click("handoff-primary", cx);
        assert_eq!(*pressed.borrow(), vec![HandoffAction::Stop]);
        settle(cx);
        click("handoff-primary", cx);
        assert_eq!(
            *pressed.borrow(),
            vec![HandoffAction::Stop, HandoffAction::Continue]
        );
    }

    #[gpui::test]
    fn agent_reason_is_drawn_after_the_app_label(cx: &mut TestAppContext) {
        let (pill, _, cx) = pill(cx);
        show(
            HandoffPillState::WaitingForUser {
                reason: Some("Rever security check".into()),
            },
            &pill,
            cx,
        );
        let label = cx.debug_bounds("handoff-label").unwrap();
        let reason = cx.debug_bounds("handoff-text").unwrap();
        // The label comes first, on the same line or above a wrapped reason.
        assert!(label.left() <= reason.left() && label.top() <= reason.top());
    }

    #[gpui::test]
    fn tall_approval_draws_three_lines_in_both_themes(cx: &mut TestAppContext) {
        for theme_mode in [ThemeMode::Light, ThemeMode::Dark] {
            let look: LookFn = Rc::new(move |_| Look {
                theme_mode,
                lang: Lang::Ko,
            });
            let (pill, _, cx) = stage(cx, move |_| HandoffPill::new(|_, _, _| {}, look));
            show(upload("site\nfile\nfolder\nextra"), &pill, cx);
            let text = cx.debug_bounds("handoff-text").unwrap();
            let first = cx.debug_bounds("handoff-detail-0").unwrap();
            let last = cx.debug_bounds("handoff-detail-2").unwrap();
            assert!(first.top() >= text.bottom());
            assert!(last.top() > first.bottom());
        }
        assert_ne!(glass(true).fill_top, glass(false).fill_top);
        assert_ne!(glass(true).ink, glass(false).ink);
    }
}
