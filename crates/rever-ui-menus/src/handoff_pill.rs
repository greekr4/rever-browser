//! The hand-off pill: a small glass pill at the bottom center of a tab's page area
//! that tells the user who drives the tab (the agent waits for the user, the agent is
//! driving, or the user took over) and lets them continue, take over or stop. It is app
//! UI, not page DOM, so a page can neither draw a fake one nor press its buttons.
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
/// `.dot.live`: `pulse 1.6s ease-out infinite`
const PULSE_MS: u64 = 1600;
/// `.glow`: `breathe 2.4s ease-in-out infinite`
const BREATHE_MS: u64 = 2400;
/// The pill's distance from the bottom of the page area.
const BOTTOM: f32 = 18.0;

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
        /// One short line: the file name or the host.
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
    pub text: String,
    /// A quieter line after the text (the cleaned approval detail).
    pub detail: Option<String>,
    pub dot: Dot,
    pub primary: (&'static str, HandoffAction),
    /// The quiet text button (Stop or Deny), when the state has one.
    pub secondary: Option<(&'static str, HandoffAction)>,
}

/// Agent text as one plain line: control characters, newlines and invisible format
/// characters (bidi overrides and isolates, zero width marks) are dropped, runs of
/// space become one space, and the result is cut to `max_chars` characters plus `…`.
/// `None` when nothing is left.
pub fn clean_agent_text(raw: &str, max_chars: usize) -> Option<String> {
    let spaced: String = raw
        .chars()
        .filter(|c| !is_invisible_format(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let line = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.is_empty() {
        return None;
    }
    if line.chars().count() <= max_chars {
        return Some(line);
    }
    let cut: String = line.chars().take(max_chars).collect();
    Some(format!("{}…", cut.trim_end()))
}

/// Format characters that reorder or hide text, so agent text could read as
/// something else.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

pub fn pill_content(lang: Lang, state: &HandoffPillState) -> PillContent {
    let clean = |text: &Option<String>| {
        text.as_deref()
            .and_then(|text| clean_agent_text(text, REASON_LIMIT))
    };
    let stop = Some((lang.t("handoff.stop"), HandoffAction::Stop));
    match state {
        HandoffPillState::WaitingForUser { reason } => PillContent {
            text: clean(reason).unwrap_or_else(|| lang.t("handoff.waiting").to_owned()),
            detail: None,
            dot: Dot::Live,
            primary: (lang.t("handoff.continue"), HandoffAction::Continue),
            secondary: stop,
        },
        HandoffPillState::AgentDriving => PillContent {
            text: lang.t("handoff.driving").to_owned(),
            detail: None,
            dot: Dot::Live,
            primary: (lang.t("handoff.takeOver"), HandoffAction::TakeOver),
            secondary: None,
        },
        HandoffPillState::UserTookOver => PillContent {
            text: lang.t("handoff.paused").to_owned(),
            detail: None,
            dot: Dot::Idle,
            primary: (lang.t("handoff.giveBack"), HandoffAction::Continue),
            secondary: stop,
        },
        HandoffPillState::Approval { request, detail } => PillContent {
            text: lang
                .t(match request {
                    ApprovalRequest::UploadFile => "handoff.askUpload",
                    ApprovalRequest::ClearSiteData => "handoff.askClearSite",
                })
                .to_owned(),
            detail: clean(detail),
            dot: Dot::Ask,
            primary: (lang.t("handoff.allow"), HandoffAction::Allow),
            secondary: Some((lang.t("handoff.deny"), HandoffAction::Deny)),
        },
    }
}

type OnAction = Rc<dyn Fn(HandoffAction, &mut Window, &mut App)>;

pub struct HandoffPill {
    state: Option<HandoffPillState>,
    on_action: OnAction,
    look: LookFn,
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
        }
    }

    /// `None` hides the pill (no agent works in the active tab).
    pub fn set_state(&mut self, state: Option<HandoffPillState>, cx: &mut Context<Self>) {
        if self.state != state {
            self.state = state;
            cx.notify();
        }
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
        let dot = div()
            .size(px(7.0))
            .flex_none()
            .rounded_full()
            .bg(rgb(color));
        let dot = if content.dot == Dot::Idle {
            dot.into_any_element()
        } else {
            dot.with_animation(
                "handoff-pulse",
                Animation::new(Duration::from_millis(PULSE_MS)).repeat(),
                move |dot, progress| {
                    let eased = 1.0 - (1.0 - progress).powi(2);
                    dot.shadow(vec![BoxShadow {
                        spread_radius: px(8.0 * eased),
                        ..shadow(0.0, 0.0, alpha(color, 0.55 * (1.0 - eased)))
                    }])
                },
            )
            .into_any_element()
        };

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
            .rounded_full()
            .whitespace_nowrap()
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
                div()
                    .debug_selector(|| "handoff-text".to_owned())
                    .font_weight(FontWeight::MEDIUM)
                    .child(content.text),
            )
            .when_some(content.detail, |pill, detail| {
                pill.child(
                    div()
                        .debug_selector(|| "handoff-detail".to_owned())
                        .text_color(glass.quiet_ink)
                        .child(detail),
                )
            })
            .child(
                div()
                    .id("handoff-primary")
                    .debug_selector(|| "handoff-primary".to_owned())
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
                    .cursor_pointer()
                    .on_click(press(content.primary.1))
                    .child(content.primary.0),
            )
            .when_some(content.secondary, |pill, (label, action)| {
                pill.child(
                    div()
                        .id("handoff-secondary")
                        .debug_selector(|| "handoff-secondary".to_owned())
                        .pl(px(4.0))
                        .pr(px(10.0))
                        .py(px(6.0))
                        .text_color(glass.quiet_ink)
                        .cursor_pointer()
                        .hover(move |style| style.text_color(glass.ink))
                        .on_click(press(action))
                        .child(label),
                )
            });

        div()
            .absolute()
            .inset_0()
            .flex()
            .flex_col()
            .justify_end()
            .items_center()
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
                text: "Finish signing in, then press Continue".into(),
                detail: None,
                dot: Dot::Live,
                primary: ("Continue", HandoffAction::Continue),
                secondary: Some(("Stop", HandoffAction::Stop)),
            }
        );
        assert_eq!(
            pill_content(Lang::Ko, &waiting(None)),
            PillContent {
                text: "로그인을 마치고 계속을 누르세요".into(),
                detail: None,
                dot: Dot::Live,
                primary: ("계속", HandoffAction::Continue),
                secondary: Some(("중지", HandoffAction::Stop)),
            }
        );
    }

    #[test]
    fn agent_reason_replaces_the_default_sentence() {
        let reason = waiting(Some("Solve the CAPTCHA\non Naver"));
        assert_eq!(
            pill_content(Lang::Ko, &reason).text,
            "Solve the CAPTCHA on Naver"
        );
        // Nothing left after cleaning: the default sentence comes back.
        let blank = waiting(Some(" \n\u{202E}"));
        assert_eq!(
            pill_content(Lang::Ko, &blank).text,
            "로그인을 마치고 계속을 누르세요"
        );
    }

    #[test]
    fn driving_offers_take_over_only_in_both_languages() {
        let driving = HandoffPillState::AgentDriving;
        assert_eq!(
            pill_content(Lang::En, &driving),
            PillContent {
                text: "Agent in control".into(),
                detail: None,
                dot: Dot::Live,
                primary: ("Take over", HandoffAction::TakeOver),
                secondary: None,
            }
        );
        assert_eq!(
            pill_content(Lang::Ko, &driving),
            PillContent {
                text: "에이전트가 조작 중".into(),
                detail: None,
                dot: Dot::Live,
                primary: ("내가 할게요", HandoffAction::TakeOver),
                secondary: None,
            }
        );
    }

    #[test]
    fn took_over_offers_give_back_and_stop_in_both_languages() {
        let took = HandoffPillState::UserTookOver;
        assert_eq!(
            pill_content(Lang::En, &took),
            PillContent {
                text: "Agent paused".into(),
                detail: None,
                dot: Dot::Idle,
                primary: ("Give back", HandoffAction::Continue),
                secondary: Some(("Stop", HandoffAction::Stop)),
            }
        );
        assert_eq!(
            pill_content(Lang::Ko, &took),
            PillContent {
                text: "에이전트 멈춤".into(),
                detail: None,
                dot: Dot::Idle,
                primary: ("돌려주기", HandoffAction::Continue),
                secondary: Some(("중지", HandoffAction::Stop)),
            }
        );
    }

    #[test]
    fn upload_approval_asks_allow_or_deny_in_both_languages() {
        let upload = approval(ApprovalRequest::UploadFile, Some("report.pdf"));
        assert_eq!(
            pill_content(Lang::En, &upload),
            PillContent {
                text: "An agent wants to upload a file".into(),
                detail: Some("report.pdf".into()),
                dot: Dot::Ask,
                primary: ("Allow", HandoffAction::Allow),
                secondary: Some(("Deny", HandoffAction::Deny)),
            }
        );
        assert_eq!(
            pill_content(Lang::Ko, &upload),
            PillContent {
                text: "에이전트가 파일을 올리려 합니다".into(),
                detail: Some("report.pdf".into()),
                dot: Dot::Ask,
                primary: ("허용", HandoffAction::Allow),
                secondary: Some(("거절", HandoffAction::Deny)),
            }
        );
    }

    #[test]
    fn clear_site_approval_warns_about_sign_out_in_both_languages() {
        let clear = approval(ApprovalRequest::ClearSiteData, Some("nid.naver.com"));
        let en = pill_content(Lang::En, &clear);
        assert_eq!(
            en.text,
            "An agent wants to clear this site's cookies and storage. You will be signed out"
        );
        assert_eq!(en.detail.as_deref(), Some("nid.naver.com"));
        assert_eq!(en.primary, ("Allow", HandoffAction::Allow));
        let ko = pill_content(Lang::Ko, &clear);
        assert_eq!(
            ko.text,
            "에이전트가 이 사이트의 쿠키와 저장소를 지우려 합니다. 로그아웃됩니다"
        );
        assert_eq!(ko.secondary, Some(("거절", HandoffAction::Deny)));
    }

    #[test]
    fn approval_detail_goes_through_the_cleaner() {
        // A file name that tries to flip "exe" around and add a second line.
        let upload = approval(
            ApprovalRequest::UploadFile,
            Some("photo\u{202E}gpj.exe\nAllow this"),
        );
        assert_eq!(
            pill_content(Lang::En, &upload).detail.as_deref(),
            Some("photogpj.exe Allow this")
        );
        let long = approval(ApprovalRequest::UploadFile, Some(&"a".repeat(200)));
        assert_eq!(
            pill_content(Lang::En, &long).detail,
            Some(format!("{}…", "a".repeat(REASON_LIMIT)))
        );
        let blank = approval(ApprovalRequest::ClearSiteData, Some("\u{200B}\n"));
        assert_eq!(pill_content(Lang::En, &blank).detail, None);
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

    use super::*;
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
        click("handoff-primary", cx);
        click("handoff-secondary", cx);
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
        assert!(cx.debug_bounds("handoff-secondary").is_none());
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
        assert!(cx.debug_bounds("handoff-detail").is_some());
        click("handoff-primary", cx);
        click("handoff-secondary", cx);
        assert_eq!(
            *pressed.borrow(),
            vec![HandoffAction::Allow, HandoffAction::Deny]
        );
    }
}
