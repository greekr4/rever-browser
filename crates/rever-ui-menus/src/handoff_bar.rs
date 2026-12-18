//! The hand-off bar: one row over a tab's page while an outside agent has handed that
//! tab to the user (amber, the agent waits for Done) or the user has taken it over
//! (blue, the agent is paused). It is app UI, not page DOM, so a page can neither draw
//! a fake one nor press its buttons. The host feeds it a [`HandoffBarState`] for the
//! active tab and decides what Done and Stop agent do.

use std::rc::Rc;

use gpui::{App, Context, FontWeight, Rgba, Window, div, prelude::*, px, rgb};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::theme::Theme;

use crate::ui::{LookFn, Tokens, text};

/// The agent's reason is cut to this many characters (plus an ellipsis).
pub const REASON_LIMIT: usize = 80;
/// The agent's name is cut to this many characters (plus an ellipsis).
pub const NAME_LIMIT: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffKind {
    /// The agent handed the tab over (a sign-in or a CAPTCHA) and waits for Done.
    WaitingForUser,
    /// The user clicked or typed in the agent's tab, so the agent is paused.
    UserTookOver,
}

/// What the bar shows for one tab. `reason` and `agent_name` come from the agent and
/// are untrusted: [`bar_content`] cleans them before they reach the screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffBarState {
    pub kind: HandoffKind,
    pub reason: Option<String>,
    pub agent_name: Option<String>,
}

/// The text of the bar for one state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BarContent {
    /// Bold first sentence.
    pub headline: String,
    /// Plain sentence after the headline.
    pub hint: Option<&'static str>,
    /// The cleaned reason line, with its label.
    pub reason: Option<String>,
    /// Gives the tab back to the agent: Done, or Give back to agent.
    pub primary: &'static str,
    pub stop: &'static str,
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

/// Format characters that reorder or hide text: a page title or reason could use them
/// to make the bar read as something else.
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

pub fn bar_content(lang: Lang, state: &HandoffBarState) -> BarContent {
    let name = state
        .agent_name
        .as_deref()
        .and_then(|name| clean_agent_text(name, NAME_LIMIT));
    let (plain, named) = match state.kind {
        HandoffKind::WaitingForUser => ("handoff.waiting", "handoff.waitingNamed"),
        HandoffKind::UserTookOver => ("handoff.tookOver", "handoff.tookOverNamed"),
    };
    // A literal replace, not `fill`: `fill` reads `$` patterns the way JavaScript does.
    let headline = match &name {
        Some(name) => lang.t(named).replace("{agent}", name),
        None => lang.t(plain).to_owned(),
    };
    let (hint, primary) = match state.kind {
        HandoffKind::WaitingForUser => (Some(lang.t("handoff.waitingHint")), "handoff.done"),
        HandoffKind::UserTookOver => (None, "handoff.giveBack"),
    };
    BarContent {
        headline,
        hint,
        reason: state
            .reason
            .as_deref()
            .and_then(|reason| clean_agent_text(reason, REASON_LIMIT))
            .map(|reason| format!("{} {reason}", lang.t("handoff.reason"))),
        primary: lang.t(primary),
        stop: lang.t("handoff.stop"),
    }
}

type Action = Rc<dyn Fn(&mut Window, &mut App)>;

pub struct HandoffBar {
    state: Option<HandoffBarState>,
    /// Gives the tab back to the agent (Done, or Give back to agent).
    on_done: Action,
    on_stop: Action,
    look: LookFn,
}

impl HandoffBar {
    pub fn new(
        on_done: impl Fn(&mut Window, &mut App) + 'static,
        on_stop: impl Fn(&mut Window, &mut App) + 'static,
        look: LookFn,
    ) -> Self {
        Self {
            state: None,
            on_done: Rc::new(on_done),
            on_stop: Rc::new(on_stop),
            look,
        }
    }

    /// `None` hides the bar (the active tab is not handed off).
    pub fn set_state(&mut self, state: Option<HandoffBarState>, cx: &mut Context<Self>) {
        if self.state != state {
            self.state = state;
            cx.notify();
        }
    }

    pub fn state(&self) -> Option<&HandoffBarState> {
        self.state.as_ref()
    }
}

/// Background and bottom line of the bar, and the fill of the Done button.
struct BarColors {
    bg: Rgba,
    line: Rgba,
    go: Rgba,
}

fn bar_colors(kind: HandoffKind, dark: bool) -> BarColors {
    let (bg, line) = match (kind, dark) {
        (HandoffKind::WaitingForUser, false) => (0xfff6dc, 0xecd28a),
        (HandoffKind::WaitingForUser, true) => (0x3a2e10, 0x6b5418),
        (HandoffKind::UserTookOver, false) => (0xeaf1ff, 0xb9cdf5),
        (HandoffKind::UserTookOver, true) => (0x14233f, 0x2c4a80),
    };
    BarColors {
        bg: rgb(bg),
        line: rgb(line),
        go: rgb(0x16a34a),
    }
}

impl Render for HandoffBar {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(state) = &self.state else {
            return div();
        };
        let look = (self.look)(cx);
        let theme = Tokens::resolve(look.theme_mode, window).theme;
        let colors = bar_colors(state.kind, theme.bg == Theme::dark().bg);
        let content = bar_content(look.lang, state);
        let (on_done, on_stop) = (self.on_done.clone(), self.on_stop.clone());

        let button = |id: &'static str| {
            text(12.0)
                .id(id)
                .debug_selector(move || id.to_owned())
                .flex_none()
                .px(px(12.0))
                .py(px(5.0))
                .rounded(px(7.0))
                .border_1()
                .font_weight(FontWeight::MEDIUM)
                .cursor_pointer()
        };

        text(12.5)
            .debug_selector(|| "handoff-bar".to_owned())
            .w_full()
            .flex()
            .items_center()
            .gap(px(10.0))
            .px(px(12.0))
            .py(px(8.0))
            .bg(colors.bg)
            .border_b_1()
            .border_color(colors.line)
            .text_color(theme.text)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(content.headline),
                            )
                            .when_some(content.hint, |row, hint| row.child(hint)),
                    )
                    .when_some(content.reason, |msg, reason| {
                        msg.child(
                            text(11.5)
                                .debug_selector(|| "handoff-reason".to_owned())
                                .mt(px(2.0))
                                .text_color(theme.text_dim)
                                .child(reason),
                        )
                    }),
            )
            .child(
                button("handoff-done")
                    .bg(colors.go)
                    .border_color(colors.go)
                    .text_color(rgb(0xffffff))
                    .font_weight(FontWeight::SEMIBOLD)
                    .on_click(move |_, window, cx| on_done(window, cx))
                    .child(content.primary),
            )
            .child(
                button("handoff-stop")
                    .bg(theme.bg)
                    .border_color(theme.border_2)
                    .hover(move |style| style.bg(theme.surface_3))
                    .on_click(move |_, window, cx| on_stop(window, cx))
                    .child(content.stop),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(kind: HandoffKind, reason: Option<&str>, agent: Option<&str>) -> HandoffBarState {
        HandoffBarState {
            kind,
            reason: reason.map(Into::into),
            agent_name: agent.map(Into::into),
        }
    }

    #[test]
    fn waiting_state_asks_for_done_in_both_languages() {
        let waiting = state(HandoffKind::WaitingForUser, Some("Sign in to Naver"), None);
        assert_eq!(
            bar_content(Lang::En, &waiting),
            BarContent {
                headline: "The agent is waiting for you.".into(),
                hint: Some("Finish it yourself, then click Done."),
                reason: Some("Reason from the agent: Sign in to Naver".into()),
                primary: "Done",
                stop: "Stop agent",
            }
        );
        assert_eq!(
            bar_content(Lang::Ko, &waiting),
            BarContent {
                headline: "에이전트가 기다립니다.".into(),
                hint: Some("직접 마친 뒤 완료를 눌러 주세요."),
                reason: Some("에이전트가 남긴 이유: Sign in to Naver".into()),
                primary: "완료",
                stop: "에이전트 중지",
            }
        );
    }

    #[test]
    fn took_over_state_offers_give_back_in_both_languages() {
        let took = state(HandoffKind::UserTookOver, None, None);
        assert_eq!(
            bar_content(Lang::En, &took),
            BarContent {
                headline: "You took over. The agent is paused.".into(),
                hint: None,
                reason: None,
                primary: "Give back to agent",
                stop: "Stop agent",
            }
        );
        assert_eq!(
            bar_content(Lang::Ko, &took),
            BarContent {
                headline: "직접 조작해서 에이전트가 멈췄습니다.".into(),
                hint: None,
                reason: None,
                primary: "에이전트에게 돌려주기",
                stop: "에이전트 중지",
            }
        );
    }

    #[test]
    fn agent_name_stays_english_in_korean_headline() {
        let waiting = state(HandoffKind::WaitingForUser, None, Some("Claude Code"));
        assert_eq!(
            bar_content(Lang::En, &waiting).headline,
            "Claude Code is waiting for you."
        );
        assert_eq!(
            bar_content(Lang::Ko, &waiting).headline,
            "에이전트(Claude Code)가 기다립니다."
        );
        let took = state(HandoffKind::UserTookOver, None, Some("Codex"));
        assert_eq!(
            bar_content(Lang::En, &took).headline,
            "You took over. Codex is paused."
        );
        assert_eq!(
            bar_content(Lang::Ko, &took).headline,
            "직접 조작해서 에이전트(Codex)가 멈췄습니다."
        );
    }

    #[test]
    fn dollar_patterns_and_placeholders_in_agent_text_stay_literal() {
        let waiting = state(
            HandoffKind::WaitingForUser,
            Some("pay $$5 {agent} $&"),
            Some("x$&y {agent}"),
        );
        let content = bar_content(Lang::En, &waiting);
        assert_eq!(content.headline, "x$&y {agent} is waiting for you.");
        assert_eq!(
            content.reason.as_deref(),
            Some("Reason from the agent: pay $$5 {agent} $&")
        );
    }

    #[test]
    fn blank_or_invisible_name_falls_back_to_the_agent() {
        let waiting = state(HandoffKind::WaitingForUser, None, Some(" \u{202E}\n"));
        assert_eq!(
            bar_content(Lang::En, &waiting).headline,
            "The agent is waiting for you."
        );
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
    fn markup_is_shown_as_plain_text() {
        assert_eq!(
            clean_agent_text("<b>Done</b> **now**", 80),
            Some("<b>Done</b> **now**".into())
        );
    }

    #[test]
    fn empty_after_cleaning_means_no_reason_line() {
        assert_eq!(clean_agent_text("", 80), None);
        assert_eq!(clean_agent_text(" \n\t\u{202E}\u{200B}\u{0}", 80), None);
        let waiting = state(HandoffKind::WaitingForUser, Some("\n\u{2067}  "), None);
        assert_eq!(bar_content(Lang::En, &waiting).reason, None);
    }
}

#[cfg(test)]
mod view_tests {
    use std::cell::RefCell;

    use gpui::{Entity, Modifiers, TestAppContext, VisualTestContext};

    use super::*;
    use crate::ui::testing::{center, look, stage};

    /// The bar view; the list holds "done" and "stop" in the order they were pressed.
    fn bar(
        cx: &mut TestAppContext,
    ) -> (
        Entity<HandoffBar>,
        Rc<RefCell<Vec<&'static str>>>,
        &mut VisualTestContext,
    ) {
        let pressed: Rc<RefCell<Vec<&'static str>>> = Rc::default();
        let (bar, _, cx) = stage(cx, {
            let (done, stop) = (pressed.clone(), pressed.clone());
            move |_| {
                HandoffBar::new(
                    move |_, _| done.borrow_mut().push("done"),
                    move |_, _| stop.borrow_mut().push("stop"),
                    look(),
                )
            }
        });
        (bar, pressed, cx)
    }

    fn show(state: Option<HandoffBarState>, bar: &Entity<HandoffBar>, cx: &mut VisualTestContext) {
        bar.update(cx, |bar, cx| bar.set_state(state, cx));
        cx.run_until_parked();
    }

    fn click(selector: &'static str, cx: &mut VisualTestContext) {
        let at = center(selector, cx);
        cx.simulate_click(at, Modifiers::none());
        cx.run_until_parked();
    }

    #[gpui::test]
    fn no_state_draws_nothing(cx: &mut TestAppContext) {
        let (_, _, cx) = bar(cx);
        cx.run_until_parked();
        assert!(cx.debug_bounds("handoff-bar").is_none());
    }

    #[gpui::test]
    fn buttons_report_done_and_stop(cx: &mut TestAppContext) {
        let (bar, pressed, cx) = bar(cx);
        show(
            Some(HandoffBarState {
                kind: HandoffKind::WaitingForUser,
                reason: Some("Sign in".into()),
                agent_name: None,
            }),
            &bar,
            cx,
        );
        assert!(cx.debug_bounds("handoff-reason").is_some());
        click("handoff-done", cx);
        click("handoff-stop", cx);
        assert_eq!(*pressed.borrow(), vec!["done", "stop"]);
        // The host decides when the bar goes; a press alone does not hide it.
        assert!(bar.read_with(cx, |bar, _| bar.state().is_some()));
    }

    #[gpui::test]
    fn took_over_bar_gives_back_with_the_same_callback(cx: &mut TestAppContext) {
        let (bar, pressed, cx) = bar(cx);
        show(
            Some(HandoffBarState {
                kind: HandoffKind::UserTookOver,
                reason: None,
                agent_name: Some("Codex".into()),
            }),
            &bar,
            cx,
        );
        click("handoff-done", cx);
        assert_eq!(*pressed.borrow(), vec!["done"]);
        show(None, &bar, cx);
        assert!(bar.read_with(cx, |bar, _| bar.state().is_none()));
    }
}
