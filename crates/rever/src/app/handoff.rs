//! The app's side of handing a tab to the user: agents waiting for a held tab, the
//! approvals the pill asks for, what the user's presses do, and what the pill and the
//! favicon ring show. Keyed on the stable tab id, never on a tab's index.

use std::time::{Duration, Instant};

use futures::channel::oneshot;
use gpui::Context;
use rever_tools_api::handoff::{
    Approval, ApprovalKind, ControlState, UserOutcome, handed_off, user_control_refusal,
};
use rever_ui_menus::handoff_pill::{
    ApprovalRequest, HandoffAction, HandoffPillState, REASON_LIMIT, clean_agent_text,
};

use super::{Browser, TabKind};
use crate::bridge::Command;
use crate::engine::TabId;

type Answer<T> = oneshot::Sender<Result<T, String>>;

/// An approval the pill shows on one tab until the user answers or it times out.
pub(crate) struct PendingApproval {
    tab: TabId,
    ticket: u64,
    kind: ApprovalKind,
    /// Agent text: cleaned by the pill before it shows.
    detail: String,
    /// The tab's origin when it asked, for the quiet time after a Deny.
    origin: String,
    answer: Answer<Approval>,
}

/// Agents waiting on tabs the user holds, and the approvals waiting for the user.
#[derive(Default)]
pub(crate) struct Handoffs {
    waits: Vec<(TabId, Answer<UserOutcome>)>,
    approvals: Vec<PendingApproval>,
    tickets: u64,
    /// When the user last denied an upload, on which tab and which origin.
    upload_denied: Vec<(TabId, String, Instant)>,
}

/// After a Deny, uploads on that tab or to that origin are refused this long without
/// a question.
const UPLOAD_DENY_QUIET: Duration = Duration::from_secs(30);

impl Handoffs {
    /// Answer a wait at once when the user does not hold the tab (or it is gone);
    /// otherwise keep it until the user presses a button or the tab closes.
    fn wait(&mut self, tab: Option<(TabId, Option<&ControlState>)>, answer: Answer<UserOutcome>) {
        let outcome = match tab {
            None => UserOutcome::Closed,
            Some((_, Some(ControlState::Stopped))) => UserOutcome::Stopped,
            Some((id, Some(state))) if state.user_has_it() => {
                self.waits.push((id, answer));
                return;
            }
            Some(_) => UserOutcome::Done,
        };
        let _ = answer.send(Ok(outcome));
    }

    /// Tell every agent waiting on `tab` how the wait ended.
    fn finish(&mut self, tab: TabId, outcome: UserOutcome) {
        for (_, answer) in self.waits.extract_if(.., |(id, _)| *id == tab) {
            let _ = answer.send(Ok(outcome));
        }
    }

    /// Keep an approval for `tab`; its ticket, or `None` when one already waits there.
    fn ask(
        &mut self,
        tab: TabId,
        origin: String,
        kind: ApprovalKind,
        detail: String,
        answer: Answer<Approval>,
    ) -> Option<u64> {
        if self.approval_on(tab).is_some() {
            let _ = answer.send(Err(
                "Another approval waits for the user on this tab. Try again after it.".to_owned(),
            ));
            return None;
        }
        // An agent must not wear the user down by asking again right after a Deny,
        // in that tab or in a new tab of the same site.
        self.upload_denied
            .retain(|(_, _, at)| at.elapsed() < UPLOAD_DENY_QUIET);
        let denied = self
            .upload_denied
            .iter()
            .any(|(id, from, _)| *id == tab || (!origin.is_empty() && *from == origin));
        if kind == ApprovalKind::UploadFile && denied {
            let _ = answer.send(Ok(Approval::Denied));
            return None;
        }
        self.tickets += 1;
        self.approvals.push(PendingApproval {
            tab,
            ticket: self.tickets,
            kind,
            detail,
            origin,
            answer,
        });
        Some(self.tickets)
    }

    fn answer_approval(&mut self, tab: TabId, approval: Approval) -> bool {
        let Some(at) = self.approvals.iter().position(|asked| asked.tab == tab) else {
            return false;
        };
        let asked = self.approvals.remove(at);
        if approval == Approval::Denied && asked.kind == ApprovalKind::UploadFile {
            self.upload_denied
                .push((tab, asked.origin.clone(), Instant::now()));
        }
        let _ = asked.answer.send(Ok(approval));
        true
    }

    /// The approval with this ticket ran out of time: the pill drops it.
    fn expire(&mut self, ticket: u64) -> bool {
        let Some(at) = self
            .approvals
            .iter()
            .position(|asked| asked.ticket == ticket)
        else {
            return false;
        };
        let _ = self
            .approvals
            .remove(at)
            .answer
            .send(Ok(Approval::TimedOut));
        true
    }

    pub(crate) fn approval_on(&self, tab: TabId) -> Option<&PendingApproval> {
        self.approvals.iter().find(|asked| asked.tab == tab)
    }

    /// The tab closed: its waits end `closed` and its approval is denied.
    pub(crate) fn closed(&mut self, tab: TabId) {
        self.finish(tab, UserOutcome::Closed);
        self.answer_approval(tab, Approval::Denied);
    }
}

/// What the user's press on the pill does to a tab's state, and what an agent
/// waiting on it learns. `None` when the press does nothing in that state.
fn after_press(
    state: Option<&ControlState>,
    action: HandoffAction,
) -> Option<(ControlState, Option<UserOutcome>)> {
    use ControlState::{Agent, HandedOff, UserTookOver};
    match (state?, action) {
        (HandedOff { .. } | UserTookOver, HandoffAction::Continue) => {
            Some((Agent, Some(UserOutcome::Done)))
        }
        (Agent, HandoffAction::TakeOver) => Some((UserTookOver, None)),
        (Agent | HandedOff { .. } | UserTookOver, HandoffAction::Stop) => {
            Some((ControlState::Stopped, Some(UserOutcome::Stopped)))
        }
        _ => None,
    }
}

/// What the pill shows on a tab: an approval first, then who holds the tab. The
/// agent's own state shows only while an outside agent drives the tab.
fn pill_state(
    state: Option<&ControlState>,
    approval: Option<&PendingApproval>,
    driving: bool,
) -> Option<HandoffPillState> {
    if let Some(asked) = approval {
        return Some(HandoffPillState::Approval {
            request: match asked.kind {
                ApprovalKind::UploadFile => ApprovalRequest::UploadFile,
                ApprovalKind::ClearSiteData => ApprovalRequest::ClearSiteData,
            },
            detail: Some(asked.detail.clone()),
        });
    }
    match state? {
        ControlState::HandedOff { reason } => Some(HandoffPillState::WaitingForUser {
            reason: Some(reason.clone()).filter(|reason| !reason.is_empty()),
        }),
        ControlState::UserTookOver => Some(HandoffPillState::UserTookOver),
        ControlState::Agent if driving => Some(HandoffPillState::AgentDriving),
        _ => None,
    }
}

/// The green ring around an agent tab's favicon: `Some(true)` pulses while the tab
/// waits for the user. A user's tab and a stopped one get none.
pub(crate) fn favicon_ring(state: Option<&ControlState>, asking: bool) -> Option<bool> {
    match state? {
        ControlState::Stopped => None,
        ControlState::HandedOff { .. } => Some(true),
        _ => Some(asking),
    }
}

impl Browser {
    fn tab_numbered(&self, number: u32) -> Option<usize> {
        self.tabs.iter().position(|tab| tab.id.0 == number)
    }

    /// The pill of the shown tab.
    pub(crate) fn handoff_pill_state(&self) -> Option<HandoffPillState> {
        let tab = self.tabs.get(self.active)?;
        pill_state(
            tab.control.state.as_ref(),
            self.handoffs.approval_on(tab.id),
            self.agent_on(tab),
        )
    }

    /// The ring around a tab's favicon (see [`favicon_ring`]).
    pub(crate) fn favicon_ring(&self, index: usize) -> Option<bool> {
        let tab = self.tabs.get(index)?;
        let asking = self.handoffs.approval_on(tab.id).is_some();
        favicon_ring(tab.control.state.as_ref(), asking)
    }

    /// A press on the shown tab's pill. Only the user reaches this: the pill is app
    /// UI that no page and no tool can press.
    pub(crate) fn press_pill(&mut self, action: HandoffAction, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return;
        };
        let id = tab.id;
        match action {
            HandoffAction::Allow | HandoffAction::Deny => {
                let approval = match action {
                    HandoffAction::Allow => Approval::Allowed,
                    _ => Approval::Denied,
                };
                self.handoffs.answer_approval(id, approval);
            }
            _ => {
                let Some((next, outcome)) = after_press(tab.control.state.as_ref(), action) else {
                    return;
                };
                tab.control.state = Some(next);
                if let Some(outcome) = outcome {
                    self.handoffs.finish(id, outcome);
                }
            }
        }
        cx.notify();
    }

    /// A real click or key press of the user in the page. Synthetic input of the
    /// agents goes to the engine without passing here, so it never counts.
    pub(crate) fn user_touched_page(&mut self, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(self.active) else {
            return;
        };
        if tab.control.state == Some(ControlState::Agent) && self.agent_on(tab) {
            self.tabs[self.active].control.state = Some(ControlState::UserTookOver);
            cx.notify();
        }
    }

    /// Why an outside agent's page command must not run: the user holds its tab.
    /// The control server already refuses drive tools on such a tab; this stops a
    /// command of a call that started before the user took the tab.
    pub(super) fn held_refusal(&self, command: &Command) -> Option<String> {
        let index = match command {
            Command::Navigate(target, ..) => self.target_index(*target)?,
            Command::Back(_) | Command::Forward(_) | Command::Reload(_) | Command::Input(..) => {
                self.active
            }
            _ => return None,
        };
        let tab = self.tabs.get(index)?;
        let state = tab
            .control
            .state
            .as_ref()
            .filter(|state| state.user_has_it())?;
        Some(user_control_refusal(tab.id.0, state))
    }

    pub(super) fn hand_off(
        &mut self,
        number: u32,
        reason: &str,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        let index = self
            .tab_numbered(number)
            .ok_or_else(|| format!("no open tab t{number}"))?;
        let tab = &mut self.tabs[index];
        if tab.kind != TabKind::Web {
            return Err("This tab is not a page. Only a page tab can be handed off.".to_owned());
        }
        let reason = clean_agent_text(reason, REASON_LIMIT).unwrap_or_default();
        tab.control.state = Some(handed_off(number, tab.control.state.as_ref(), reason)?);
        cx.notify();
        Ok(())
    }

    pub(super) fn wait_for_user(&mut self, number: u32, answer: Answer<UserOutcome>) {
        let tab = self
            .tab_numbered(number)
            .map(|index| (self.tabs[index].id, self.tabs[index].control.state.clone()));
        let tab = tab.as_ref().map(|(id, state)| (*id, state.as_ref()));
        self.handoffs.wait(tab, answer);
    }

    /// Show an approval on the pill of tab `t<number>` and answer it when the user
    /// presses Allow or Deny, the tab closes, or `timeout` passes.
    pub(super) fn ask_approval(
        &mut self,
        number: u32,
        kind: ApprovalKind,
        detail: String,
        timeout: Duration,
        answer: Answer<Approval>,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.tab_numbered(number) else {
            let _ = answer.send(Err(format!("no open tab t{number}")));
            return;
        };
        let id = self.tabs[index].id;
        let origin = url::Url::parse(&self.tabs[index].url)
            .map(|url| url.origin())
            .ok()
            .filter(url::Origin::is_tuple)
            .map(|origin| origin.ascii_serialization())
            .unwrap_or_default();
        let Some(ticket) = self.handoffs.ask(id, origin, kind, detail, answer) else {
            return;
        };
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(timeout).await;
            let _ = this.update(cx, |this, cx| {
                if this.handoffs.expire(ticket) {
                    cx.notify();
                }
            });
        })
        .detach();
    }
}

impl Browser {
    /// Set the shown tab up as one `--ui-shot` scene of the hand-off: `none`,
    /// `driving`, `waiting`, `took-over` or `approval`.
    pub(super) fn ui_shot_handoff(&mut self, scene: &str, cx: &mut Context<Self>) {
        let id = self.tabs[self.active].id;
        self.handoffs.answer_approval(id, Approval::Denied);
        let tab = &mut self.tabs[self.active];
        tab.control.opened_by = if scene == "none" {
            rever_tools_api::tool::TabOwner::User
        } else {
            rever_tools_api::tool::TabOwner::Agent
        };
        tab.control.state = match scene {
            "none" => None,
            "waiting" => Some(ControlState::HandedOff {
                reason: "Sign in to the test shop, then press Continue".to_owned(),
            }),
            "took-over" => Some(ControlState::UserTookOver),
            _ => Some(ControlState::Agent),
        };
        tab.agent_acted = (scene == "driving").then(std::time::Instant::now);
        if scene == "driving" {
            self.watch_agent_marks(cx);
        }
        if scene == "approval" {
            let (answer, _) = oneshot::channel();
            self.handoffs.ask(
                id,
                String::new(),
                ApprovalKind::UploadFile,
                "report.pdf\nfrom ~/Downloads to shop.test".to_owned(),
                answer,
            );
        }
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use futures::FutureExt;

    use super::*;

    fn held() -> ControlState {
        ControlState::HandedOff {
            reason: "Sign in".into(),
        }
    }

    /// The answer a wait got at once, if any.
    fn wait_now(
        handoffs: &mut Handoffs,
        tab: Option<(TabId, Option<&ControlState>)>,
    ) -> Option<UserOutcome> {
        let (answer, answered) = oneshot::channel();
        handoffs.wait(tab, answer);
        answered.now_or_never().map(|got| got.unwrap().unwrap())
    }

    #[test]
    fn a_wait_ends_at_once_unless_the_user_holds_the_tab() {
        let mut handoffs = Handoffs::default();
        let tab = TabId(3);
        assert_eq!(wait_now(&mut handoffs, None), Some(UserOutcome::Closed));
        let agent = ControlState::Agent;
        assert_eq!(
            wait_now(&mut handoffs, Some((tab, Some(&agent)))),
            Some(UserOutcome::Done)
        );
        assert_eq!(
            wait_now(&mut handoffs, Some((tab, None))),
            Some(UserOutcome::Done)
        );
        let stopped = ControlState::Stopped;
        assert_eq!(
            wait_now(&mut handoffs, Some((tab, Some(&stopped)))),
            Some(UserOutcome::Stopped)
        );
        assert_eq!(wait_now(&mut handoffs, Some((tab, Some(&held())))), None);
        assert_eq!(handoffs.waits.len(), 1);
    }

    #[test]
    fn a_kept_wait_ends_with_the_users_press_or_the_tab_closing() {
        for (outcome, closes) in [
            (UserOutcome::Done, false),
            (UserOutcome::Stopped, false),
            (UserOutcome::Closed, true),
        ] {
            let mut handoffs = Handoffs::default();
            let (answer, mut answered) = oneshot::channel();
            let state = held();
            handoffs.wait(Some((TabId(3), Some(&state))), answer);
            // Another tab's press does not end it.
            handoffs.finish(TabId(4), UserOutcome::Done);
            assert_eq!(answered.try_recv(), Ok(None));
            if closes {
                handoffs.closed(TabId(3));
            } else {
                handoffs.finish(TabId(3), outcome);
            }
            assert_eq!(answered.try_recv(), Ok(Some(Ok(outcome))));
        }
    }

    #[test]
    fn only_the_users_buttons_move_the_state() {
        let agent = ControlState::Agent;
        let took = ControlState::UserTookOver;
        let stopped = ControlState::Stopped;
        assert_eq!(
            after_press(Some(&held()), HandoffAction::Continue),
            Some((ControlState::Agent, Some(UserOutcome::Done)))
        );
        assert_eq!(
            after_press(Some(&took), HandoffAction::Continue),
            Some((ControlState::Agent, Some(UserOutcome::Done)))
        );
        assert_eq!(
            after_press(Some(&agent), HandoffAction::TakeOver),
            Some((ControlState::UserTookOver, None))
        );
        for state in [&agent, &took, &held()] {
            assert_eq!(
                after_press(Some(state), HandoffAction::Stop),
                Some((ControlState::Stopped, Some(UserOutcome::Stopped)))
            );
        }
        // A stopped tab and a user's own tab stay as they are.
        for action in [
            HandoffAction::Continue,
            HandoffAction::TakeOver,
            HandoffAction::Stop,
        ] {
            assert_eq!(after_press(Some(&stopped), action), None);
            assert_eq!(after_press(None, action), None);
        }
    }

    #[test]
    fn approvals_are_allowed_denied_or_time_out() {
        for (answer, expected) in [
            (Some(Approval::Allowed), Approval::Allowed),
            (Some(Approval::Denied), Approval::Denied),
            (None, Approval::TimedOut),
        ] {
            let mut handoffs = Handoffs::default();
            let (sender, mut answered) = oneshot::channel();
            let ticket = handoffs
                .ask(
                    TabId(3),
                    "https://a.test".into(),
                    ApprovalKind::UploadFile,
                    "a.pdf".into(),
                    sender,
                )
                .unwrap();
            assert!(handoffs.approval_on(TabId(3)).is_some());
            match answer {
                Some(answer) => assert!(handoffs.answer_approval(TabId(3), answer)),
                None => assert!(handoffs.expire(ticket)),
            }
            assert_eq!(answered.try_recv(), Ok(Some(Ok(expected))));
            // The pill drops it, and a late timer finds nothing.
            assert!(handoffs.approval_on(TabId(3)).is_none());
            assert!(!handoffs.expire(ticket));
        }
    }

    #[test]
    fn after_a_deny_uploads_on_that_tab_are_refused_for_a_while() {
        let mut handoffs = Handoffs::default();
        let (sender, _) = oneshot::channel();
        handoffs.ask(
            TabId(3),
            "https://a.test".into(),
            ApprovalKind::UploadFile,
            "a.pdf".into(),
            sender,
        );
        assert!(handoffs.answer_approval(TabId(3), Approval::Denied));
        let (again, mut again_answer) = oneshot::channel();
        assert_eq!(
            handoffs.ask(
                TabId(3),
                "https://a.test".into(),
                ApprovalKind::UploadFile,
                "a.pdf".into(),
                again
            ),
            None
        );
        assert_eq!(again_answer.try_recv(), Ok(Some(Ok(Approval::Denied))));
        assert!(handoffs.approval_on(TabId(3)).is_none());
        // A new tab of the same site is refused too.
        let (same_site, mut same_site_answer) = oneshot::channel();
        assert_eq!(
            handoffs.ask(
                TabId(5),
                "https://a.test".into(),
                ApprovalKind::UploadFile,
                "a.pdf".into(),
                same_site
            ),
            None
        );
        assert_eq!(same_site_answer.try_recv(), Ok(Some(Ok(Approval::Denied))));
        // Another tab of another site, and another kind on the same tab, still ask.
        let (other, _) = oneshot::channel();
        assert!(
            handoffs
                .ask(
                    TabId(4),
                    "https://b.test".into(),
                    ApprovalKind::UploadFile,
                    "a.pdf".into(),
                    other
                )
                .is_some()
        );
        let (clear, _) = oneshot::channel();
        assert!(
            handoffs
                .ask(
                    TabId(3),
                    "https://a.test".into(),
                    ApprovalKind::ClearSiteData,
                    "a.test".into(),
                    clear
                )
                .is_some()
        );
        handoffs.answer_approval(TabId(3), Approval::Denied);
        // 30 seconds later the tab asks again.
        for denied in &mut handoffs.upload_denied {
            denied.2 -= UPLOAD_DENY_QUIET;
        }
        let (later, _) = oneshot::channel();
        assert!(
            handoffs
                .ask(
                    TabId(3),
                    "https://a.test".into(),
                    ApprovalKind::UploadFile,
                    "a.pdf".into(),
                    later
                )
                .is_some()
        );
    }

    #[test]
    fn a_second_approval_on_a_tab_waits_its_turn_and_closing_denies() {
        let mut handoffs = Handoffs::default();
        let (first, mut first_answer) = oneshot::channel();
        handoffs.ask(
            TabId(3),
            "https://a.test".into(),
            ApprovalKind::ClearSiteData,
            "a.test".into(),
            first,
        );
        let (second, mut second_answer) = oneshot::channel();
        assert_eq!(
            handoffs.ask(
                TabId(3),
                "https://a.test".into(),
                ApprovalKind::UploadFile,
                "b.pdf".into(),
                second
            ),
            None
        );
        assert!(matches!(second_answer.try_recv(), Ok(Some(Err(_)))));
        handoffs.closed(TabId(3));
        assert_eq!(first_answer.try_recv(), Ok(Some(Ok(Approval::Denied))));
    }

    #[test]
    fn the_pill_shows_an_approval_first_then_who_holds_the_tab() {
        let (sender, _answered) = oneshot::channel();
        let mut handoffs = Handoffs::default();
        handoffs.ask(
            TabId(3),
            "https://a.test".into(),
            ApprovalKind::UploadFile,
            "a.pdf".into(),
            sender,
        );
        let asked = handoffs.approval_on(TabId(3));
        assert_eq!(
            pill_state(Some(&held()), asked, true),
            Some(HandoffPillState::Approval {
                request: ApprovalRequest::UploadFile,
                detail: Some("a.pdf".into()),
            })
        );
        assert_eq!(
            pill_state(Some(&held()), None, false),
            Some(HandoffPillState::WaitingForUser {
                reason: Some("Sign in".into())
            })
        );
        let took = ControlState::UserTookOver;
        assert_eq!(
            pill_state(Some(&took), None, false),
            Some(HandoffPillState::UserTookOver)
        );
        let agent = ControlState::Agent;
        assert_eq!(
            pill_state(Some(&agent), None, true),
            Some(HandoffPillState::AgentDriving)
        );
        // The agent's tab while no agent drives it, a stopped tab and a user tab: no pill.
        assert_eq!(pill_state(Some(&agent), None, false), None);
        assert_eq!(pill_state(Some(&ControlState::Stopped), None, true), None);
        assert_eq!(pill_state(None, None, true), None);
    }

    #[test]
    fn the_ring_marks_agent_tabs_and_pulses_while_the_user_is_needed() {
        let agent = ControlState::Agent;
        assert_eq!(favicon_ring(Some(&agent), false), Some(false));
        assert_eq!(favicon_ring(Some(&agent), true), Some(true));
        assert_eq!(favicon_ring(Some(&held()), false), Some(true));
        assert_eq!(
            favicon_ring(Some(&ControlState::UserTookOver), false),
            Some(false)
        );
        assert_eq!(favicon_ring(Some(&ControlState::Stopped), true), None);
        assert_eq!(favicon_ring(None, true), None);
    }
}
