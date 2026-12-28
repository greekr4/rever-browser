//! The app's side of handing a tab to the user: agents waiting for a held tab, the
//! approvals the pill asks for, what the user's presses do, and what the pill and the
//! favicon ring show. Keyed on the stable tab id, never on a tab's index.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::channel::oneshot;
use gpui::Context;
use rever_core::traffic::{RequestPatch, TrafficStore};
use rever_tools_api::handoff::{
    Approval, ApprovalDetail, ControlState, USER_HAS_CONTROL, UserOutcome, handed_off,
    user_control_refusal,
};
use rever_ui_menus::handoff_pill::{
    HandoffAction, HandoffPillState, REASON_LIMIT, clean_agent_text,
};

use super::space::SCAN_SPACE;
use super::{Browser, Tab, TabKind};
use crate::bridge::{Command, Target};
use crate::engine::TabId;

/// The longest an approval waits for the user, whatever the tool asks.
pub(crate) const APPROVAL_MAX_WAIT: Duration = Duration::from_secs(120);

type Answer<T> = oneshot::Sender<Result<T, String>>;

/// The engine ids of the tabs the user holds now, shared with the network tap.
pub(crate) type HeldTabs = Arc<Mutex<HashSet<u64>>>;

/// Whether what tab `tab` sent, got or showed now is the user's: the tab is held.
/// Something no tab is known for (a beacon, a service worker) may be the held tab's,
/// so it counts while any tab is held.
pub(crate) fn held_now(held: &HeldTabs, tab: Option<u64>) -> bool {
    let held = held
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    !held.is_empty() && tab.is_none_or(|tab| held.contains(&tab))
}

/// The engine ids of the tabs the user holds, and whether the user holds any tab.
/// A held tab asleep has no engine id, yet it still counts as held.
fn held_tabs_of(tabs: &[Tab], engine_id: impl Fn(TabId) -> Option<u64>) -> (HashSet<u64>, bool) {
    let holds = |tab: &&Tab| {
        tab.control
            .state
            .as_ref()
            .is_some_and(ControlState::user_has_it)
    };
    let held = tabs
        .iter()
        .filter(holds)
        .filter_map(|tab| engine_id(tab.id));
    (held.collect(), tabs.iter().any(|tab| holds(&tab)))
}

/// The console switch for `any` held tab: a console line names no tab, so while any
/// tab is held every line is the user's. It goes off only once a pump has ended,
/// `None` meaning it stays as it is.
fn console_switch(any: bool, pump_ended: bool) -> Option<bool> {
    (any || pump_ended).then_some(any)
}

/// Mark the stored request `id` when its tab is held now: something the user sent
/// or got there (a sign in, a code) stays private to them. A page's inline scripts
/// are marked with it. Call it under the store lock the event was stored with, so
/// no reader sees the row unmarked.
pub(crate) fn mark_held(store: &mut TrafficStore, held: &HeldTabs, id: &str, tab: Option<u64>) {
    let tab = tab.or_else(|| store.get(id).and_then(|entry| entry.tab_id));
    // A request sent while held and answered after Continue: its inline scripts
    // are the user's too.
    let request_held = store.get(id).is_some_and(|entry| entry.user_held);
    if !request_held && !held_now(held, tab) {
        return;
    }
    let inline = (1..=super::MAX_INLINE_SCRIPTS).map(|n| format!("{id}.inline-{n}"));
    for id in std::iter::once(id.to_owned()).chain(inline) {
        if store.get(&id).is_some_and(|entry| !entry.user_held) {
            let patch = RequestPatch {
                request_id: id,
                user_held: Some(true),
                ..RequestPatch::default()
            };
            store.upsert(patch, 0);
        }
    }
}

/// An approval the pill shows on one tab until the user answers or it times out.
pub(crate) struct PendingApproval {
    tab: TabId,
    ticket: u64,
    /// The tool's facts: the pill words them in the app's language.
    detail: ApprovalDetail,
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
    /// Tabs an agent handed to the user since they opened: a wait on any other tab
    /// answers `not handed off`.
    handed: Vec<TabId>,
    /// When the user last denied an upload, on which tab and which origin.
    upload_denied: Vec<(TabId, String, Instant)>,
}

/// After a Deny, uploads on that tab or to that origin are refused this long without
/// a question.
const UPLOAD_DENY_QUIET: Duration = Duration::from_secs(30);
/// What the agent is told in that time.
const UPLOAD_QUIET: &str = "The user denied an upload on this tab or site less than 30 seconds ago. Nothing was asked or uploaded. Do not ask again for this task unless the user tells you to.";

impl Handoffs {
    /// Answer a wait at once when the user does not hold the tab (or it is gone);
    /// otherwise keep it until the user presses a button or the tab closes.
    fn wait(&mut self, tab: Option<(TabId, Option<&ControlState>)>, answer: Answer<UserOutcome>) {
        // Waits that timed out on the agent's side are gone.
        self.waits.retain(|(_, waiting)| !waiting.is_canceled());
        let outcome = match tab {
            None => UserOutcome::Closed,
            Some((_, Some(ControlState::Stopped))) => UserOutcome::Stopped,
            Some((id, Some(state))) if state.user_has_it() => {
                self.waits.push((id, answer));
                return;
            }
            Some((id, _)) if self.handed.contains(&id) => UserOutcome::Done,
            Some(_) => UserOutcome::NotHandedOff,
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
        detail: ApprovalDetail,
        answer: Answer<Approval>,
    ) -> Option<u64> {
        self.withdraw_abandoned();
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
        if is_upload(&detail) && denied {
            let _ = answer.send(Err(UPLOAD_QUIET.to_owned()));
            return None;
        }
        self.tickets += 1;
        self.approvals.push(PendingApproval {
            tab,
            ticket: self.tickets,
            detail,
            origin,
            answer,
        });
        Some(self.tickets)
    }

    /// Drop the approvals whose asking tool call went away (it timed out or its
    /// client left): no answer reaches anyone, so none is given, and the tab may be
    /// asked again at once. Whether one was dropped.
    fn withdraw_abandoned(&mut self) -> bool {
        let before = self.approvals.len();
        self.approvals.retain(|asked| !asked.answer.is_canceled());
        self.approvals.len() != before
    }

    /// Whether the approval with this ticket still waits for the user.
    fn waiting(&self, ticket: u64) -> bool {
        self.approvals.iter().any(|asked| asked.ticket == ticket)
    }

    fn answer_approval(&mut self, tab: TabId, approval: Approval) -> bool {
        self.withdraw_abandoned();
        let Some(at) = self.approvals.iter().position(|asked| asked.tab == tab) else {
            return false;
        };
        let asked = self.approvals.remove(at);
        if approval == Approval::Denied && is_upload(&asked.detail) {
            self.upload_denied
                .push((tab, asked.origin.clone(), Instant::now()));
        }
        let _ = asked.answer.send(Ok(approval));
        true
    }

    /// What a press on the pill of `tab`, which is in this `state`, does (see
    /// [`after_press`]). Stop also denies the question that waits there. One about another
    /// site only shows on this tab, so its Stop changes a tab no more than without it.
    fn press(
        &mut self,
        tab: TabId,
        state: Option<&ControlState>,
        action: HandoffAction,
    ) -> Option<(ControlState, Option<UserOutcome>)> {
        let about_tab = self.approval_on(tab).is_some_and(|asked| {
            is_upload(&asked.detail)
                || matches!(&asked.detail, ApprovalDetail::ClearSiteData { origin, .. } if *origin == asked.origin)
        });
        if action == HandoffAction::Stop {
            self.answer_approval(tab, Approval::Denied);
        }
        after_press(state, about_tab, action)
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

    /// The approval the pill shows on `tab`. One whose asker went away is not shown.
    pub(crate) fn approval_on(&self, tab: TabId) -> Option<&PendingApproval> {
        self.approvals
            .iter()
            .find(|asked| asked.tab == tab && !asked.answer.is_canceled())
    }

    /// The tab closed: its waits end `closed` and its approval is denied.
    pub(crate) fn closed(&mut self, tab: TabId) {
        self.finish(tab, UserOutcome::Closed);
        self.answer_approval(tab, Approval::Denied);
        self.handed.retain(|id| *id != tab);
    }
}

/// What the user's press on the pill does to a tab's state, and what an agent
/// waiting on it learns. `None` when the press does nothing in that state.
/// `asking`: an approval about the page of the tab waits, so Stop works on any tab but a
/// stopped one (the approval is denied).
fn after_press(
    state: Option<&ControlState>,
    asking: bool,
    action: HandoffAction,
) -> Option<(ControlState, Option<UserOutcome>)> {
    use ControlState::{Agent, HandedOff, UserTookOver};
    let stop = Some((ControlState::Stopped, Some(UserOutcome::Stopped)));
    if asking && action == HandoffAction::Stop && state != Some(&ControlState::Stopped) {
        return stop;
    }
    match (state?, action) {
        (HandedOff { .. } | UserTookOver, HandoffAction::Continue) => {
            Some((Agent, Some(UserOutcome::Done)))
        }
        (Agent, HandoffAction::TakeOver) => Some((UserTookOver, None)),
        (Agent | HandedOff { .. } | UserTookOver, HandoffAction::Stop) => stop,
        _ => None,
    }
}

/// Whether an approval asks for an upload, which a Deny quiets for a while.
fn is_upload(detail: &ApprovalDetail) -> bool {
    matches!(detail, ApprovalDetail::UploadFile { .. })
}

/// What the pill shows on a tab: an approval first, then who holds the tab. The
/// agent's own state shows only while an outside agent drives the tab.
fn pill_state(
    state: Option<&ControlState>,
    approval: Option<&PendingApproval>,
    driving: bool,
) -> Option<HandoffPillState> {
    if let Some(asked) = approval {
        return Some(HandoffPillState::Approval(asked.detail.clone()));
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
/// waits for the user. A user's tab gets one only while a question waits on it, so that
/// the user finds the question again from another tab. A stopped tab gets none.
pub(crate) fn favicon_ring(state: Option<&ControlState>, asking: bool) -> Option<bool> {
    match state {
        Some(ControlState::Stopped) => None,
        Some(ControlState::HandedOff { .. }) => Some(true),
        Some(_) => Some(asking),
        None => asking.then_some(true),
    }
}

/// [`USER_HAS_CONTROL`] said of the shown tab, next to the tab an agent asked for.
const SHOWN_HELD: &str = "the user has control of the shown tab";

/// Why an outside caller's `command` must not run: it reads, drives or moves the
/// view away from a tab the user holds, or opens the site of a tab the user stopped.
/// `asking` says whether an approval waits on a tab; `index_of` finds a target.
fn held_command_refusal(
    tabs: &[Tab],
    active: usize,
    asking: impl Fn(TabId) -> bool,
    index_of: impl Fn(Option<Target>) -> Option<usize>,
    command: &Command,
) -> Option<String> {
    let opens = match command {
        Command::Navigate(_, url, _) | Command::NavigateTab(_, url, _) => Some(url),
        Command::OpenTab(url, ..) => Some(url),
        _ => None,
    };
    if let Some(refusal) = opens.and_then(|url| stopped_site_refusal(tabs, url)) {
        return Some(refusal);
    }
    let held = |index: usize| {
        let tab = tabs.get(index)?;
        let state = tab
            .control
            .state
            .as_ref()
            .filter(|state| state.user_has_it())?;
        Some(user_control_refusal(tab.id.0, state))
    };
    let index = match command {
        Command::Page(target, _)
        | Command::Navigate(target, ..)
        | Command::Screenshot(target, _)
        | Command::EvaluateIn(target, ..)
        | Command::FrameOf(target, ..)
        | Command::Back(target, _)
        | Command::Forward(target, _)
        | Command::Input(target, ..) => index_of(*target)?,
        Command::NavigateTab(id, ..) | Command::EvaluateTab(id, ..) => {
            tabs.iter().position(|tab| tab.id == *id)?
        }
        // These act on the shown tab whatever tab the call named.
        Command::Reload(_) | Command::SetViewport(..) => active,
        Command::SelectTab(index, _) => {
            // The user's view and keys stay on the tab they hold or answer on.
            // The refusal names the asked tab and the shown tab the user is on.
            if *index != active {
                let asked = tabs.get(*index).map(|tab| tab.id.0);
                if let Some(refusal) = held(active) {
                    return Some(match asked {
                        Some(asked) => format!(
                            "t{asked} cannot be selected now: {}",
                            refusal.replacen(USER_HAS_CONTROL, SHOWN_HELD, 1)
                        ),
                        None => refusal,
                    });
                }
                if let Some(shown) = tabs.get(active).filter(|shown| asking(shown.id)) {
                    let shown = shown.id.0;
                    return Some(match asked {
                        Some(asked) => format!(
                            "t{asked} cannot be selected now: the user is answering an approval on the shown tab (t{shown}). Try again after they answer."
                        ),
                        None => format!(
                            "The user is answering an approval on t{shown}. Try again after they answer."
                        ),
                    });
                }
            }
            *index
        }
        _ => return None,
    };
    held(index)
}

/// Why an outside caller may not open `url`: the user stopped the agent on a tab of
/// that site, which ends the agent's work there while that tab is open.
fn stopped_site_refusal(tabs: &[Tab], url: &str) -> Option<String> {
    let parse = |url: &str| {
        url::Url::parse(url)
            .or_else(|_| url::Url::parse(&rever_core::address::normalize_address(url)))
            .ok()
            .map(|url| url.origin())
            .filter(url::Origin::is_tuple)
    };
    let origin = parse(url)?;
    let stopped = tabs.iter().find(|tab| {
        tab.control.state == Some(ControlState::Stopped)
            && parse(&tab.url).as_ref() == Some(&origin)
    })?;
    Some(format!(
        "The user stopped the agent on {} (t{}). Do not open that site again. Tell the user and end your turn.",
        origin.ascii_serialization(),
        stopped.id.0
    ))
}

/// A tab's address as a caller may see it. The address of a tab the user holds can
/// carry a sign-in code in its query or its path, so an outside caller gets its
/// origin only: enough to wait for it.
pub(crate) fn shown_url(tab: &Tab, external: bool) -> String {
    if !hidden_from(tab, external) {
        return tab.url.clone();
    }
    url::Url::parse(&tab.url)
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_default()
}

/// A tab's title as a caller may see it: none for an outside caller while the user
/// holds the tab.
pub(crate) fn shown_title(tab: &Tab, external: bool) -> String {
    if hidden_from(tab, external) {
        "(hidden)".to_owned()
    } else {
        tab.title.to_string()
    }
}

fn hidden_from(tab: &Tab, external: bool) -> bool {
    external
        && tab
            .control
            .state
            .as_ref()
            .is_some_and(ControlState::user_has_it)
}

/// Whether an approval may show on `tab`: an agent tab the user did not stop, or
/// the user's own tab while it is the shown one. Only a web page draws the pill: a
/// Client or Scan tab is refused at once rather than left to time out.
fn approval_refusal(tab: &Tab, shown: bool) -> Option<String> {
    use rever_tools_api::tool::TabOwner;
    if tab.kind != TabKind::Web {
        return Some(format!(
            "t{} is not a web page, so no approval can show there. Ask again when a web page is on screen.",
            tab.id.0
        ));
    }
    let agents = tab.control.opened_by == TabOwner::Agent;
    let stopped = tab.control.state == Some(ControlState::Stopped);
    if stopped {
        return Some(user_control_refusal(tab.id.0, &ControlState::Stopped));
    }
    (!agents && !shown).then(|| {
        format!(
            "t{} is the user's tab and not the one on screen. Ask for approval in your own tab, or in the tab the user sees.",
            tab.id.0
        )
    })
}

/// Whether a real click, key or typed text of the user in `tab` takes it over: on
/// an agent tab always, on the user's own tab only while an agent drives it now.
fn takes_over(tab: &Tab, agent_drives: impl FnOnce() -> bool) -> bool {
    tab.control.state == Some(ControlState::Agent)
        && (tab.control.opened_by == rever_tools_api::tool::TabOwner::Agent || agent_drives())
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

    /// A press on the pill. Only the user reaches this: the pill is app UI that no
    /// page and no tool can press. It acts on the tab the pill was drawn for, which is
    /// not the shown one when the shown tab changed since.
    pub(crate) fn press_pill(&mut self, action: HandoffAction, cx: &mut Context<Self>) {
        let drawn = self.pill_tab.get();
        let Some(tab) = self.tabs.iter_mut().find(|tab| Some(tab.id) == drawn) else {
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
                let state = tab.control.state.as_ref();
                let Some((next, outcome)) = self.handoffs.press(id, state, action) else {
                    return cx.notify();
                };
                if next == ControlState::UserTookOver {
                    self.dialog_answers.disarm(tab);
                }
                // Files an agent armed never reach a picker of a tab the user holds.
                if next.user_has_it() {
                    super::upload_arm::disarm(&mut self.upload_arms, id.0);
                    self.engine.user_acts(id);
                }
                tab.control.state = Some(next);
                if let Some(outcome) = outcome {
                    self.handoffs.finish(id, outcome);
                }
                self.sync_held_tabs();
            }
        }
        cx.notify();
    }

    /// Tell the network tap which tabs the user holds now. The console switch only
    /// goes on here: lines printed before a Continue may still wait in the engine's
    /// queue, so it goes off in [`Self::sync_held_tabs_after_pump`].
    pub(crate) fn sync_held_tabs(&self) {
        self.sync_held(false);
    }

    /// As [`Self::sync_held_tabs`], at the end of a pump once its console lines are
    /// stored: the console switch may go off here.
    pub(crate) fn sync_held_tabs_after_pump(&self) {
        self.sync_held(true);
    }

    fn sync_held(&self, pump_ended: bool) {
        let (held, any) = held_tabs_of(&self.tabs, |id| self.engine.webview_u64(id));
        *self
            .held_tabs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = held;
        if let Some(on) = console_switch(any, pump_ended) {
            self.stores
                .traffic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .set_console_held(on);
        }
    }

    /// Whether the user holds the tab with this id.
    pub(crate) fn user_holds(&self, id: TabId) -> bool {
        self.tabs
            .iter()
            .find(|tab| tab.id == id)
            .and_then(|tab| tab.control.state.as_ref())
            .is_some_and(ControlState::user_has_it)
    }

    /// A real click or key press of the user in the page. Synthetic input of the
    /// agents goes to the engine without passing here, so it never counts.
    pub(crate) fn user_touched_page(&mut self, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return;
        };
        self.engine.user_acts(tab.id);
        tab.actors.acts(None, super::now_ms());
        tab.user_did = Some(std::time::Instant::now());
        let tab = &self.tabs[self.active];
        if takes_over(tab, || self.agent_on(tab)) {
            self.tabs[self.active].control.state = Some(ControlState::UserTookOver);
            self.dialog_answers.disarm(&self.tabs[self.active]);
            super::upload_arm::disarm(&mut self.upload_arms, self.tabs[self.active].id.0);
            self.sync_held_tabs();
            cx.notify();
        }
    }

    /// Why an outside agent's page command must not run: the user holds its tab.
    /// The control server already refuses drive tools on such a tab; this stops a
    /// command of a call that started before the user took the tab.
    pub(super) fn held_refusal(&self, command: &Command) -> Option<String> {
        held_command_refusal(
            &self.tabs,
            self.active,
            |id| self.handoffs.approval_on(id).is_some(),
            |target| self.target_index(target),
            command,
        )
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
        if tab.space == SCAN_SPACE {
            return Err("This tab belongs to the scan. It cannot be handed off.".to_owned());
        }
        let reason = clean_agent_text(reason, REASON_LIMIT).unwrap_or_default();
        tab.control.state = Some(handed_off(number, tab.control.state.as_ref(), reason)?);
        let id = tab.id;
        if !self.handoffs.handed.contains(&id) {
            self.handoffs.handed.push(id);
        }
        // What the page does from here on is for the user, also when they never touch it: a
        // sign in they approve on their phone.
        self.engine.user_acts(id);
        // An answer armed before the hand-off would answer the user's dialog.
        self.dialog_answers.disarm(&self.tabs[index]);
        super::upload_arm::disarm(&mut self.upload_arms, id.0);
        self.sync_held_tabs();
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
        detail: ApprovalDetail,
        timeout: Duration,
        answer: Answer<Approval>,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.tab_numbered(number) else {
            let _ = answer.send(Err(format!("no open tab t{number}")));
            return;
        };
        if let Some(refusal) = approval_refusal(&self.tabs[index], index == self.active) {
            let _ = answer.send(Err(refusal));
            return;
        }
        let timeout = timeout.min(APPROVAL_MAX_WAIT);
        let id = self.tabs[index].id;
        let origin = url::Url::parse(&self.tabs[index].url)
            .map(|url| url.origin())
            .ok()
            .filter(url::Origin::is_tuple)
            .map(|origin| origin.ascii_serialization())
            .unwrap_or_default();
        let Some(ticket) = self.handoffs.ask(id, origin, detail, answer) else {
            return;
        };
        cx.notify();
        // Checked twice a second: the pill drops the question as soon as its asker is
        // gone, and answers TimedOut when the time is up.
        let deadline = std::time::Instant::now() + timeout;
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(500))
                    .await;
                let waiting = this.update(cx, |this, cx| {
                    let ended = if std::time::Instant::now() >= deadline {
                        this.handoffs.expire(ticket)
                    } else {
                        this.handoffs.withdraw_abandoned()
                    };
                    if ended {
                        cx.notify();
                    }
                    this.handoffs.waiting(ticket)
                });
                if !matches!(waiting, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }
}

impl Browser {
    /// Set the shown tab up as one `--ui-shot` scene of the hand-off: `none`,
    /// `driving`, `waiting`, `took-over`, `approval` (an upload) or `clear` (a
    /// site clear).
    pub(super) fn ui_shot_handoff(&mut self, scene: &str, cx: &mut Context<Self>) {
        let id = self.tabs[self.active].id;
        self.handoffs.answer_approval(id, Approval::Denied);
        self.handoffs.upload_denied.clear(); // A scene change is not the user's Deny.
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
        let site = "http://127.0.0.1:8765";
        let asked = match scene {
            "approval" => Some(ApprovalDetail::UploadFile {
                name: "report.pdf".to_owned(),
                bytes: 1_233_920,
                folder: "~/Downloads".to_owned(),
                site: site.to_owned(),
            }),
            "clear" => Some(ApprovalDetail::ClearSiteData {
                origin: site.to_owned(),
                host: "127.0.0.1".to_owned(),
                cookies: Some(3),
                shared: None,
                local: true,
                session: true,
            }),
            _ => None,
        };
        if let Some(asked) = asked {
            let (answer, asker) = oneshot::channel();
            // No tool asks in a ui-shot: keep the asker so the question stays up.
            std::mem::forget(asker);
            self.handoffs.ask(id, String::new(), asked, answer);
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

    fn upload(name: &str) -> ApprovalDetail {
        ApprovalDetail::UploadFile {
            name: name.into(),
            bytes: 3,
            folder: "~/Downloads".into(),
            site: "https://a.test".into(),
        }
    }

    fn clear(host: &str) -> ApprovalDetail {
        ApprovalDetail::ClearSiteData {
            origin: format!("https://{host}"),
            host: host.into(),
            cookies: Some(1),
            shared: None,
            local: false,
            session: false,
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
        // A tab never handed off has nothing to wait for.
        assert_eq!(
            wait_now(&mut handoffs, Some((tab, Some(&agent)))),
            Some(UserOutcome::NotHandedOff)
        );
        assert_eq!(
            wait_now(&mut handoffs, Some((tab, None))),
            Some(UserOutcome::NotHandedOff)
        );
        // Given back before the agent asked: done.
        handoffs.handed.push(tab);
        assert_eq!(
            wait_now(&mut handoffs, Some((tab, Some(&agent)))),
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
    fn a_wait_the_agent_gave_up_on_is_dropped_by_the_next_one() {
        let mut handoffs = Handoffs::default();
        let state = held();
        for _ in 0..5 {
            // The receiver is dropped at once, as a timed out tool call drops it.
            let (answer, _) = oneshot::channel();
            handoffs.wait(Some((TabId(3), Some(&state))), answer);
        }
        assert_eq!(handoffs.waits.len(), 1);
    }

    #[test]
    fn an_approval_whose_asker_went_away_is_withdrawn_and_the_tab_can_ask_again() {
        let mut handoffs = Handoffs::default();
        let (first, asker) = oneshot::channel();
        handoffs.ask(TabId(3), "https://a.test".into(), upload("a.pdf"), first);
        assert!(handoffs.approval_on(TabId(3)).is_some());
        // The tool call ends before the user answers.
        drop(asker);
        assert!(
            handoffs.approval_on(TabId(3)).is_none(),
            "the pill drops it"
        );
        let (second, mut answered) = oneshot::channel();
        let ticket = handoffs.ask(TabId(3), "https://a.test".into(), upload("b.pdf"), second);
        assert!(ticket.is_some(), "asked again at once");
        let shown = handoffs
            .approval_on(TabId(3))
            .map(|asked| asked.detail.clone());
        assert_eq!(shown, Some(upload("b.pdf")));
        assert!(handoffs.answer_approval(TabId(3), Approval::Allowed));
        assert_eq!(answered.try_recv(), Ok(Some(Ok(Approval::Allowed))));
    }

    #[test]
    fn stop_during_an_approval_denies_it_and_stops_the_tab() {
        let stopped = Some((ControlState::Stopped, Some(UserOutcome::Stopped)));
        for state in [None, Some(ControlState::Agent), Some(held())] {
            assert_eq!(
                after_press(state.as_ref(), true, HandoffAction::Stop),
                stopped,
                "{state:?}"
            );
        }
        assert_eq!(
            after_press(Some(&ControlState::Stopped), true, HandoffAction::Stop),
            None
        );
        // Without an approval a user's own tab has no Stop.
        assert_eq!(after_press(None, false, HandoffAction::Stop), None);
    }

    #[test]
    fn stop_on_a_question_about_another_site_leaves_the_users_own_tab_as_it_is() {
        let stopped = Some((ControlState::Stopped, Some(UserOutcome::Stopped)));
        let agent = Some(ControlState::Agent);
        let own_file = || upload("a.pdf");
        let other_site = || clear("shop.test");
        for (state, detail, after) in [
            (None, other_site(), None),
            (None, own_file(), stopped.clone()),
            (None, clear("mail.test"), stopped.clone()),
            // An agent works in this one.
            (agent.clone(), other_site(), stopped.clone()),
            (agent, own_file(), stopped),
        ] {
            let mut handoffs = Handoffs::default();
            let (sender, mut answered) = oneshot::channel();
            handoffs.ask(TabId(3), "https://mail.test".into(), detail, sender);
            let pressed = handoffs.press(TabId(3), state.as_ref(), HandoffAction::Stop);
            assert_eq!(pressed, after, "{state:?}");
            // It is a no in every case, which holds the site that was asked about.
            assert_eq!(answered.try_recv(), Ok(Some(Ok(Approval::Denied))));
        }
    }

    mod refusals {
        use rever_tools_api::tool::TabOwner;

        use super::super::*;
        use crate::app::space::SpaceId;

        fn tab(number: u32, url: &str, state: Option<ControlState>) -> Tab {
            let mut tab = Tab::new(TabId(number), SpaceId(0), url.to_owned(), "".into());
            tab.control.opened_by = TabOwner::Agent;
            tab.control.state = state;
            tab
        }

        fn held() -> ControlState {
            ControlState::HandedOff {
                reason: "Sign in".into(),
            }
        }

        /// t1 (the user's, shown) is held; t2 is the agent's.
        fn tabs(shown: Option<ControlState>) -> Vec<Tab> {
            vec![
                tab(1, "https://bank.test/login", shown),
                tab(2, "https://shop.test/", Some(ControlState::Agent)),
            ]
        }

        fn refusal(tabs: &[Tab], asking: bool, command: &Command) -> Option<String> {
            held_command_refusal(
                tabs,
                0,
                |id| asking && id == TabId(1),
                |target| match target {
                    None => Some(0),
                    Some(Target::Index(index)) => Some(index),
                    Some(Target::Number(number)) => tabs.iter().position(|tab| tab.id.0 == number),
                },
                command,
            )
        }

        fn answer<T>() -> oneshot::Sender<Result<T, String>> {
            oneshot::channel().0
        }

        #[test]
        fn reads_and_scripts_on_a_held_tab_are_refused() {
            let tabs = tabs(Some(held()));
            for command in [
                Command::Screenshot(None, answer()),
                Command::Page(None, answer()),
                Command::EvaluateIn(Some(Target::Number(1)), None, "1".into(), answer()),
                Command::EvaluateIn(None, None, "1".into(), answer()),
                Command::EvaluateTab(TabId(1), "1".into(), answer()),
            ] {
                let refused = refusal(&tabs, false, &command).unwrap_or_default();
                assert!(refused.contains("t1"), "{refused}");
            }
            // The agent's own tab reads as before.
            let own = Command::Screenshot(Some(Target::Number(2)), answer());
            assert_eq!(refusal(&tabs, false, &own), None);
        }

        #[test]
        fn a_viewport_on_a_held_shown_tab_is_refused_and_an_armed_answer_is_not() {
            let tabs = tabs(Some(ControlState::UserTookOver));
            assert!(refusal(&tabs, false, &Command::SetViewport(true, answer())).is_some());
            // It is for a dialog in a tab of the agent, which goes on behind the user's.
            let arm = Command::ArmDialog(true, None, answer());
            assert_eq!(refusal(&tabs, false, &arm), None);
            let free = self::tabs(None);
            assert_eq!(
                refusal(&free, false, &Command::SetViewport(true, answer())),
                None
            );
        }

        #[test]
        fn the_user_view_stays_on_a_held_tab_or_an_open_approval() {
            let select = Command::SelectTab(1, answer());
            // The asked tab is t2; the shown tab t1 is the one to wait for.
            assert_eq!(
                refusal(&tabs(Some(held())), false, &select).unwrap_or_default(),
                "t2 cannot be selected now: the user has control of the shown tab (t1). \
                 Call browser_wait_for_user { tab: \"t1\" } and go on when it returns done."
            );
            assert_eq!(
                refusal(&tabs(None), true, &select).unwrap_or_default(),
                "t2 cannot be selected now: the user is answering an approval on the shown tab (t1). Try again after they answer."
            );
            assert_eq!(refusal(&tabs(None), false, &select), None);
            // Selecting the held shown tab itself keeps the plain refusal.
            let same = Command::SelectTab(0, answer());
            assert_eq!(
                refusal(&tabs(Some(held())), false, &same),
                Some(user_control_refusal(1, &held()))
            );
        }

        #[test]
        fn a_stopped_site_is_closed_to_outside_agents_in_every_tab() {
            let tabs = tabs(Some(ControlState::Stopped));
            for command in [
                Command::OpenTab("bank.test/account".into(), false, answer()),
                Command::Navigate(
                    Some(Target::Number(2)),
                    "https://bank.test/x".into(),
                    answer(),
                ),
            ] {
                let refused = refusal(&tabs, false, &command).unwrap_or_default();
                assert!(refused.contains("https://bank.test"), "{refused}");
            }
            let other = Command::OpenTab("https://news.test/".into(), false, answer());
            assert_eq!(refusal(&tabs, false, &other), None);
        }

        #[test]
        fn an_outside_caller_sees_a_held_tab_without_its_query() {
            let url = "https://bank.test/reset/SECRET?code=SECRET#state";
            let mut held = tab(1, url, Some(held()));
            held.title = "SECRET inbox".into();
            // The origin only: a code can ride in the path too.
            assert_eq!(shown_url(&held, true), "https://bank.test");
            assert_eq!(shown_title(&held, true), "(hidden)");
            assert_eq!(shown_url(&held, false), url);
            assert_eq!(shown_title(&held, false), "SECRET inbox");
            let agents = tab(2, url, Some(ControlState::Agent));
            assert_eq!(shown_url(&agents, true), url);
        }

        #[test]
        fn approvals_show_on_agent_tabs_and_the_shown_user_tab_only() {
            let agents = tab(2, "https://a.test/", Some(ControlState::Agent));
            assert_eq!(approval_refusal(&agents, false), None);
            let stopped = tab(2, "https://a.test/", Some(ControlState::Stopped));
            assert!(approval_refusal(&stopped, true).is_some());
            let mut users = tab(1, "https://a.test/", None);
            users.control.opened_by = TabOwner::User;
            assert_eq!(approval_refusal(&users, true), None);
            assert!(approval_refusal(&users, false).is_some());
        }

        #[test]
        fn a_client_or_scan_tab_on_screen_refuses_an_approval_at_once() {
            for kind in [TabKind::Client, TabKind::ScanSetup, TabKind::Scan] {
                let mut shown = tab(1, "", None);
                shown.control.opened_by = TabOwner::User;
                shown.kind = kind;
                let refused = approval_refusal(&shown, true).unwrap_or_default();
                assert!(refused.contains("not a web page"), "{kind:?}: {refused}");
            }
        }

        #[test]
        fn a_touch_takes_an_agent_tab_at_once_and_a_user_tab_only_while_driven() {
            let agents = tab(2, "https://a.test/", Some(ControlState::Agent));
            assert!(takes_over(&agents, || false));
            let mut users = tab(1, "https://a.test/", Some(ControlState::Agent));
            users.control.opened_by = TabOwner::User;
            assert!(!takes_over(&users, || false));
            assert!(takes_over(&users, || true));
            let stopped = tab(2, "https://a.test/", Some(ControlState::Stopped));
            assert!(!takes_over(&stopped, || true));
        }

        #[test]
        fn traffic_of_a_held_tab_is_marked_and_stays_marked() {
            use rever_core::traffic::{RequestPatch, TrafficStore};
            let store = Mutex::new(TrafficStore::default());
            let held = HeldTabs::default();
            let send = |id: &str, tab: u64| {
                store.lock().unwrap().upsert(
                    RequestPatch {
                        request_id: id.into(),
                        url: Some("https://bank.test/login".into()),
                        tab_id: Some(tab),
                        ..RequestPatch::default()
                    },
                    1,
                );
            };
            let mark = |id: &str, tab: Option<u64>| {
                mark_held(&mut store.lock().unwrap(), &held, id, tab);
            };
            let marked = |id: &str| store.lock().unwrap().get(id).unwrap().user_held;
            send("before", 7);
            mark("before", Some(7));
            held.lock().unwrap().insert(7);
            send("during", 7);
            mark("during", Some(7));
            send("other", 8);
            mark("other", Some(8));
            // A response finds its tab in the store.
            mark("before", None);
            held.lock().unwrap().clear();
            mark("during", None);
            assert!(marked("during"));
            assert!(marked("before"), "answered while held");
            assert!(!marked("other"));
        }
    }

    #[test]
    fn the_console_switch_goes_off_only_at_the_end_of_a_pump() {
        // Continue: lines still queued in the engine are marked in the next pump.
        assert_eq!(console_switch(false, false), None);
        assert_eq!(console_switch(true, false), Some(true));
        assert_eq!(console_switch(false, true), Some(false));
        assert_eq!(console_switch(true, true), Some(true));
    }

    #[test]
    fn a_held_tab_asleep_still_counts_as_held() {
        use crate::app::space::SpaceId;
        let mut asleep = Tab::new(TabId(1), SpaceId(0), "https://a.test/".into(), "".into());
        asleep.control.state = Some(ControlState::Stopped);
        let free = Tab::new(TabId(2), SpaceId(0), "https://b.test/".into(), "".into());
        // Asleep: no engine id.
        let (held, any) = held_tabs_of(&[asleep, free], |id| (id != TabId(1)).then_some(9));
        assert!(held.is_empty());
        assert!(any);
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
            after_press(Some(&held()), false, HandoffAction::Continue),
            Some((ControlState::Agent, Some(UserOutcome::Done)))
        );
        assert_eq!(
            after_press(Some(&took), false, HandoffAction::Continue),
            Some((ControlState::Agent, Some(UserOutcome::Done)))
        );
        assert_eq!(
            after_press(Some(&agent), false, HandoffAction::TakeOver),
            Some((ControlState::UserTookOver, None))
        );
        for state in [&agent, &took, &held()] {
            assert_eq!(
                after_press(Some(state), false, HandoffAction::Stop),
                Some((ControlState::Stopped, Some(UserOutcome::Stopped)))
            );
        }
        // A stopped tab and a user's own tab stay as they are.
        for action in [
            HandoffAction::Continue,
            HandoffAction::TakeOver,
            HandoffAction::Stop,
        ] {
            assert_eq!(after_press(Some(&stopped), false, action), None);
            assert_eq!(after_press(None, false, action), None);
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
                .ask(TabId(3), "https://a.test".into(), upload("a.pdf"), sender)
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
        // The user was not asked about this file, so the agent is not told that they said no.
        let quiet = || Ok(Some(Err(UPLOAD_QUIET.to_owned())));
        let mut handoffs = Handoffs::default();
        // Each asker stays alive: an approval whose asker went away is withdrawn.
        let (sender, _asker) = oneshot::channel();
        handoffs.ask(TabId(3), "https://a.test".into(), upload("a.pdf"), sender);
        assert!(handoffs.answer_approval(TabId(3), Approval::Denied));
        let (again, mut again_answer) = oneshot::channel();
        assert_eq!(
            handoffs.ask(TabId(3), "https://a.test".into(), upload("a.pdf"), again),
            None
        );
        assert_eq!(again_answer.try_recv(), quiet());
        assert!(handoffs.approval_on(TabId(3)).is_none());
        // A new tab of the same site is refused too.
        let (same_site, mut same_site_answer) = oneshot::channel();
        assert_eq!(
            handoffs.ask(
                TabId(5),
                "https://a.test".into(),
                upload("a.pdf"),
                same_site
            ),
            None
        );
        assert_eq!(same_site_answer.try_recv(), quiet());
        // Another tab of another site, and another kind on the same tab, still ask.
        let (other, _other_asker) = oneshot::channel();
        assert!(
            handoffs
                .ask(TabId(4), "https://b.test".into(), upload("a.pdf"), other)
                .is_some()
        );
        let (clearing, _clear_asker) = oneshot::channel();
        assert!(
            handoffs
                .ask(TabId(3), "https://a.test".into(), clear("a.test"), clearing)
                .is_some()
        );
        handoffs.answer_approval(TabId(3), Approval::Denied);
        // 30 seconds later the tab asks again.
        for denied in &mut handoffs.upload_denied {
            denied.2 -= UPLOAD_DENY_QUIET;
        }
        let (later, _later_asker) = oneshot::channel();
        assert!(
            handoffs
                .ask(TabId(3), "https://a.test".into(), upload("a.pdf"), later)
                .is_some()
        );
    }

    #[test]
    fn a_second_approval_on_a_tab_waits_its_turn_and_closing_denies() {
        let mut handoffs = Handoffs::default();
        let (first, mut first_answer) = oneshot::channel();
        handoffs.ask(TabId(3), "https://a.test".into(), clear("a.test"), first);
        let (second, mut second_answer) = oneshot::channel();
        assert_eq!(
            handoffs.ask(TabId(3), "https://a.test".into(), upload("b.pdf"), second),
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
        handoffs.ask(TabId(3), "https://a.test".into(), upload("a.pdf"), sender);
        let asked = handoffs.approval_on(TabId(3));
        assert_eq!(
            pill_state(Some(&held()), asked, true),
            Some(HandoffPillState::Approval(upload("a.pdf")))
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
        // A user's tab has one only while it holds a question.
        assert_eq!(favicon_ring(None, false), None);
        assert_eq!(favicon_ring(None, true), Some(true));
    }

    /// What a held tab left outside the store: a dialog the app answered and a
    /// download (as the page events and as the app's own history), and the tab's
    /// own row. The held tab t1 is not the selected one, so page reads run.
    struct HeldTabPage;

    impl rever_tools_api::tool::Browser for HeldTabPage {
        fn tabs(
            &self,
        ) -> rever_tools_api::tool::BoxFuture<'_, Result<Vec<rever_tools_api::tool::TabInfo>, String>>
        {
            use rever_tools_api::tool::{TabInfo, TabOwner};
            Box::pin(async {
                Ok(vec![
                    TabInfo {
                        url: "https://bank.test/verify?code=MARKERT".to_owned(),
                        title: "MARKERT inbox".to_owned(),
                        number: 1,
                        id: 7,
                        opened_by: TabOwner::Agent,
                        control: Some(ControlState::UserTookOver),
                        ..TabInfo::default()
                    },
                    TabInfo {
                        url: "https://shop.test/".to_owned(),
                        active: true,
                        number: 2,
                        id: 8,
                        opened_by: TabOwner::Agent,
                        control: Some(ControlState::Agent),
                        ..TabInfo::default()
                    },
                ])
            })
        }

        fn dialog_history(
            &self,
            _: usize,
        ) -> rever_tools_api::tool::BoxFuture<
            '_,
            Result<(bool, Vec<rever_tools_api::tool::DialogRecord>), String>,
        > {
            use rever_tools_api::tool::{DialogAnswer, DialogRecord};
            Box::pin(async {
                let dialog = DialogRecord {
                    ts: 1,
                    kind: "confirm".to_owned(),
                    message: "Send code MARKERD?".to_owned(),
                    url: String::new(),
                    // Ahead of any call, so every call's notes would tell it.
                    answer: Some(DialogAnswer {
                        by: "agent".to_owned(),
                        accept: false,
                        at: u64::MAX,
                    }),
                    tab: 1,
                    user_held: true,
                    for_caller: true,
                };
                Ok((true, vec![dialog]))
            })
        }
    }

    impl rever_control_server::PageEvents for HeldTabPage {
        fn dialog_history(&self, _: usize) -> Vec<rever_control_server::server::DialogRecord> {
            vec![rever_control_server::server::DialogRecord {
                kind: "alert".to_owned(),
                message: "MARKERD sent".to_owned(),
                answer: Some(rever_control_server::server::DialogAnswer {
                    accept: true,
                    at: i64::MAX,
                }),
                user_held: true,
            }]
        }

        fn downloads_started_since(&self, _: i64) -> Vec<(String, bool)> {
            vec![("MARKERF.pdf".to_owned(), true)]
        }
    }

    /// Tools an outside caller may run that the sweep below leaves out, each with
    /// its reason. Every other one is called, so a new tool is swept by default.
    const SWEEP_SKIPS: &[(&str, &str)] = &[(
        "import_browser_cookies",
        "reads another browser's cookie files and the Keychain of the machine the test runs on",
    )];

    /// What the no-argument pass gives a tool that reads the planted records only
    /// once it has one argument, so it walks them instead of stopping at its check.
    const SWEEP_ARGS: &[(&str, &str)] = &[("grep_scripts", r#"{"pattern":"MARKER"}"#)];

    /// Tools the no-argument pass cannot run, by why. One that errors there and is on
    /// no list fails the sweep, and so does a listed one that no longer errors: then
    /// it walks the planted records and the list must lose it.
    const SWEEP_NEEDS_ARGUMENTS: &[&str] = &[
        "browser_click",
        "browser_click_modified",
        "browser_click_selector",
        "browser_drag",
        "browser_draw",
        "browser_file_upload",
        "browser_hand_off",
        "browser_handle_dialog",
        "browser_hover",
        "browser_hover_selector",
        "browser_insert_text",
        "browser_navigate",
        "browser_paste",
        "browser_press_key",
        "browser_scroll_element",
        "browser_select_option",
        "browser_type",
        "browser_type_selector",
        "browser_wait_for",
        "browser_wait_for_user",
        "clear_site_data",
        "cli_describe",
        "cli_export",
        "console_get_props",
        "crypto_chain",
        "decode_token",
        "decode_value",
        "deob_auto",
        "deob_detect",
        "detect_antibot_vm",
        "detect_bundler",
        "dom_extract",
        "export_client",
        "export_python_client",
        "extract_context",
        "finding_export",
        "get_macro",
        "get_original_source",
        "get_request",
        "get_request_initiator",
        "get_ws_frames",
        "grep_script",
        "grep_wasm",
        "hash_iter",
        "hmac_compute",
        "inspect_listeners",
        "list_sources",
        "protobuf_decode",
        "repeater_send",
        "replay_request",
        "request_diff",
        "resolve_source",
        "value_origin",
        "vision_judge",
        "wasm_decompile",
        "wasm_info",
        "wasm_xref",
    ];

    /// Tools that read the live page, which this test has none of.
    const SWEEP_NEEDS_A_PAGE: &[&str] = &[
        "browser_history",
        "browser_screenshot",
        "browser_scroll",
        "browser_snapshot",
        "cookie_list",
        "crypto_trace_list",
        "local_storage_get",
        "session_storage_get",
        "set_viewport",
        "sw_caches",
        "sw_list",
        "ws_capture_list",
    ];

    /// Tools that walked the store and found nothing but held records.
    const SWEEP_FINDS_ONLY_HELD: &[&str] = &["security_inspect"];

    /// Every tool an outside caller may run, called from outside: once on each held
    /// capture it can name, and once with no arguments (a short timeoutMs where it
    /// takes one, the first value of a required choice, and [`SWEEP_ARGS`]). The
    /// first pass mostly tests the server gate: it refuses a held id to every tool
    /// but the eight in `HIDING_TOOLS` before the tool runs. A request, a script, a WebSocket frame, a console line, an
    /// exception, a dialog, a download and a tab row were planted while the user held
    /// a tab, each with a marker: no reply may carry one. A new tool that reads any
    /// of them fails here until it hides what was held.
    #[test]
    fn no_tool_shows_an_outside_caller_what_a_held_tab_sent() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;

        use rever_control_server::{ServerOptions, start_with};
        use rever_core::traffic::{
            ConsoleEntry, RequestPatch, RuntimeException, TrafficStore, WsDirection, WsFrame,
        };
        use rever_tool_profile::external_access::external_may_call;
        use rever_tools_api::tool::ToolContext;
        use serde_json::{Value, json};

        let secrets = [
            "SECRETQ", "SECRETP", "SECRETB", "SECRETC", "MARKERS", "MARKERW", "MARKERL", "MARKERE",
            "MARKERD", "MARKERF", "MARKERT",
        ];
        let store = Arc::new(Mutex::new(TrafficStore::default()));
        store.lock().unwrap().upsert(
            RequestPatch {
                request_id: "held-1".into(),
                url: Some("https://bank.test/app.js?code=SECRETQ".into()),
                method: Some("POST".into()),
                resource_type: Some("Script".into()),
                status: Some(200),
                mime_type: Some("application/javascript".into()),
                request_headers: Some(
                    [("cookie".into(), "sid=SECRETC".into())]
                        .into_iter()
                        .collect(),
                ),
                request_post_data: Some("password=SECRETP".into()),
                response_body: Some("var token = 'SECRETB';".into()),
                response_body_base64: Some(false),
                tab_id: Some(7),
                user_held: Some(true),
                ..RequestPatch::default()
            },
            1,
        );
        {
            let mut store = store.lock().unwrap();
            let held = |id: &str, url: &str, kind: &str, body: Option<&str>| RequestPatch {
                request_id: id.into(),
                url: Some(url.into()),
                method: Some("GET".into()),
                resource_type: Some(kind.into()),
                status: Some(200),
                response_body: body.map(Into::into),
                response_body_base64: body.map(|_| false),
                tab_id: Some(7),
                user_held: Some(true),
                ..RequestPatch::default()
            };
            let script = "var otp = 'MARKERS';";
            store.upsert(
                held(
                    "held-js",
                    "https://bank.test/otp.js",
                    "Script",
                    Some(script),
                ),
                1,
            );
            store.upsert(
                held("held-ws", "wss://bank.test/live", "WebSocket", None),
                1,
            );
            let frame = WsFrame {
                direction: WsDirection::Received,
                opcode: 1,
                payload_data: "{\"otp\":\"MARKERW\"}".into(),
                timestamp: 1,
                mask: None,
            };
            store.append_ws_frame("held-ws", frame);
            store.set_console_held(true);
            store.append_console(ConsoleEntry {
                kind: "log".into(),
                text: "code MARKERL".into(),
                ..ConsoleEntry::default()
            });
            store.append_exception(RuntimeException {
                text: "MARKERE thrown".into(),
                ..RuntimeException::default()
            });
            store.set_console_held(false);
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!("rh-walk-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let registry = Arc::new(super::super::tool_registry());
        let defs = registry.defs();
        let context = Arc::new(ToolContext::new(store, Arc::new(HeldTabPage), dir.clone()));
        let downloads = context.state::<rever_tools_page::downloads::DownloadState>();
        // Nothing is written to the Downloads folder.
        downloads.set_ask_where_to_save(true);
        let statement = rever_tools_page::downloads::Incoming {
            url: "https://bank.test/s",
            filename: "MARKERF.pdf",
            mime: "application/pdf",
            user_held: true,
            ..Default::default()
        };
        downloads.record(&statement, b"", 1);
        let outside = ServerOptions {
            trusted_root: None,
            page: Arc::new(HeldTabPage),
            ..ServerOptions::default()
        };
        let server = start_with(registry, context, outside).unwrap();
        let call = |tool: &str, args: Value| -> String {
            let stream = UnixStream::connect(server.url.as_str()).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            let mut writer = stream.try_clone().unwrap();
            let line = json!({ "token": server.token, "tool": tool, "args": args });
            writeln!(writer, "{line}").unwrap();
            let mut reply = String::new();
            BufReader::new(stream)
                .read_line(&mut reply)
                .unwrap_or_else(|error| panic!("{tool}: {error}"));
            reply
        };
        let check = |tool: &str, reply: &str| {
            for secret in secrets {
                assert!(!reply.contains(secret), "{tool} shows {secret}: {reply}");
            }
        };
        let mut walked = Vec::new();
        for def in &defs {
            let Some(props) = def.input_schema["properties"].as_object() else {
                continue;
            };
            for id in ["held-1", "held-js", "held-ws"] {
                let mut args = serde_json::Map::new();
                for (name, prop) in props {
                    let about = prop["description"].as_str().unwrap_or_default();
                    let names_request = name.contains("equest")
                        || about.contains("requestId")
                        || ((name == "a" || name == "b") && about.contains("request"));
                    if names_request {
                        let value = if prop["type"] == "array" {
                            json!([id])
                        } else {
                            json!(id)
                        };
                        args.insert(name.clone(), value);
                    }
                }
                if args.is_empty() {
                    break;
                }
                check(&def.name, &call(&def.name, Value::Object(args)));
                walked.push(def.name.clone());
            }
        }
        // Every tool an outside caller may run, with no arguments.
        let mut swept = Vec::new();
        for def in &defs {
            if !external_may_call(&def.name)
                || SWEEP_SKIPS.iter().any(|(name, _)| *name == def.name)
            {
                continue;
            }
            let mut args = serde_json::Map::new();
            if def.input_schema["properties"].get("timeoutMs").is_some() {
                args.insert("timeoutMs".into(), json!(300));
            }
            // A required choice takes its first value, so `browser_tabs` lists.
            for name in def.input_schema["required"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let name = name.as_str().unwrap_or_default();
                if let Some(first) = def.input_schema["properties"][name]["enum"].get(0) {
                    args.insert(name.into(), first.clone());
                }
            }
            if let Some((_, given)) = SWEEP_ARGS.iter().find(|(name, _)| *name == def.name) {
                let given: Value = serde_json::from_str(given).unwrap();
                args.extend(given.as_object().unwrap().clone());
            }
            let reply = call(&def.name, Value::Object(args));
            check(&def.name, &reply);
            let refused =
                serde_json::from_str::<Value>(&reply).unwrap()["result"]["isError"] == json!(true);
            let listed = [
                SWEEP_NEEDS_ARGUMENTS,
                SWEEP_NEEDS_A_PAGE,
                SWEEP_FINDS_ONLY_HELD,
            ]
            .iter()
            .any(|list| list.contains(&def.name.as_str()));
            assert_eq!(
                refused, listed,
                "{} refused: {refused}, listed: {listed}: {reply}",
                def.name
            );
            swept.push(def.name.clone());
        }
        server.close();
        let _ = std::fs::remove_dir_all(&dir);
        // The readers the second review named are all among the walked tools.
        for tool in [
            "get_request",
            "grep_script",
            "extract_context",
            "protobuf_decode",
            "export_client",
            "export_python_client",
            "get_original_source",
            "resolve_source",
            "deob_auto",
            "deob_detect",
            "detect_antibot_vm",
        ] {
            assert!(
                walked.iter().any(|name| name == tool),
                "{tool} not walked: {walked:?}"
            );
        }
        // The readers of each planted record are among the swept tools.
        for tool in [
            "console_logs",
            "console_exceptions",
            "list_websockets",
            "dialog_history",
            "list_downloads",
            "wait_for_download",
            "browser_tabs",
            "list_scripts",
            "list_requests",
        ] {
            assert!(
                swept.iter().any(|name| name == tool),
                "{tool} not swept: {swept:?}"
            );
        }
        let listed = [
            SWEEP_NEEDS_ARGUMENTS,
            SWEEP_NEEDS_A_PAGE,
            SWEEP_FINDS_ONLY_HELD,
        ];
        for tool in listed.iter().copied().flatten() {
            assert!(
                swept.iter().any(|name| name == tool),
                "{tool} is listed but not swept"
            );
        }
        for (tool, _) in SWEEP_SKIPS {
            assert!(
                defs.iter().any(|def| def.name == *tool),
                "{tool} is skipped but no longer registered"
            );
        }
    }
}
