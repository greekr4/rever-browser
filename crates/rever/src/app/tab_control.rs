//! Who opened each tab, and what an outside agent may do with a tab because of it.
//! This is the one place for per-tab control state: put more of it in [`TabControl`].
//!
//! Several outside agents can share the app (Claude Code and Codex at once). Each
//! call names its agent (see `rever_control::agent`), every agent tab records its
//! agent, and the rules here keep one agent's work out of another's tabs.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use gpui::{Context, Window};
use rever_scope::scope::scope_key;
use rever_tools_api::caller::{AgentId, works_for_scan};
use rever_tools_api::handoff::{ControlState, user_control_refusal};
use rever_tools_api::tool::{
    DialogRecord, OUTSIDE_URL_REFUSAL, PopupReceipt, TabAgent, TabOwner, other_agent_tab_refusal,
};
use rever_ui_state::spaces as space_rules;
use url::Url;

use super::space::SCAN_SPACE;
use super::{Browser, Tab, TabKind, now_ms};
use crate::bridge::{Command, Target};
use crate::engine::{Engine, TabId};
use crate::scan::ScanRun;

/// How many tabs one outside agent may have open at a time. Each costs about 77MB.
pub(crate) const AGENT_TAB_BUDGET: usize = 6;

/// How many tabs all outside agents together may have open: three agents' worth.
pub(crate) const ALL_AGENTS_TAB_CAP: usize = 18;

/// How many agents the app tells apart at once. Past it a new agent takes the slot of
/// a gone agent that has no tab left, or else shares the legacy agent's slot.
// shortcut: any local process can send any id, so the list is capped.
const MOST_AGENTS: usize = 64;

/// An agent whose id names no process (`REVB_AGENT`, a terminal session, an old revb)
/// is gone after this long without a call, so its tabs do not stay locked forever.
pub(crate) const IDLE_AGENT: Duration = Duration::from_secs(30 * 60);

/// A popup a tab opens this soon after an outside caller acted in that tab came from
/// that action.
// shortcut: a guess by time, kept to the one tab the caller acted in; track each call
// from start to end if a user's popup from that same tab gets counted as the agent's.
pub(crate) const ACTING_WINDOW: Duration = Duration::from_secs(3);

/// An agent's place in [`Agents`]: what a tab records as its owner.
pub(crate) type Slot = u16;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TabControl {
    pub opened_by: TabOwner,
    /// The outside agent an agent tab belongs to.
    pub agent: Option<Slot>,
    /// Epoch milliseconds when an outside agent's action opened this tab as a popup;
    /// 0 for any other tab.
    pub popup_at: u64,
    /// The number of the tab whose page opened this one as a window; 0 for any other tab.
    pub popup_from: u32,
    /// When an outside caller last acted in this tab (navigate, back, forward, reload,
    /// click, type), in a scan's tab a worker of the scan ([`mark_action`]). Reads such
    /// as a snapshot or a screenshot do not count.
    pub outside_acted: Option<Instant>,
    /// The outside agent or the worker that acted then.
    pub acted_by: Option<Slot>,
    /// The popup note for this tab went out in a result already.
    pub reported: bool,
    /// Who holds the tab while an agent works in it: the agent, or the user it was
    /// handed to. `None` for the user's own tab until an agent hands it off. Only the
    /// user's buttons on the pill give a held tab back (see `handoff`).
    pub state: Option<ControlState>,
}

impl TabControl {
    /// A tab a command opened: an outside agent's is that agent's. The app's own
    /// agents and menus open the user's tabs, as before.
    pub(crate) fn opened(caller: Option<Slot>) -> Self {
        Self {
            opened_by: if caller.is_some() {
                TabOwner::Agent
            } else {
                TabOwner::User
            },
            agent: caller,
            state: caller.is_some().then_some(ControlState::Agent),
            ..Self::default()
        }
    }
}

/// Who sent a command. Neither for the app itself and for the agent of its chat.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sender {
    /// An outside agent: what this file refuses, it refuses to one of these.
    pub outside: Option<Slot>,
    /// A worker of the running scan. It has the rights of the app's own callers, and the
    /// windows its actions in the scan's tabs open are its own.
    pub worker: Option<Slot>,
}

impl Sender {
    pub(crate) fn slot(self) -> Option<Slot> {
        self.outside.or(self.worker)
    }
}

/// Who `id` is now. A process of the app's own is a worker as long as it runs for
/// `scan`. An outside agent never is one, whatever pid its id names: only the app gives
/// out [`AgentId::own`] ids. `closed` holds each agent's unreported closed popups.
pub(crate) fn sender(
    id: &AgentId,
    scan: Option<&ScanRun>,
    agents: &mut Agents,
    tabs: &[Tab],
    closed: &mut HashMap<Slot, usize>,
) -> Sender {
    if !id.is_own() {
        return Sender {
            outside: Some(agent_slot(id, agents, tabs, closed)),
            worker: None,
        };
    }
    let works = scan.filter(|scan| scan.running()).is_some_and(|scan| {
        match rever_control::agent::pid_of(id.as_str()) {
            Some((pid, _)) => scan.is_worker(pid),
            None => scan.is_presser(id),
        }
    });
    let worker = works
        .then(|| agent_slot(id, agents, tabs, closed))
        // A full list gives the slot outside agents share. That one is no worker's.
        .filter(|slot| agents.find(id) == Some(*slot));
    Sender {
        outside: None,
        worker,
    }
}

/// The slot of the calling agent ([`Agents::caller`]). A slot is in use while a tab, a
/// recent action or an unreported closed popup still names it.
fn agent_slot(
    id: &AgentId,
    agents: &mut Agents,
    tabs: &[Tab],
    closed: &mut HashMap<Slot, usize>,
) -> Slot {
    // Nobody asks for a gone agent's count any more, unless it is the one that calls.
    let caller = agents.find(id);
    closed.retain(|slot, _| Some(*slot) == caller || !agents.gone(Some(*slot)));
    let in_use = |slot: Slot| {
        closed.contains_key(&slot)
            || tabs
                .iter()
                .any(|tab| tab.control.agent == Some(slot) || tab.control.acted_by == Some(slot))
    };
    agents.caller(id, &in_use)
}

/// Keep who acted in `tab`, for the windows its page opens then: an outside agent, and
/// in a tab of the scan only a worker of the scan. A worker leaves no mark in a tab of
/// the user's, whose windows stay the user's.
pub(crate) fn mark_action(tab: &mut Tab, sender: Sender, now: Instant) {
    let by = if tab.space == SCAN_SPACE {
        sender.worker
    } else {
        sender.outside
    };
    if by.is_some() {
        tab.control.outside_acted = Some(now);
        tab.control.acted_by = by;
    }
}

/// One outside agent the app has seen, or one worker of a scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Agent {
    pub id: AgentId,
    /// The label before its number: `claude` of `claude 2`.
    base: String,
    pub label: String,
    /// The pid and start time of its process, when its id names one.
    process: Option<(u32, u64)>,
    /// When it last called.
    last_call: Instant,
    /// Its process ended for good, or with no process it has not called for
    /// [`IDLE_AGENT`] (a call brings that one back).
    pub gone: bool,
}

/// The outside agents and the scan workers the app has seen since it started. A tab
/// names its agent by its place here.
#[derive(Debug, Default)]
pub(crate) struct Agents {
    entries: Vec<Agent>,
}

impl Agents {
    /// The slot of the calling agent, added on first sight with a label from its
    /// process name, and every agent checked again: a forged pid is gone at once.
    /// `in_use` says whether anything still names a slot, so a full list reuses only a
    /// gone agent's free slot.
    pub(crate) fn caller(&mut self, id: &AgentId, in_use: &dyn Fn(Slot) -> bool) -> Slot {
        let process = rever_control::agent::pid_of(id.as_str());
        let slot = self.add(
            id,
            || rever_control::agent::label_base(id.as_str()),
            process,
            in_use,
        );
        if let Some(agent) = self.entries.get_mut(usize::from(slot)) {
            agent.last_call = Instant::now();
        }
        self.refresh();
        slot
    }

    /// The slot of `id`, added with a label made from `base` when it is new: `claude`,
    /// then `claude 2` for a second agent of the same name.
    pub(crate) fn add(
        &mut self,
        id: &AgentId,
        base: impl FnOnce() -> String,
        process: Option<(u32, u64)>,
        in_use: &dyn Fn(Slot) -> bool,
    ) -> Slot {
        if let Some(slot) = self.find(id) {
            return slot;
        }
        if self.entries.len() < MOST_AGENTS {
            let agent = self.new_agent(id.clone(), base(), process);
            self.entries.push(agent);
            return (self.entries.len() - 1) as Slot;
        }
        let free =
            (0..self.entries.len()).find(|&slot| self.entries[slot].gone && !in_use(slot as Slot));
        if let Some(slot) = free {
            self.entries[slot] = self.new_agent(id.clone(), base(), process);
            return slot as Slot;
        }
        let legacy = AgentId::legacy();
        match self.find(&legacy) {
            Some(slot) => slot,
            None => {
                let agent = self.new_agent(legacy, "shared".to_owned(), None);
                self.entries.push(agent);
                (self.entries.len() - 1) as Slot
            }
        }
    }

    fn find(&self, id: &AgentId) -> Option<Slot> {
        let slot = self.entries.iter().position(|agent| agent.id == *id)?;
        Some(slot as Slot)
    }

    /// A new agent labelled `base`, or `base 2` and up when another holds that label.
    fn new_agent(&self, id: AgentId, base: String, process: Option<(u32, u64)>) -> Agent {
        let taken = |label: &str| self.entries.iter().any(|agent| agent.label == label);
        let label = (1..)
            .map(|n| match n {
                1 => base.clone(),
                _ => format!("{base} {n}"),
            })
            .find(|label| !taken(label))
            .unwrap_or_default();
        Agent {
            id,
            base,
            label,
            process,
            last_call: Instant::now(),
            gone: false,
        }
    }

    /// Mark the agents whose process ended, and those with no process that have not
    /// called for [`IDLE_AGENT`]. An ended process never comes back: a new one with
    /// the same pid has another start time.
    pub(crate) fn refresh(&mut self) {
        for agent in &mut self.entries {
            match agent.process {
                Some(_) if agent.gone => {}
                Some((pid, started)) => agent.gone = !rever_control::agent::running(pid, started),
                None => agent.gone = agent.last_call.elapsed() >= IDLE_AGENT,
            }
        }
    }

    fn get(&self, slot: Option<Slot>) -> Option<&Agent> {
        slot.and_then(|slot| self.entries.get(usize::from(slot)))
    }

    /// Whether the agent in `slot` is gone.
    pub(crate) fn gone(&self, slot: Option<Slot>) -> bool {
        self.get(slot).is_some_and(|agent| agent.gone)
    }

    pub(crate) fn label(&self, slot: Option<Slot>) -> &str {
        self.get(slot)
            .map_or("shared", |agent| agent.label.as_str())
    }

    /// The owner of an agent tab, as `browser_tabs` shows it to `caller`.
    pub(crate) fn tag(&self, control: &TabControl, caller: Option<Slot>) -> Option<TabAgent> {
        if control.opened_by != TabOwner::Agent {
            return None;
        }
        let agent = self.get(control.agent)?;
        Some(TabAgent {
            label: agent.label.clone(),
            gone: agent.gone,
            mine: caller.is_some() && control.agent == caller,
        })
    }
}

/// Who a window a page opened belongs to, from the tab that opened it: an agent tab's
/// popup is that agent's whenever it opens, and so is one a tab opens just after an
/// outside agent acted in it. Any other popup is the user's. `full` says whether an
/// agent has the most tabs allowed. `None`: an agent tab opened it while its agent is
/// full, so it is closed at once. A user tab's popup over the budget stays the user's:
/// it may be the user's own sign-in window.
///
/// `scan`: a scan's tab opened it. Only the scan's workers act there, so the window is
/// the worker's that acted last, however long ago. Over the budget, or with no worker
/// left, it stays open for the capture until the scan ends and no agent gets it.
pub(crate) fn popup_control(
    opener: Option<&TabControl>,
    scan: bool,
    full: &dyn Fn(Slot) -> bool,
    now_ms: u64,
) -> Option<TabControl> {
    // The user holds the opener (or stopped it): the window is the user's doing (a
    // sign-in window), so the agent may not drive it, hears nothing of it, and it is
    // never closed over the budget. It belongs to whoever the opener belongs to.
    let held = opener.and_then(|opener| {
        let state = opener.state.as_ref().filter(|state| state.user_has_it())?;
        Some((opener.opened_by, opener.agent, state))
    });
    if let Some((opened_by, agent, state)) = held {
        return Some(TabControl {
            opened_by,
            agent,
            state: Some(match state {
                ControlState::Stopped => ControlState::Stopped,
                _ => ControlState::UserTookOver,
            }),
            ..TabControl::default()
        });
    }
    let owner = opener.and_then(|opener| {
        if opener.opened_by == TabOwner::Agent {
            return Some((opener.agent, !scan));
        }
        let acted = if scan {
            opener.acted_by.is_some()
        } else {
            opener
                .outside_acted
                .is_some_and(|at| at.elapsed() < ACTING_WINDOW)
        };
        acted.then_some((opener.acted_by, false))
    });
    let Some((agent, owned)) = owner else {
        return Some(TabControl::default());
    };
    if agent.is_some_and(full) {
        return (!owned).then(TabControl::default);
    }
    Some(TabControl {
        opened_by: TabOwner::Agent,
        agent,
        popup_at: now_ms,
        state: Some(ControlState::Agent),
        ..TabControl::default()
    })
}

/// The tab a tool's command works in (`Some(None)` is the tab in front), and whether
/// it acts there. Scripts and screenshots of tools mostly read (snapshot, extract,
/// wait); a load or an input is what makes a page open a window.
pub(crate) fn command_reach(command: &Command) -> (Option<Option<Target>>, bool) {
    // Exhaustive on purpose: a new command must say which tab it touches, or none.
    match command {
        Command::Navigate(target, ..)
        | Command::Back(target, _)
        | Command::Forward(target, _)
        | Command::Input(target, ..) => (Some(*target), true),
        Command::NavigateTab(id, ..) => (Some(Some(Target::Number(id.0))), true),
        Command::Page(target, ..)
        | Command::EvaluateIn(target, ..)
        | Command::FrameOf(target, ..)
        | Command::Screenshot(target, ..) => (Some(*target), false),
        Command::EvaluateTab(id, ..) => (Some(Some(Target::Number(id.0))), false),
        // A viewport change reloads the tab in front.
        Command::Reload(_) | Command::SetViewport(..) => (Some(None), true),
        // Handing a tab to the user, waiting on it and a question on its pill all act
        // on that tab, so they stay with the agent that owns it.
        Command::HandOff(number, ..)
        | Command::WaitForUser(number, ..)
        | Command::AskApproval(number, ..) => (Some(Some(Target::Number(*number))), true),
        // Armed files go to one tab's picker.
        Command::ArmFiles(_, _, (number, _), _) => (Some(Some(Target::Number(*number))), true),
        // The owner is asked on the tab in front before a site is cleared.
        Command::ClearOriginStorage(..) => (Some(None), true),
        // Tab lists, opening, selecting and closing (each with its own rules), and
        // the profile-wide state no single tab holds.
        Command::Viewport(_)
        | Command::AddInitScript(..)
        | Command::RemoveInitScript(..)
        | Command::SetPageScripts(..)
        | Command::Decide(..)
        | Command::DropKeptPages(_)
        | Command::WriteClipboard(..)
        | Command::ShowWindow(..)
        | Command::Tabs(_)
        | Command::SelectTab(..)
        | Command::OpenTab(..)
        | Command::CloseTab(..)
        | Command::TakePopups(..)
        | Command::ArmDialog(..)
        | Command::DialogHistory(..)
        | Command::ClearDialogs(_)
        | Command::SetDialogAutoDismiss(..)
        | Command::InterfaceAsk(..)
        | Command::Cookies(..)
        | Command::SetCookie(..)
        | Command::Toast(_)
        | Command::DownloadEnded(_)
        | Command::ByAgent(..) => (None, false),
    }
}

/// Whether the page of a tab sends something because of `command`: it loads, gets an input or
/// runs the script of a tool that acts (`acting`). A question on the pill, a wait for the
/// user and a look at the page set nothing off.
pub(crate) fn sets_off(command: &Command, acting: bool) -> bool {
    match command {
        Command::EvaluateIn(..) | Command::EvaluateTab(..) => acting,
        Command::Navigate(..)
        | Command::NavigateTab(..)
        | Command::Back(..)
        | Command::Forward(..)
        | Command::Reload(_)
        | Command::Input(..)
        | Command::SetViewport(..)
        | Command::ArmFiles(..) => true,
        _ => false,
    }
}

/// Whether what a tab sends after `command` is the running Red Team scan's: one of its
/// sessions (`scans`) acts there or runs a script in it.
pub(crate) fn sends_for_scan(command: &Command, scans: bool) -> bool {
    let script = matches!(command, Command::EvaluateIn(..) | Command::EvaluateTab(..));
    scans && (script || command_reach(command).1) && rever_scope::fence::judges_tools()
}

/// An agent's call that reached a tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AgentCall {
    pub at: Instant,
    pub by: Sender,
}

/// Keep `call` with the tab its `command` works in, the one in front when it names none.
/// What works in no page (the tab list, the notes after each call) is kept nowhere: an
/// agent that polls a tab of its own must not take the dialogs of the user's. A page goes
/// on when its held request does: `held_from` is the place of the tab that sent the one
/// the command decides on.
pub(crate) fn mark_call(
    tabs: &mut [Tab],
    active: usize,
    command: &Command,
    held_from: Option<usize>,
    call: AgentCall,
) {
    let index = match command {
        Command::Decide(..) => held_from.filter(|index| *index < tabs.len()),
        _ => {
            let reached = command_reach(command).0;
            reached.and_then(|target| target_position(tabs, active, target))
        }
    };
    if let Some(index) = index {
        tabs[index].agent_call = Some(call);
    }
}

/// Who acted in a tab since when, the latest last: an agent, or `None` for the user and the
/// app itself. A file can take minutes, and it is of whoever acted when its request went out.
#[derive(Clone, Default)]
pub(crate) struct Actors(VecDeque<(u64, Option<AgentId>)>);

impl Actors {
    /// How many changes are kept.
    const KEPT: usize = 32;

    pub(crate) fn acts(&mut self, who: Option<&AgentId>, now: u64) {
        if self.0.back().map(|(_, last)| last.as_ref()) == Some(who) {
            return;
        }
        if self.0.len() == Self::KEPT {
            self.0.pop_front();
        }
        self.0.push_back((now, who.cloned()));
    }

    /// Who had acted last at `time`.
    pub(crate) fn at(&self, time: u64) -> Option<AgentId> {
        let (_, who) = self.0.iter().rev().find(|(since, _)| *since <= time)?;
        who.clone()
    }
}

/// Keep that `agent` acts in the tab its `command` works in ([`Tab::actors`]). Reading a page
/// counts for nobody. `acting` as in [`agent_refusal`].
pub(crate) fn mark_actor(
    tabs: &mut [Tab],
    active: usize,
    command: &Command,
    acting: bool,
    agent: Option<&AgentId>,
) {
    let (target, acts) = command_reach(command);
    let index = target
        .filter(|_| acts || acting)
        .and_then(|target| target_position(tabs, active, target));
    if let Some(index) = index {
        tabs[index].actors.acts(agent, now_ms());
    }
}

/// The agent's call a dialog, a picker or a list that `tab` opens at `now` came from.
/// `None`: it is the user's.
// shortcut: a guess by time, as for popups (ACTING_WINDOW).
pub(crate) fn call_in(tabs: &[Tab], tab: TabId, now: Instant) -> Option<AgentCall> {
    let call = tabs.iter().find(|open| open.id == tab)?.agent_call?;
    (now.saturating_duration_since(call.at) < ACTING_WINDOW).then_some(call)
}

/// How long an armed answer waits for its dialog: the time a model takes from one call to
/// the next, in which it repeats its action.
const ARMED_FOR: Duration = Duration::from_secs(60);

/// An answer an agent armed for the next dialog (browser_handle_dialog).
#[derive(Clone, Debug)]
pub(crate) struct ArmedAnswer {
    pub accept: bool,
    pub text: Option<String>,
    pub by: Sender,
    pub at: Instant,
    /// The tabs the user held then ([`user_held_tabs`]).
    pub held: Vec<TabId>,
}

impl ArmedAnswer {
    /// Whether it is for a dialog that `tab` opens at `now`: in a tab of the agent that
    /// armed it, or one the agent's own call opened in a tab of the user. Any other dialog
    /// is the user's, and one that comes late is not the one the agent meant. So is one in
    /// a tab the user held then and gave back since, unless a call of the agent opened it:
    /// it can be the end of what the user did there.
    pub(crate) fn is_for(&self, tabs: &[Tab], tab: TabId, now: Instant) -> bool {
        let Some(control) = tabs.iter().find(|open| open.id == tab).map(|t| &t.control) else {
            return false;
        };
        let called = call_in(tabs, tab, now).is_some_and(|call| call.by == self.by)
            && dialog_for(Some(control), self.by.outside);
        let own = self.owns(control) && !self.held.contains(&tab);
        now.saturating_duration_since(self.at) < ARMED_FOR && (own || called)
    }

    /// Whether the tab with `control` is one of the agent that armed it.
    fn owns(&self, control: &TabControl) -> bool {
        control.opened_by == TabOwner::Agent
            && control.agent.is_some()
            && control.agent == self.by.slot()
    }
}

/// The tabs of `tabs` the user holds.
pub(crate) fn user_held_tabs(tabs: &[Tab]) -> Vec<TabId> {
    let held = |tab: &&Tab| {
        let state = tab.control.state.as_ref();
        state.is_some_and(ControlState::user_has_it)
    };
    tabs.iter().filter(held).map(|tab| tab.id).collect()
}

/// The armed answers, one for each agent: what one agent does, or the user in its tab,
/// takes no other agent's answer away.
#[derive(Default)]
pub(crate) struct ArmedAnswers(Vec<ArmedAnswer>);

impl ArmedAnswers {
    /// Keep `answer` in place of the one its agent armed before.
    pub(crate) fn arm(&mut self, answer: ArmedAnswer) {
        self.0.retain(|armed| armed.by != answer.by);
        self.0.push(answer);
    }

    /// The answer for a dialog that `tab` opens at `now`, used up with it. Of two the one
    /// armed last.
    pub(crate) fn take(&mut self, tabs: &[Tab], tab: TabId, now: Instant) -> Option<ArmedAnswer> {
        let index = self
            .0
            .iter()
            .rposition(|armed| armed.is_for(tabs, tab, now))?;
        Some(self.0.remove(index))
    }

    /// The user holds `tab` from now on. An answer that the agent of the tab armed, or the
    /// one that worked last in a tab of the user, would answer a dialog of theirs.
    pub(crate) fn disarm(&mut self, tab: &Tab) {
        self.0.retain(|armed| {
            let called = tab.agent_call.is_some_and(|call| call.by == armed.by)
                && dialog_for(Some(&tab.control), armed.by.outside);
            !armed.owns(&tab.control) && !called
        });
    }
}

/// The tabs the sessions of a Red Team scan work in while the app runs the commands that
/// wait, one of the user's included. Each is the scan's before Servo runs again: no request
/// a command causes meets the hook as the user's.
#[derive(Default)]
pub(crate) struct WorkTabs(Vec<(TabId, Option<AgentId>)>);

impl WorkTabs {
    /// `command` of the session `agent` runs next in the tab `id`.
    pub(crate) fn works_in(
        &mut self,
        engine: &Engine,
        id: TabId,
        command: &Command,
        agent: Option<&AgentId>,
    ) {
        if sends_for_scan(command, works_for_scan(agent)) {
            // Now for a page that is there, and in `enrol` for one the command wakes.
            engine.enrol_scan_tab(id, agent);
            self.0.push((id, agent.cloned()));
        }
    }

    /// `agent` opened the tab `id`.
    pub(crate) fn opened(&mut self, id: TabId, agent: Option<&AgentId>) {
        if works_for_scan(agent) && rever_scope::fence::judges_tools() {
            self.0.push((id, agent.cloned()));
        }
    }

    /// The commands ran. A tab that slept has its key only now, and no request it makes for
    /// the scan has met the hook yet.
    pub(crate) fn enrol(self, engine: &Engine) {
        for (id, agent) in self.0 {
            engine.enrol_scan_tab(id, agent.as_ref());
        }
    }
}

/// Why a page command that names no tab cannot run: the tab in front is drawn by the app
/// (the view of a running scan) and has no page.
pub(crate) fn no_page_refusal(front: TabKind, command: &Command) -> Option<String> {
    let front_page = match command {
        Command::Navigate(None, ..)
        | Command::Back(None, _)
        | Command::Forward(None, _)
        | Command::Input(None, ..)
        | Command::EvaluateIn(None, ..)
        | Command::FrameOf(None, ..)
        | Command::Screenshot(None, ..) => true,
        // Without an origin the files are for the tab in front. Without files they are
        // taken back, whatever is in front by then.
        Command::ArmFiles(_, files, (_, None), _) => !files.is_empty(),
        _ => false,
    };
    (front_page && front != TabKind::Web).then(|| {
        "The tab in front is not a web page. Pass \"tab\" with the number of a page tab \
         (browser_tabs lists them) or open one with browser_tabs."
            .to_owned()
    })
}

/// The slots of the agent tabs, those of gone agents too: the windows of a scan's
/// workers (`scan`) or the tabs of the other agents.
fn agent_tabs(tabs: &[Tab], scan: bool) -> impl Iterator<Item = Option<Slot>> + '_ {
    tabs.iter()
        .filter(move |tab| (tab.space == SCAN_SPACE) == scan)
        .filter(|tab| tab.control.opened_by == TabOwner::Agent)
        .map(|tab| tab.control.agent)
}

/// Why the outside agent in `caller` may not open one more tab: it is gone, it has
/// [`AGENT_TAB_BUDGET`] of its own, or all agents together have
/// [`ALL_AGENTS_TAB_CAP`]. Tabs of gone agents count for the cap until closed, and a
/// gone agent's page opens no more windows. The windows of a scan's workers (`scan`)
/// count on their own, so a scan takes no tab from the user's agents.
pub(crate) fn open_refusal(
    caller: Option<Slot>,
    tabs: &[Tab],
    scan: bool,
    agents: &Agents,
) -> Option<String> {
    let caller = caller?;
    if agents.gone(Some(caller)) {
        return Some(
            "Rever sees that your agent session has ended, so it opens no tab for it. \
             If you call revb through a runner such as make or uv, set REVB_AGENT to one \
             name for your session."
                .to_owned(),
        );
    }
    let own = agent_tabs(tabs, scan)
        .filter(|agent| *agent == Some(caller))
        .count();
    if own >= AGENT_TAB_BUDGET {
        return Some(format!(
            "You already have {own} tabs open. That is the most one agent may have. \
             Reuse one of your tabs by its id, or close one with browser_tabs close. \
             Then try again."
        ));
    }
    // A scan starts a worker for every page, and none of its windows closes before its
    // end: those of the workers that ended do not count.
    let all = agent_tabs(tabs, scan)
        .filter(|agent| !scan || !agents.gone(*agent))
        .count();
    (all >= ALL_AGENTS_TAB_CAP).then(|| {
        format!(
            "Agents together already have {all} tabs open. That is the most allowed for all \
             agents at once. Close one of your tabs or a tab marked agent (gone) with \
             browser_tabs close, or wait for another agent to finish. Then try again."
        )
    })
}

/// Whether a caller may open one more tab now, `tabs` being the open ones.
pub(crate) fn open_check(
    tabs: &[Tab],
    agents: &Agents,
    caller: Option<Slot>,
) -> Result<(), String> {
    open_refusal(caller, tabs, false, agents).map_or(Ok(()), Err)
}

/// The label of the other agent that still works in `tab`, when it is not `caller`'s.
fn other_agent<'a>(tab: &Tab, agents: &'a Agents, caller: Slot) -> Option<&'a str> {
    let owner = tab.control.agent;
    (tab.control.opened_by == TabOwner::Agent && owner != Some(caller) && !agents.gone(owner))
        .then(|| agents.label(owner))
}

/// Why the outside agent in `caller` may not drive `tab` (load, click, type, select):
/// another agent still works in it, and two agents in one tab undo each other's work.
/// The user's tabs stay open to every agent, as the owner decided.
pub(crate) fn drive_refusal(tab: &Tab, agents: &Agents, caller: Slot) -> Option<String> {
    other_agent(tab, agents, caller).map(|label| other_agent_tab_refusal(tab.id.0, label))
}

/// Why the outside agent in `caller` may not run `command`: it would drive or select
/// another agent's tab. `acting`: the command comes from a call that acts on the page
/// (a click or typing in a background tab is a script), so a script drives too.
pub(crate) fn agent_refusal(
    tabs: &[Tab],
    active: usize,
    agents: &Agents,
    caller: Option<Slot>,
    command: &Command,
    acting: bool,
) -> Option<String> {
    let caller = caller?;
    let index = match command {
        Command::SelectTab(index, _) => Some(*index).filter(|index| *index < tabs.len()),
        _ => match command_reach(command) {
            (Some(target), acts) if acts || acting => target_position(tabs, active, target),
            _ => None,
        },
    }?;
    drive_refusal(&tabs[index], agents, caller)
}

/// Whether a dialog in a tab with `control` is for the outside agent in `slot`: one
/// of its own tabs or the user's, not another agent's nor one of a tab nobody knows. The
/// app's own callers (no `slot`) hear of every one.
pub(crate) fn dialog_for(control: Option<&TabControl>, slot: Option<Slot>) -> bool {
    slot.is_none()
        || control
            .is_some_and(|control| control.opened_by != TabOwner::Agent || control.agent == slot)
}

/// A dialog of the history and the agents it concerns. Its tab can be closed by the time
/// one of them asks, so the log keeps whose it was.
// shortcut: by slot, so the agent that gets the slot of a gone one ([`MOST_AGENTS`]) hears
// of its old dialogs. Keep the id instead when that many agents come by in one session.
#[derive(Clone, Debug)]
pub(crate) struct LoggedDialog {
    pub record: DialogRecord,
    /// Of the tab it opened in, then.
    pub control: Option<TabControl>,
    /// Who the app answered it for; `None` when the user did or nobody yet.
    pub answered_for: Option<Sender>,
}

/// The dialogs of `log` that `by` hears of, oldest first. Each says whether it was
/// answered for `by`.
pub(crate) fn dialogs_for(log: &[LoggedDialog], by: Sender) -> Vec<DialogRecord> {
    log.iter()
        .filter(|logged| dialog_for(logged.control.as_ref(), by.outside))
        .map(|logged| DialogRecord {
            for_caller: logged.answered_for == Some(by),
            ..logged.record.clone()
        })
        .collect()
}

/// Why a caller may not close `tab`. Only outside callers close tabs through tools,
/// and only their own agent tabs or tabs whose agent is gone.
pub(crate) fn close_refusal(tab: &Tab, agents: &Agents, caller: Option<Slot>) -> Option<String> {
    if tab.kind != TabKind::Web {
        return Some("This tab is not a page. Only page tabs can be closed.".to_owned());
    }
    if tab.space == SCAN_SPACE {
        return Some("This tab belongs to the scan. It closes when the scan ends.".to_owned());
    }
    // The user holds it: an outside agent may not close it under them.
    if let Some(state) = tab
        .control
        .state
        .as_ref()
        .filter(|state| state.user_has_it())
        && caller.is_some()
    {
        return Some(user_control_refusal(tab.id.0, state));
    }
    if let Some(refusal) = tab.control.opened_by.close_refusal(caller.is_some()) {
        return Some(refusal.to_owned());
    }
    other_agent(tab, agents, caller?).map(|label| {
        format!(
            "This tab belongs to another agent ({label}) that is still working in it. \
             You may close only your own tabs and tabs marked agent (gone)."
        )
    })
}

/// Where the tab with this number is in `tabs`, if the caller may close it. The last
/// tab of a space stays: closing it would take the user's space away.
pub(crate) fn close_check(
    tabs: &[Tab],
    agents: &Agents,
    number: u32,
    caller: Option<Slot>,
) -> Result<usize, String> {
    let index = tabs
        .iter()
        .position(|tab| tab.id.0 == number)
        .ok_or_else(|| format!("no open tab t{number}"))?;
    if let Some(refusal) = close_refusal(&tabs[index], agents, caller) {
        return Err(refusal);
    }
    let spaces: Vec<_> = tabs.iter().map(|tab| tab.space).collect();
    if space_rules::neighbour_after_close(&spaces, index).is_none() {
        return Err(
            "This is the only tab of its space, so it stays open. Navigate it elsewhere instead."
                .to_owned(),
        );
    }
    Ok(index)
}

/// Where the tab a command names is in `tabs` now. An index past the end and a number
/// whose tab closed are none, so a command that named one fails instead of landing on
/// another tab.
pub(crate) fn target_position(
    tabs: &[Tab],
    active: usize,
    target: Option<Target>,
) -> Option<usize> {
    match target {
        None => Some(active),
        Some(Target::Index(index)) => (index < tabs.len()).then_some(index),
        Some(Target::Number(number)) => tabs.iter().position(|tab| tab.id.0 == number),
    }
}

/// The number of the tab a call that named `target` works in, also when it closed it.
/// 0 when there is none.
fn number_of(tabs: &[Tab], active: usize, target: Option<Target>) -> u32 {
    match target {
        Some(Target::Number(number)) => number,
        _ => target_position(tabs, active, target).map_or(0, |index| tabs[index].id.0),
    }
}

/// Where the tab the agent in `slot` works in is, when it is a worker of the scan whose
/// tabs are `scan_tabs`: the one it drove last, else one it opened, else a page of its
/// scan (a probe worker has no tab). `None` for every other agent: what it calls the
/// current page is the tab in front, as in the page tools.
pub(crate) fn held_tab(tabs: &[Tab], slot: Slot, scan_tabs: Option<&[TabId]>) -> Option<usize> {
    let scan_tabs = scan_tabs?;
    let at = |tab: &Tab| {
        let control = &tab.control;
        if control.acted_by == Some(slot) {
            Some(control.outside_acted)
        } else {
            (control.agent == Some(slot)).then_some(None)
        }
    };
    (0..tabs.len())
        .filter_map(|index| Some((at(&tabs[index])?, index)))
        .max()
        .map(|(_, index)| index)
        .or_else(|| {
            let of_scan = |tab: &Tab| scan_tabs.contains(&tab.id);
            // A window stays when the page that opened it gave its tab back. It is then in
            // front of the pages, and it may show another site.
            let page = |tab: &Tab| of_scan(tab) && tab.control.popup_from == 0;
            let page = tabs.iter().position(page);
            page.or_else(|| tabs.iter().position(of_scan))
        })
}

/// `url` unless an outside caller asked for an address other than http, https or
/// `about:blank`: a `file:` page would let it read local files through a snapshot.
pub(crate) fn outside_url_refusal(url: &Url, external: bool) -> Result<Url, String> {
    let allowed = matches!(url.scheme(), "http" | "https") || url.as_str() == "about:blank";
    if external && !allowed {
        return Err(OUTSIDE_URL_REFUSAL.to_owned());
    }
    Ok(url.clone())
}

impl Browser {
    /// Close the tab with this number for a tool, if the caller may close it.
    pub(super) fn close_numbered_tab(
        &mut self,
        number: u32,
        caller: Option<Slot>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        let index = close_check(&self.tabs, &self.agents, number, caller)?;
        self.close_tab(index, window, cx);
        self.hold_find_keys(window, cx);
        if self.tabs.iter().any(|tab| tab.id.0 == number) {
            return Err("Could not close that tab. It stays open.".to_owned());
        }
        Ok(())
    }

    /// The popups of `agent`'s actions no result reported yet, for a call that named the
    /// tab `named`, each handed out once. No `agent` takes every agent's. The agent of the
    /// app's chat has none of its own.
    pub(super) fn take_popups(
        &mut self,
        agent: Option<&AgentId>,
        named: Option<Target>,
    ) -> Vec<PopupReceipt> {
        let sender = agent.map(|agent| self.sender(agent));
        // A worker of a scan runs one call at a time.
        let works_in = sender
            .and_then(|sender| sender.outside)
            .map(|_| number_of(&self.tabs, self.active, named));
        let slot = sender.map(Sender::slot);
        if slot == Some(None) {
            return Vec::new();
        }
        let slot = slot.flatten();
        let site = self.scan.as_ref().and_then(|scan| scope_key(scan.target()));
        let mut receipts = take_popup_receipts(&mut self.tabs, slot, site.as_deref(), works_in);
        receipts.extend(take_closed_popups(&mut self.agent_popups_closed, slot));
        receipts
    }

    /// [`sender`] in this window.
    pub(super) fn sender(&mut self, id: &AgentId) -> Sender {
        sender(
            id,
            self.scan.as_ref(),
            &mut self.agents,
            &self.tabs,
            &mut self.agent_popups_closed,
        )
    }

    /// [`agent_refusal`] in this window.
    pub(super) fn agent_refusal(
        &self,
        caller: Option<Slot>,
        command: &Command,
        acting: bool,
    ) -> Option<String> {
        agent_refusal(
            &self.tabs,
            self.active,
            &self.agents,
            caller,
            command,
            acting,
        )
    }
}

/// The popup tabs of `agent` (all, for `None`) among `tabs` whose note has not gone
/// out, marked as reported now. A scan's window waits until it shows a page of the
/// scan's `site`: reading a page outside of it ends the worker.
///
/// `works_in`: the number of the tab the asking call works in. An agent can run more calls
/// at once (two `revb md`), and the receipt goes to one of them. So a window that an open
/// agent tab opened waits for a call in that tab, which may close it with its own.
fn take_popup_receipts(
    tabs: &mut [Tab],
    agent: Option<Slot>,
    site: Option<&str>,
    works_in: Option<u32>,
) -> Vec<PopupReceipt> {
    let elsewhere: Vec<u32> = tabs
        .iter()
        .filter(|tab| tab.control.opened_by == TabOwner::Agent)
        .map(|tab| tab.id.0)
        .filter(|number| works_in.is_some_and(|here| here != *number))
        .collect();
    tabs.iter_mut()
        .filter(|tab| tab.control.popup_at != 0 && !tab.control.reported)
        .filter(|tab| agent.is_none() || tab.control.agent == agent)
        .filter(|tab| works_in == Some(tab.id.0) || !elsewhere.contains(&tab.control.popup_from))
        .filter(|tab| {
            tab.space != SCAN_SPACE || site.is_some() && scope_key(&tab.url).as_deref() == site
        })
        .map(|tab| {
            tab.control.reported = true;
            PopupReceipt {
                number: tab.id.0,
                url: tab.url.clone(),
                opener: tab.control.popup_from,
                closed: 0,
            }
        })
        .collect()
}

/// One receipt with how many windows of `agent` (all agents, for `None`) were closed at
/// once since the last one. `closed` holds a number per agent and no entry per window: a
/// page can call `window.open` without end.
fn take_closed_popups(
    closed: &mut HashMap<Slot, usize>,
    agent: Option<Slot>,
) -> Option<PopupReceipt> {
    let closed = match agent {
        Some(agent) => closed.remove(&agent).unwrap_or(0),
        None => closed.drain().map(|(_, count)| count).sum(),
    };
    (closed > 0).then(|| PopupReceipt {
        closed,
        ..PopupReceipt::default()
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    use rever_tools_api::tool::{BoxFuture, Input, Tool, ToolContext, ToolDef, ToolRegistry};
    use rever_tools_api::utils::{ToolResult, err, ok};
    use serde_json::{Value, json};

    use super::*;
    use crate::app::space::SpaceId;

    /// Claude in slot 0 and Codex in slot 1: two agents that share the app.
    const CLAUDE: Slot = 0;
    const CODEX: Slot = 1;

    fn two_agents() -> Agents {
        let mut agents = Agents::default();
        for (raw, name) in [("pid:11:1", "claude"), ("pid:22:2", "codex")] {
            agents.add(
                &AgentId::from_wire(Some(raw)),
                || name.to_owned(),
                None,
                NONE_IN_USE,
            );
        }
        agents
    }

    fn tab(number: u32, owner: TabOwner) -> Tab {
        let url = format!("https://{number}.test/");
        let mut tab = Tab::new(TabId(number), SpaceId(0), url, "".into());
        tab.control.opened_by = owner;
        tab
    }

    /// An agent tab of the agent in `slot`.
    fn owned(number: u32, slot: Slot) -> Tab {
        let mut tab = tab(number, TabOwner::Agent);
        tab.control.agent = Some(slot);
        tab
    }

    fn outside(slot: Slot) -> Sender {
        Sender {
            outside: Some(slot),
            worker: None,
        }
    }

    fn ago(seconds: u64) -> Option<Instant> {
        Instant::now().checked_sub(Duration::from_secs(seconds))
    }

    fn never_full(_: Slot) -> bool {
        false
    }

    fn always_full(_: Slot) -> bool {
        true
    }

    const NEVER_FULL: &dyn Fn(Slot) -> bool = &never_full;
    const NONE_IN_USE: &dyn Fn(Slot) -> bool = &never_full;
    const ALWAYS_FULL: &dyn Fn(Slot) -> bool = &always_full;

    #[test]
    fn an_outside_agents_tab_records_that_agent() {
        let opened = TabControl::opened(Some(CODEX));
        assert_eq!(
            (opened.opened_by, opened.agent),
            (TabOwner::Agent, Some(CODEX))
        );
        assert_eq!(TabControl::opened(None).opened_by, TabOwner::User);
    }

    #[test]
    fn labels_number_a_second_agent_of_the_same_name() {
        let mut agents = two_agents();
        let second = agents.add(
            &AgentId::from_wire(Some("pid:33:3")),
            || "claude".into(),
            None,
            NONE_IN_USE,
        );
        assert_eq!(agents.label(Some(second)), "claude 2");
        assert_eq!(agents.label(Some(CODEX)), "codex");
        // The same id is the same agent, whatever label it would get now.
        let again = agents.add(
            &AgentId::from_wire(Some("pid:22:2")),
            || "other".into(),
            None,
            NONE_IN_USE,
        );
        assert_eq!(again, CODEX);
        // Callers that send no id share one agent.
        let legacy = agents.caller(&AgentId::legacy(), NONE_IN_USE);
        assert_eq!(agents.label(Some(legacy)), "shared");
        assert_eq!(agents.caller(&AgentId::legacy(), NONE_IN_USE), legacy);
    }

    #[test]
    fn past_the_most_agents_a_gone_agents_free_slot_is_reused() {
        let mut agents = Agents::default();
        for n in 0..MOST_AGENTS {
            agents.add(
                &AgentId::from_wire(Some(&format!("env:{n}"))),
                || "agent".into(),
                None,
                NONE_IN_USE,
            );
        }
        agents.entries[3].gone = true;
        agents.entries[5].gone = true;
        // Slot 3 still has a tab: the gone agent's tab keeps its label.
        let late = agents.add(
            &AgentId::from_wire(Some("env:late")),
            || "codex".into(),
            None,
            &|slot| slot == 3,
        );
        assert_eq!(late, 5);
        assert_eq!(
            (agents.label(Some(late)), agents.gone(Some(late))),
            ("codex", false)
        );
        assert_eq!(agents.label(Some(3)), "agent 4");
        assert_eq!(agents.entries.len(), MOST_AGENTS);
    }

    #[test]
    fn past_the_most_agents_a_new_id_shares_the_legacy_slot() {
        let mut agents = Agents::default();
        for n in 0..MOST_AGENTS {
            agents.add(
                &AgentId::from_wire(Some(&format!("env:{n}"))),
                || "agent".into(),
                None,
                NONE_IN_USE,
            );
        }
        let late = agents.add(
            &AgentId::from_wire(Some("env:late")),
            || "agent".into(),
            None,
            NONE_IN_USE,
        );
        assert_eq!(agents.label(Some(late)), "shared");
        let later = agents.add(
            &AgentId::from_wire(Some("env:later")),
            || "agent".into(),
            None,
            NONE_IN_USE,
        );
        assert_eq!(later, late);
    }

    #[test]
    fn an_agent_whose_process_ended_is_gone_and_tags_its_tabs() {
        let mut agents = two_agents();
        // A pid that cannot run: the start time 0 matches no process.
        agents.entries[CODEX as usize].process = Some((std::process::id(), 0));
        agents.refresh();
        assert!(agents.gone(Some(CODEX)) && !agents.gone(Some(CLAUDE)));
        let tag = agents.tag(&owned(3, CODEX).control, Some(CLAUDE)).unwrap();
        assert_eq!(
            (tag.label.as_str(), tag.gone, tag.mine),
            ("codex", true, false)
        );
        let own = agents.tag(&owned(2, CLAUDE).control, Some(CLAUDE)).unwrap();
        assert!(own.mine);
        // The app's own agents own no agent tab.
        assert!(!agents.tag(&owned(2, CLAUDE).control, None).unwrap().mine);
        assert_eq!(
            agents.tag(&tab(1, TabOwner::User).control, Some(CLAUDE)),
            None
        );
    }

    #[test]
    fn an_agent_with_no_process_is_gone_after_half_an_hour_without_a_call() {
        let mut agents = two_agents();
        let ci = agents.caller(&AgentId::from_wire(Some("env:ci-7")), NONE_IN_USE);
        let long_ago = Instant::now().checked_sub(IDLE_AGENT + Duration::from_secs(1));
        agents.entries[usize::from(ci)].last_call = long_ago.unwrap();
        agents.refresh();
        assert!(agents.gone(Some(ci)));
        // A call brings it back: an id with no process cannot have ended.
        assert_eq!(
            agents.caller(&AgentId::from_wire(Some("env:ci-7")), NONE_IN_USE),
            ci
        );
        assert!(!agents.gone(Some(ci)));
    }

    #[test]
    fn a_popup_from_the_users_tab_stays_the_users_while_an_agent_works_elsewhere() {
        // The agent acts in its own tab; the user's tab never had an outside action.
        let users = TabControl::default();
        let popup = popup_control(Some(&users), false, NEVER_FULL, 7).unwrap();
        assert_eq!(popup, TabControl::default());
        assert_eq!(
            popup_control(None, false, NEVER_FULL, 7),
            Some(TabControl::default())
        );
    }

    #[test]
    fn a_popup_belongs_to_the_agent_of_its_opener_or_the_one_that_just_drove_it() {
        let owner = |control: TabControl| {
            popup_control(Some(&control), false, NEVER_FULL, 7)
                .map(|control| (control.opened_by, control.agent))
        };
        let opened = TabControl::opened(Some(CODEX));
        assert_eq!(owner(opened.clone()), Some((TabOwner::Agent, Some(CODEX))));
        // An agent tab's late popup (a timer long after the click) is still that agent's,
        // even when another agent acted in it last.
        let late = TabControl {
            outside_acted: ago(600),
            acted_by: Some(CLAUDE),
            ..TabControl::opened(Some(CODEX))
        };
        assert_eq!(owner(late), Some((TabOwner::Agent, Some(CODEX))));
        // A user tab an outside agent clicked in a moment ago: that agent's.
        let driven = TabControl {
            outside_acted: ago(1),
            acted_by: Some(CLAUDE),
            ..TabControl::default()
        };
        assert_eq!(owner(driven), Some((TabOwner::Agent, Some(CLAUDE))));
        let stale = TabControl {
            outside_acted: ago(4),
            acted_by: Some(CLAUDE),
            ..TabControl::default()
        };
        assert_eq!(owner(stale), Some((TabOwner::User, None)));
        let popup = popup_control(Some(&opened), false, NEVER_FULL, 7).unwrap();
        assert_eq!((popup.popup_at, popup.reported), (7, false));
    }

    #[test]
    fn a_window_of_a_scans_tab_is_the_workers_that_acted_there() {
        let owner = |control: &TabControl, full| {
            popup_control(Some(control), true, full, 7)
                .map(|control| (control.opened_by, control.agent, control.popup_at))
        };
        let nobodys = Some((TabOwner::User, None, 0));
        // The app opened the page's tab and the worker clicked in it, some time ago: a
        // window can open when a slow answer is there.
        let page = TabControl {
            outside_acted: ago(60),
            acted_by: Some(CODEX),
            ..TabControl::default()
        };
        assert_eq!(
            owner(&page, NEVER_FULL),
            Some((TabOwner::Agent, Some(CODEX), 7))
        );
        // A window of that window is the same worker's.
        let window = TabControl::opened(Some(CODEX));
        assert_eq!(
            owner(&window, NEVER_FULL),
            Some((TabOwner::Agent, Some(CODEX), 7))
        );
        // Over the budget, or once the worker is gone, the scan keeps the window for its
        // capture and no agent gets it.
        assert_eq!(owner(&page, ALWAYS_FULL), nobodys);
        assert_eq!(owner(&window, ALWAYS_FULL), nobodys);
        // So it does with a window of a page no worker acted in yet.
        assert_eq!(owner(&TabControl::default(), NEVER_FULL), nobodys);
    }

    #[test]
    fn only_a_load_or_an_input_counts_as_acting_in_a_tab() {
        let (answer, _) = futures::channel::oneshot::channel();
        let input = Command::Input(
            None,
            rever_tools_api::tool::Input::Key { key: "a".into() },
            answer,
        );
        assert_eq!(command_reach(&input), (Some(None), true));
        // Keys and history moves for a named tab act in that tab, not the one in front.
        let (answer, _) = futures::channel::oneshot::channel();
        let key = rever_tools_api::tool::Input::Key { key: "a".into() };
        let input = Command::Input(Some(Target::Number(3)), key, answer);
        assert_eq!(command_reach(&input), (Some(Some(Target::Number(3))), true));
        let (answer, _) = futures::channel::oneshot::channel();
        let back = Command::Back(Some(Target::Index(2)), answer);
        assert_eq!(command_reach(&back), (Some(Some(Target::Index(2))), true));
        let (answer, _) = futures::channel::oneshot::channel();
        let target = Some(Target::Number(3));
        let navigate = Command::Navigate(target, "https://a.test/".into(), answer);
        assert_eq!(command_reach(&navigate), (Some(target), true));
        // A snapshot or an extract is a script of the tool: it reads, unless the call
        // that sent it acts (see agent_refusal).
        let (answer, _) = futures::channel::oneshot::channel();
        let read = Command::EvaluateIn(target, None, "document.title".into(), answer);
        assert_eq!(command_reach(&read), (Some(target), false));
        let (answer, _) = futures::channel::oneshot::channel();
        assert_eq!(
            command_reach(&Command::Screenshot(None, answer)),
            (Some(None), false)
        );
        let (answer, _) = futures::channel::oneshot::channel();
        assert_eq!(command_reach(&Command::Tabs(answer)), (None, false));
    }

    #[test]
    fn a_tab_a_red_team_session_works_in_sends_for_the_scan() {
        use rever_scope::fence::{OwnSiteScan, judge_tools, set_own_site_scan};
        let _serial = crate::intercept::fence_serial();
        let target = Some(Target::Number(3));
        let (answer, _) = futures::channel::oneshot::channel();
        let load = Command::Navigate(target, "https://a.test/".into(), answer);
        let (answer, _) = futures::channel::oneshot::channel();
        let script = Command::EvaluateIn(target, None, "fetch('/x')".into(), answer);
        let (answer, _) = futures::channel::oneshot::channel();
        let shot = Command::Screenshot(target, answer);
        let counts =
            |scans: bool| [&load, &script, &shot].map(|command| sends_for_scan(command, scans));
        // An API scan's workers stay in its own tabs.
        set_own_site_scan(Some(OwnSiteScan::Held));
        let api_scan = counts(true);
        judge_tools();
        let (session, other) = (counts(true), counts(false));
        set_own_site_scan(None);
        assert_eq!(api_scan, [false; 3]);
        assert_eq!(session, [true, true, false]);
        assert_eq!((other, counts(true)), ([false; 3], [false; 3]));
    }

    #[test]
    fn a_page_command_without_a_tab_is_told_to_name_one_while_the_scan_view_is_in_front() {
        let read = |target| {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::EvaluateIn(target, None, "document.title".into(), answer)
        };
        let refusal = no_page_refusal(TabKind::Scan, &read(None)).unwrap();
        assert!(refusal.contains("Pass \"tab\""), "{refusal}");
        assert_eq!(
            no_page_refusal(TabKind::Scan, &read(Some(Target::Number(3)))),
            None
        );
        assert_eq!(no_page_refusal(TabKind::Web, &read(None)), None);
        // An upload into the tab in front names that tab.
        let arm = |files: &[&str]| {
            let (answer, _) = futures::channel::oneshot::channel();
            let files = files.iter().map(|file| (*file).to_owned()).collect();
            Command::ArmFiles(1, files, (2, None), answer)
        };
        assert_eq!(
            no_page_refusal(TabKind::Scan, &arm(&["/tmp/a"])),
            Some(refusal)
        );
        assert_eq!(no_page_refusal(TabKind::Scan, &arm(&[])), None);
        // What the tab in front is can be asked of any tab.
        let (answer, _) = futures::channel::oneshot::channel();
        assert_eq!(
            no_page_refusal(TabKind::Scan, &Command::Page(None, answer)),
            None
        );
    }

    #[test]
    fn a_popup_over_the_budget_is_closed_at_once() {
        let opener = TabControl::opened(Some(CLAUDE));
        assert!(popup_control(Some(&opener), false, NEVER_FULL, 7).is_some());
        assert_eq!(popup_control(Some(&opener), false, ALWAYS_FULL, 7), None);
        // Only the opener's agent counts: Codex being full closes nothing of Claude's.
        let codex_full = |agent: Slot| agent == CODEX;
        assert!(popup_control(Some(&opener), false, &codex_full, 7).is_some());
        // The user's popups never count against it.
        let users = TabControl::default();
        assert!(popup_control(Some(&users), false, ALWAYS_FULL, 7).is_some());
        // A user tab the agent just drove: over the budget its popup stays the user's.
        let driven = TabControl {
            outside_acted: ago(1),
            acted_by: Some(CLAUDE),
            ..TabControl::default()
        };
        assert_eq!(
            popup_control(Some(&driven), false, ALWAYS_FULL, 7),
            Some(TabControl::default())
        );
    }

    #[test]
    fn the_budget_of_six_counts_per_agent() {
        let agents = two_agents();
        let mut tabs: Vec<Tab> = (1..=6).map(|n| owned(n, CLAUDE)).collect();
        tabs.push(tab(7, TabOwner::User));
        let refusal = open_check(&tabs, &agents, Some(CLAUDE)).expect_err("refused");
        assert!(refusal.contains("You already have 6"), "{refusal}");
        assert!(refusal.contains("Reuse"), "{refusal}");
        assert!(refusal.contains("browser_tabs close"), "{refusal}");
        // Claude's six leave Codex its own six.
        assert_eq!(open_check(&tabs, &agents, Some(CODEX)), Ok(()));
        // The app's own agents keep opening tabs as before.
        assert_eq!(open_check(&tabs, &agents, None), Ok(()));
        tabs.remove(0);
        assert_eq!(open_check(&tabs, &agents, Some(CLAUDE)), Ok(()));
    }

    #[test]
    fn the_windows_of_a_scans_worker_have_a_budget_of_their_own() {
        let mut agents = two_agents();
        let windows = |count: u32| -> Vec<Tab> {
            (1..=count)
                .map(|number| {
                    let mut window = owned(number, CLAUDE);
                    window.space = SCAN_SPACE;
                    window
                })
                .collect()
        };
        assert!(open_refusal(Some(CLAUDE), &windows(6), true, &agents).is_some());
        assert_eq!(open_refusal(Some(CODEX), &windows(6), true, &agents), None);
        assert_eq!(open_check(&windows(6), &agents, Some(CLAUDE)), Ok(()));
        // The windows of the workers that ended leave the next one its own.
        assert!(open_refusal(Some(CODEX), &windows(18), true, &agents).is_some());
        agents.entries[CLAUDE as usize].gone = true;
        assert_eq!(open_refusal(Some(CODEX), &windows(18), true, &agents), None);
    }

    #[test]
    fn all_agents_together_stop_at_eighteen_and_gone_tabs_count_until_closed() {
        let mut agents = two_agents();
        let third = agents.add(
            &AgentId::from_wire(Some("pid:33:3")),
            || "agent".into(),
            None,
            NONE_IN_USE,
        );
        let fourth = agents.add(
            &AgentId::from_wire(Some("pid:44:4")),
            || "agent".into(),
            None,
            NONE_IN_USE,
        );
        let mut tabs: Vec<Tab> = Vec::new();
        for (index, slot) in [CLAUDE, CODEX, third].into_iter().enumerate() {
            tabs.extend((1..=6).map(|n| owned(index as u32 * 10 + n, slot)));
        }
        let refusal = open_check(&tabs, &agents, Some(fourth)).expect_err("refused");
        assert!(refusal.contains("together already have 18"), "{refusal}");
        assert!(refusal.contains("agent (gone)"), "{refusal}");
        // Codex ended: its six tabs still count for the cap until someone closes them.
        agents.entries[CODEX as usize].gone = true;
        assert!(open_check(&tabs, &agents, Some(fourth)).is_err());
        tabs.retain(|tab| tab.control.agent != Some(CODEX));
        assert_eq!(open_check(&tabs, &agents, Some(fourth)), Ok(()));
    }

    #[test]
    fn a_gone_agent_opens_no_tab_and_its_pages_open_no_window() {
        let mut agents = two_agents();
        agents.entries[CODEX as usize].gone = true;
        let refusal = open_check(&[], &agents, Some(CODEX)).expect_err("refused");
        assert!(refusal.contains("REVB_AGENT"), "{refusal}");
        assert_eq!(open_check(&[], &agents, Some(CLAUDE)), Ok(()));
        // The popup rule asks the same question, so a gone agent's tab is full.
        let full = |agent: Slot| open_refusal(Some(agent), &[], false, &agents).is_some();
        let opener = TabControl::opened(Some(CODEX));
        assert_eq!(popup_control(Some(&opener), false, &full, 7), None);
        let opener = TabControl::opened(Some(CLAUDE));
        assert!(popup_control(Some(&opener), false, &full, 7).is_some());
    }

    #[test]
    fn an_agent_closes_its_own_tabs_and_gone_ones_never_another_live_agents() {
        let mut agents = two_agents();
        let tabs = [tab(1, TabOwner::User), owned(2, CLAUDE), owned(3, CODEX)];
        assert_eq!(close_check(&tabs, &agents, 2, Some(CLAUDE)), Ok(1));
        let refused = close_check(&tabs, &agents, 3, Some(CLAUDE));
        assert!(
            refused
                .as_ref()
                .is_err_and(|text| text.contains("another agent (codex)")),
            "{refused:?}"
        );
        assert!(
            close_check(&tabs, &agents, 1, Some(CLAUDE))
                .is_err_and(|text| text.contains("user's tab"))
        );
        assert!(
            close_check(&tabs, &agents, 9, Some(CLAUDE)).is_err_and(|text| text.contains("t9"))
        );
        // Once Codex is gone any agent may close its tab.
        agents.entries[CODEX as usize].gone = true;
        assert_eq!(close_check(&tabs, &agents, 3, Some(CLAUDE)), Ok(2));
        // The app's own agents and scan workers close nothing, not even agent tabs.
        for number in [1, 2] {
            assert_eq!(
                close_check(&tabs, &agents, number, None),
                Err(rever_tools_api::tool::CLOSE_IS_FOR_OUTSIDE_AGENTS.to_owned())
            );
        }
        let mut scan = owned(4, CLAUDE);
        scan.space = SCAN_SPACE;
        assert!(close_refusal(&scan, &agents, Some(CLAUDE)).is_some());
    }

    #[test]
    fn an_agent_may_not_drive_another_live_agents_tab_but_may_drive_the_users() {
        let mut agents = two_agents();
        let refused = drive_refusal(&owned(3, CODEX), &agents, CLAUDE).expect("refused");
        assert!(
            refused.contains("t3 belongs to another agent (codex)"),
            "{refused}"
        );
        assert!(refused.contains("browser_tabs open"), "{refused}");
        assert_eq!(drive_refusal(&owned(2, CLAUDE), &agents, CLAUDE), None);
        assert_eq!(
            drive_refusal(&tab(1, TabOwner::User), &agents, CLAUDE),
            None
        );
        agents.entries[CODEX as usize].gone = true;
        assert_eq!(drive_refusal(&owned(3, CODEX), &agents, CLAUDE), None);
    }

    #[test]
    fn a_click_or_typing_by_script_in_another_agents_tab_is_refused_but_a_read_is_not() {
        let agents = two_agents();
        let tabs = [tab(1, TabOwner::User), owned(2, CLAUDE), owned(3, CODEX)];
        let evaluate = |number| {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::EvaluateIn(Some(Target::Number(number)), None, "act()".into(), answer)
        };
        let refusal = |caller, command: &Command, acting| {
            agent_refusal(&tabs, 0, &agents, Some(caller), command, acting)
        };
        // browser_click --tab t3 by Claude: the click is a script in Codex's tab.
        let refused = refusal(CLAUDE, &evaluate(3), true).expect("refused");
        assert!(
            refused.contains("t3 belongs to another agent (codex)"),
            "{refused}"
        );
        // A snapshot of the same tab reads it.
        assert_eq!(refusal(CLAUDE, &evaluate(3), false), None);
        // Codex drives its own tab; Claude drives its own and the user's.
        assert_eq!(refusal(CODEX, &evaluate(3), true), None);
        assert_eq!(refusal(CLAUDE, &evaluate(2), true), None);
        assert_eq!(refusal(CLAUDE, &evaluate(1), true), None);
        // The app's own callers are not held to it.
        assert_eq!(
            agent_refusal(&tabs, 0, &agents, None, &evaluate(3), true),
            None
        );
        // A viewport change reloads the tab in front: Codex's tab when it is in front.
        let (answer, _) = futures::channel::oneshot::channel();
        let viewport = Command::SetViewport(true, answer);
        assert!(agent_refusal(&tabs, 2, &agents, Some(CLAUDE), &viewport, false).is_some());
        assert_eq!(
            agent_refusal(&tabs, 0, &agents, Some(CLAUDE), &viewport, false),
            None
        );
    }

    #[test]
    fn hand_off_wait_approval_armed_files_and_site_clear_act_on_their_tab() {
        use rever_tools_api::handoff::ApprovalDetail;
        let agents = two_agents();
        let tabs = [tab(1, TabOwner::User), owned(2, CLAUDE), owned(3, CODEX)];
        let hand_off = |number| {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::HandOff(number, "Sign in".into(), answer)
        };
        let wait = |number| {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::WaitForUser(number, answer)
        };
        let ask = |number| {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::AskApproval(
                number,
                ApprovalDetail::UploadFile {
                    name: "report.pdf".into(),
                    bytes: 3,
                    folder: "~/Downloads".into(),
                    site: "https://a.test".into(),
                },
                Duration::from_secs(120),
                answer,
            )
        };
        let arm = |number: u32| {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::ArmFiles(
                1,
                vec!["/tmp/a".into()],
                (number, Some("https://a.test".to_owned())),
                answer,
            )
        };
        let clear = || {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::ClearOriginStorage(
                "https://a.test".into(),
                rever_tools_api::tool::OriginStorage::default(),
                answer,
            )
        };
        // Called by a read tool (not acting): these still act, so they are refused.
        let refused = |caller, active, command: &Command| {
            agent_refusal(&tabs, active, &agents, Some(caller), command, false).is_some()
        };
        for command in [hand_off(3), wait(3), ask(3), arm(3)] {
            assert!(refused(CLAUDE, 0, &command), "Claude in Codex's tab");
            assert!(!refused(CODEX, 0, &command), "Codex in its own tab");
        }
        for command in [hand_off(1), wait(2), ask(1), arm(2)] {
            assert!(
                !refused(CLAUDE, 0, &command),
                "the user's tab or Claude's own"
            );
        }
        // No tab of their own: the tab in front decides.
        assert!(refused(CLAUDE, 2, &clear()));
        assert!(!refused(CLAUDE, 0, &clear()));
        // The app's own callers are not held to it.
        assert_eq!(
            agent_refusal(&tabs, 2, &agents, None, &hand_off(3), true),
            None
        );
    }

    #[test]
    fn an_agent_hears_of_and_answers_dialogs_of_its_own_tabs_and_the_users_only() {
        let theirs = TabControl::opened(Some(CODEX));
        let mine = TabControl::opened(Some(CLAUDE));
        let users = TabControl::default();
        assert!(!dialog_for(Some(&theirs), Some(CLAUDE)));
        assert!(dialog_for(Some(&mine), Some(CLAUDE)));
        assert!(dialog_for(Some(&users), Some(CLAUDE)));
        assert!(!dialog_for(None, Some(CLAUDE)));
        assert!(dialog_for(Some(&theirs), None));
    }

    /// Codex's `revb md` tab raised an alert and is closed. Codex, the app's chat agent and
    /// Claude each clicked in the user's tab.
    #[test]
    fn a_dialog_is_told_to_the_agent_it_was_answered_for_and_a_closed_tabs_to_its_own() {
        let logged = |message: &str, control: TabControl, by| LoggedDialog {
            record: DialogRecord {
                ts: 1,
                kind: "confirm".to_owned(),
                message: message.to_owned(),
                url: String::new(),
                answer: None,
                tab: 9,
                user_held: false,
                for_caller: false,
            },
            control: Some(control),
            answered_for: by,
        };
        let (claude, codex, chat) = (outside(CLAUDE), outside(CODEX), Sender::default());
        let log = [
            logged("codex tab", TabControl::opened(Some(CODEX)), Some(codex)),
            logged("codex click", TabControl::default(), Some(codex)),
            logged("chat click", TabControl::default(), Some(chat)),
            logged("claude click", TabControl::default(), Some(claude)),
            logged("the user's", TabControl::default(), None),
        ];
        let heard = |by| -> Vec<(String, bool)> {
            let dialogs = dialogs_for(&log, by).into_iter();
            dialogs.map(|d| (d.message, d.for_caller)).collect()
        };
        let all = |own: &str| -> Vec<(String, bool)> {
            let messages = log.iter().map(|logged| logged.record.message.clone());
            messages
                .map(|text| (text.clone(), text.starts_with(own)))
                .collect()
        };
        assert_eq!(heard(claude), all("claude")[1..]);
        assert_eq!(heard(codex), all("codex"));
        assert_eq!(heard(chat), all("chat"));
    }

    #[test]
    fn the_shared_legacy_agent_is_one_agent_among_the_others() {
        let mut agents = two_agents();
        let legacy = agents.caller(&AgentId::legacy(), NONE_IN_USE);
        let tabs = [tab(1, TabOwner::User), owned(2, legacy), owned(3, CLAUDE)];
        assert_eq!(close_check(&tabs, &agents, 2, Some(legacy)), Ok(1));
        assert!(close_check(&tabs, &agents, 3, Some(legacy)).is_err());
        assert!(
            drive_refusal(&tabs[1], &agents, CLAUDE).is_some_and(|text| text.contains("(shared)"))
        );
    }

    #[test]
    fn the_last_tab_of_a_space_is_never_closed() {
        let mut alone = owned(2, CLAUDE);
        alone.space = SpaceId(5);
        let tabs = [tab(1, TabOwner::User), alone];
        assert!(
            close_check(&tabs, &two_agents(), 2, Some(CLAUDE))
                .is_err_and(|text| text.contains("only tab"))
        );
    }

    #[test]
    fn each_popup_is_reported_once_and_only_to_its_agent() {
        let popup = |number, slot| {
            let mut tab = owned(number, slot);
            tab.control.popup_at = 7;
            tab.control.popup_from = 1;
            tab
        };
        let mut tabs = vec![
            tab(1, TabOwner::User),
            popup(2, CLAUDE),
            popup(3, CODEX),
            owned(4, CLAUDE),
        ];
        let first = take_popup_receipts(&mut tabs, Some(CLAUDE), None, None);
        assert_eq!(
            first,
            [PopupReceipt {
                number: 2,
                url: "https://2.test/".to_owned(),
                opener: 1,
                ..PopupReceipt::default()
            }]
        );
        assert!(take_popup_receipts(&mut tabs, Some(CLAUDE), None, None).is_empty());
        let codex = take_popup_receipts(&mut tabs, Some(CODEX), None, None);
        assert_eq!(
            codex.iter().map(|popup| popup.number).collect::<Vec<_>>(),
            [3]
        );
    }

    /// Two `revb md` of one agent: each closes the windows of its own page only, so the
    /// other one must not be told of them.
    #[test]
    fn a_window_of_an_agents_tab_waits_for_a_call_in_that_tab() {
        let window = |number, opener| {
            let mut tab = owned(number, CLAUDE);
            tab.control.popup_at = 7;
            tab.control.popup_from = opener;
            tab
        };
        // The user's tab is in front. Claude reads a page in t5 and another one in t8.
        let mut tabs = vec![
            tab(1, TabOwner::User),
            owned(5, CLAUDE),
            window(7, 5),
            owned(8, CLAUDE),
        ];
        let told = |tabs: &mut Vec<Tab>, named: Option<Target>| -> Vec<u32> {
            let works_in = Some(number_of(tabs, 0, named));
            let receipts = take_popup_receipts(tabs, Some(CLAUDE), None, works_in);
            receipts.iter().map(|popup| popup.number).collect()
        };
        let named = |number| Some(Target::Number(number));
        assert!(told(&mut tabs, named(8)).is_empty());
        assert!(told(&mut tabs, Some(Target::Index(3))).is_empty());
        // Opening the next page, and a click in the tab in front.
        assert!(told(&mut tabs, None).is_empty());
        assert_eq!(told(&mut tabs, named(5)), [7]);
        assert!(told(&mut tabs, named(5)).is_empty());
        // The call that closes the tab hears of the window it opened last.
        tabs.push(window(9, 5));
        tabs.remove(1);
        assert_eq!(told(&mut tabs, named(5)), [9]);
        // One of a tab that is gone, or of the user's, has no call of its own to wait for.
        tabs.push(window(10, 5));
        tabs.push(window(11, 1));
        assert_eq!(told(&mut tabs, named(8)), [10, 11]);
        // Who works in the window itself hears of it too.
        tabs.push(window(12, 8));
        assert_eq!(told(&mut tabs, named(12)), [12]);
    }

    #[test]
    fn a_scans_window_is_reported_once_it_shows_a_page_of_the_site() {
        let mut window = owned(12, CLAUDE);
        window.control.popup_at = 7;
        window.space = SCAN_SPACE;
        window.url = String::new();
        let mut tabs = vec![tab(1, TabOwner::User), window];
        let site = scope_key("https://shop.test/");
        let mut told = |url: &str| {
            tabs[1].url = url.to_owned();
            take_popup_receipts(&mut tabs, Some(CLAUDE), site.as_deref(), None)
        };
        for early in ["", "about:blank", "https://ads.test/"] {
            assert_eq!(told(early), [], "{early}");
        }
        assert_eq!(
            told("https://shop.test/item/1"),
            [PopupReceipt {
                number: 12,
                url: "https://shop.test/item/1".to_owned(),
                ..PopupReceipt::default()
            }]
        );
        assert_eq!(told("https://shop.test/item/2"), []);
    }

    #[test]
    fn windows_closed_at_once_make_one_receipt_with_their_number() {
        let mut closed = HashMap::from([(CLAUDE, 40), (CODEX, 2)]);
        let receipt = |closed| {
            Some(PopupReceipt {
                closed,
                ..PopupReceipt::default()
            })
        };
        assert_eq!(take_closed_popups(&mut closed, Some(CLAUDE)), receipt(40));
        assert_eq!(take_closed_popups(&mut closed, Some(CLAUDE)), None);
        *closed.entry(CLAUDE).or_default() += 1;
        assert_eq!(take_closed_popups(&mut closed, None), receipt(3));
        assert!(closed.is_empty());
    }

    #[test]
    fn an_outside_caller_opens_only_http_https_and_about_blank() {
        for refused in [
            "JavaScript:alert(1)",
            "file:///etc/passwd",
            "FILE:///etc/passwd",
            "data:text/html,x",
            "blob:https://a.test/1",
            "view-source:https://a.test/",
            "about:config",
        ] {
            let url = Url::parse(refused).unwrap();
            assert_eq!(
                outside_url_refusal(&url, true),
                Err(OUTSIDE_URL_REFUSAL.to_owned()),
                "{refused}"
            );
            // The app's own callers are unchanged.
            assert!(outside_url_refusal(&url, false).is_ok(), "{refused}");
        }
        for allowed in ["https://a.test/", "http://localhost:3000/", "about:blank"] {
            let url = Url::parse(allowed).unwrap();
            assert_eq!(outside_url_refusal(&url, true), Ok(url));
        }
    }

    #[test]
    fn a_named_target_never_falls_onto_another_tab() {
        let mut tabs = vec![tab(1, TabOwner::User), owned(2, CLAUDE), owned(3, CLAUDE)];
        assert_eq!(target_position(&tabs, 0, Some(Target::Number(3))), Some(2));
        tabs.remove(1);
        assert_eq!(target_position(&tabs, 0, Some(Target::Number(3))), Some(1));
        tabs.remove(1);
        // t3 is gone: no tab, not the one in front.
        assert_eq!(target_position(&tabs, 0, Some(Target::Number(3))), None);
        // An index past the end is no tab either.
        assert_eq!(target_position(&tabs, 0, Some(Target::Index(0))), Some(0));
        assert_eq!(target_position(&tabs, 0, Some(Target::Index(1))), None);
        assert_eq!(target_position(&tabs, 0, None), Some(0));
    }

    /// `browser_click` without its page work: a press in the tab its arguments name.
    struct Press;

    impl Tool for Press {
        fn def(&self) -> ToolDef {
            ToolDef::new("browser_click", "Presses.", json!({ "type": "object" }))
        }

        fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
            Box::pin(async move {
                let tab = ctx.browser.for_tab(args["tab"].as_u64().unwrap() as usize);
                let press = Input::MouseDown { x: 1.0, y: 1.0 };
                match tab.unwrap().input(press).await {
                    Ok(()) => ok("clicked"),
                    Err(error) => err(error),
                }
            })
        }
    }

    /// The way of a real scan: the worker's CLI is a process this one started, and the
    /// control server knows it by that alone. The page is the only stand-in.
    #[test]
    fn a_scan_worker_gets_the_window_its_click_opened_and_nobody_else_does() {
        const SITE: &str = "http://localhost:8099/";
        let (commands, mut queue) = futures::channel::mpsc::unbounded();
        let (wake, _wakes) = futures::channel::mpsc::unbounded();
        let browser = crate::bridge::AppBrowser::new(commands, wake, Default::default());
        let mut registry = ToolRegistry::default();
        registry.register(Press);
        let folder = crate::scan::Scratch::new("w");
        let context = ToolContext::new(Arc::default(), Arc::new(browser), folder.path().into());
        let server = rever_control_server::start(Arc::new(registry), Arc::new(context)).unwrap();

        // The worker says it is another agent. Who it is, is not its to say.
        let click = json!({
            "token": server.token,
            "tool": "browser_click",
            "args": { "tab": 2 },
            "agent": "pid:11:1",
        });
        std::fs::write(folder.path().join("call"), format!("{click}\n")).unwrap();
        let cli = folder.path().join("claude");
        let script = "#!/bin/sh\n/usr/bin/nc -U control.sock < call > reply\ncat > /dev/null\n";
        std::fs::write(&cli, script).unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:/usr/bin:/bin", folder.path().display());
        let session = crate::agent::AgentSession::spawn_scan_worker(
            folder.path(),
            None,
            &[("PATH", path)],
            || (),
        )
        .unwrap();
        let worker_pid = session.pid();
        let mut session = Some(session);
        let mut scan = ScanRun::new(SITE, 1, "readonly");
        scan.pump(
            &mut |_: &str| session.take().ok_or_else(|| "one session".to_owned()),
            &[],
        );

        // The user's tab, the Scan tab and the page of the worker.
        let mut tabs = vec![
            tab(1, TabOwner::User),
            tab(2, TabOwner::User),
            tab(3, TabOwner::User),
        ];
        tabs[2].space = SCAN_SPACE;
        let share = rever_tools_browser::explore_share::ExploreShare::default();
        share.start();
        share.add_worker(2, 3);
        let mut agents = two_agents();
        let mut closed = HashMap::new();
        let mut worker = None;
        let until = Instant::now() + Duration::from_secs(20);
        let reply = loop {
            let reply = std::fs::read_to_string(folder.path().join("reply")).unwrap_or_default();
            if reply.ends_with('\n') {
                break reply;
            }
            assert!(Instant::now() < until, "no answer to the click");
            match queue.try_recv() {
                Ok(Command::ByAgent(command, Some(id), true)) => {
                    let Command::Input(Some(Target::Index(at)), _, answer) = *command else {
                        panic!("not a press in the worker's tab");
                    };
                    let from = sender(&id, Some(&scan), &mut agents, &tabs, &mut closed);
                    assert_eq!(from.outside, None);
                    worker = from.worker.map(|slot| (slot, id));
                    mark_action(&mut tabs[at], from, Instant::now());
                    // The page answers the press with a window.
                    let full = |slot| open_refusal(Some(slot), &tabs, true, &agents).is_some();
                    let control = popup_control(Some(&tabs[at].control), true, &full, 7).unwrap();
                    if control.opened_by == TabOwner::Agent {
                        share.add_window(tabs.len(), 4, tabs[at].id.0 as usize);
                    }
                    let mut window = tab(4, TabOwner::User);
                    window.space = SCAN_SPACE;
                    window.url = format!("{SITE}item");
                    window.control = control;
                    tabs.push(window);
                    let _ = answer.send(Ok(()));
                }
                Ok(Command::TakePopups(Some(id), _, answer)) => {
                    let from = sender(&id, Some(&scan), &mut agents, &tabs, &mut closed);
                    let site = scope_key(scan.target());
                    let told = from.slot().map(|slot| {
                        take_popup_receipts(&mut tabs, Some(slot), site.as_deref(), None)
                    });
                    let _ = answer.send(Ok(told.unwrap_or_default()));
                }
                Ok(_) => panic!("a command of nobody"),
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        };
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(
            reply["result"]["content"][1]["text"],
            "[popup] tab t4 opened http://localhost:8099/item",
            "{reply}"
        );
        // The window is a tab of the scan and what is done there counts for the worker.
        let (slot, id) = worker.expect("the caller is no worker of the scan");
        assert_eq!(tabs[3].control.agent, Some(slot));
        assert_eq!(share.owner_of(3), Some(3));
        assert_eq!(agents.label(Some(slot)), "scan worker");

        // An outside agent that names the worker's process is an agent of its own.
        let forged = AgentId::from_wire(id.as_str().strip_prefix(AgentId::OWN));
        assert_eq!(
            rever_control::agent::pid_of(forged.as_str()).map(|(pid, _)| pid),
            Some(worker_pid)
        );
        let outsider = sender(&forged, Some(&scan), &mut agents, &tabs, &mut closed);
        assert_eq!(outsider.worker, None);
        assert_ne!(outsider.outside, Some(slot));
        mark_action(&mut tabs[2], outsider, Instant::now());
        assert_eq!(tabs[2].control.acted_by, Some(slot));
        // The agent of the app's chat runs for no scan, nor does a worker without one.
        let chat = AgentId::own(&format!("pid:{}:1", std::process::id()));
        for (id, scan) in [(&chat, Some(&scan)), (&id, None)] {
            let nobody = sender(id, scan, &mut agents, &tabs, &mut closed);
            assert_eq!(nobody, Sender::default());
        }
        // What the worker sends is the scan's, and what these two send is the user's.
        let whose = [&id, &chat, &forged].map(|id| works_for_scan(Some(id)));
        assert_eq!(whose, [true, false, false]);
        // A worker's action in a tab of the user's leaves the windows of it to the user.
        let worker = Sender {
            outside: None,
            worker: Some(slot),
        };
        mark_action(&mut tabs[0], worker, Instant::now());
        assert_eq!(tabs[0].control, TabControl::default());
    }

    #[test]
    fn an_agents_call_takes_the_dialogs_of_its_own_tab_and_of_no_other() {
        let now = Instant::now();
        let call = |by| AgentCall { at: now, by };
        let (claude, chat) = (outside(CLAUDE), Sender::default());
        // The user works in tab 1. An agent polls its own tab 2 behind it.
        let mut tabs = [tab(1, TabOwner::User), owned(2, CLAUDE)];
        let read = |target| {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::EvaluateIn(target, None, String::new(), answer)
        };
        let own = Some(Target::Number(2));
        mark_call(&mut tabs, 0, &read(own), None, call(claude));
        assert_eq!(call_in(&tabs, TabId(2), now), Some(call(claude)));
        assert_eq!(call_in(&tabs, TabId(1), now), None);
        // What goes with every call works in no page, and a closed tab is no other tab.
        let (list, _) = futures::channel::oneshot::channel();
        let (popups, _) = futures::channel::oneshot::channel();
        let (dialogs, _) = futures::channel::oneshot::channel();
        for command in [
            Command::Tabs(list),
            Command::TakePopups(None, None, popups),
            Command::DialogHistory(20, None, dialogs),
            read(Some(Target::Number(9))),
        ] {
            mark_call(&mut tabs, 0, &command, None, call(claude));
            assert_eq!(call_in(&tabs, TabId(1), now), None);
        }
        // A call that names no tab works in the one in front, and who called is its own.
        mark_call(&mut tabs, 0, &read(None), None, call(chat));
        assert_eq!(call_in(&tabs, TabId(1), now), Some(call(chat)));
        assert_eq!(call_in(&tabs, TabId(2), now), Some(call(claude)));
        // The agent left: the next dialog is the user's.
        assert_eq!(call_in(&tabs, TabId(1), now + ACTING_WINDOW), None);
    }

    /// A wait for the user or a question on their tab must not make it the agent's.
    #[test]
    fn only_a_command_that_makes_a_page_send_makes_the_tab_the_agents() {
        let page = |target| {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::Page(target, answer)
        };
        let script = || {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::EvaluateIn(None, None, String::new(), answer)
        };
        let waits = {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::WaitForUser(3, answer)
        };
        let loads = {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::Reload(answer)
        };
        assert!(!sets_off(&page(None), true) && !sets_off(&waits, true));
        assert!(sets_off(&loads, false));
        assert!(sets_off(&script(), true) && !sets_off(&script(), false));
    }

    #[test]
    fn a_download_is_of_the_agent_that_acted_when_its_request_went_out() {
        let id = |raw| AgentId::from_wire(Some(raw));
        let (claude, codex) = (id("pid:41:1"), id("pid:42:1"));
        let mut actors = Actors::default();
        assert_eq!(actors.at(100), None);
        actors.acts(Some(&claude), 100);
        actors.acts(Some(&claude), 150);
        // The user scrolls, and another agent works on, while the file still comes.
        actors.acts(None, 200);
        actors.acts(Some(&codex), 300);
        let owners = [99, 100, 199, 200, 299, 300].map(|time| actors.at(time));
        let (claude, codex) = (Some(claude), Some(codex));
        assert_eq!(owners, [None, claude.clone(), claude, None, None, codex]);
    }

    #[test]
    fn an_agent_acts_in_the_tab_its_command_works_in() {
        let id = |raw| AgentId::from_wire(Some(raw));
        let (claude, codex) = (id("pid:41:1"), id("pid:42:1"));
        let script = |target| {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::EvaluateIn(target, None, String::new(), answer)
        };
        let press = || {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::Reload(answer)
        };
        let actors = |tabs: &[Tab]| -> Vec<Option<AgentId>> {
            tabs.iter().map(|tab| tab.actors.at(u64::MAX)).collect()
        };
        let mut tabs = [tab(1, TabOwner::User), tab(2, TabOwner::User)];
        let behind = Some(Target::Number(2));
        // A click in a tab behind is a script. Each keeps the tab it works in.
        mark_actor(&mut tabs, 0, &script(behind), true, Some(&claude));
        mark_actor(&mut tabs, 0, &press(), true, Some(&codex));
        assert_eq!(actors(&tabs), [Some(codex.clone()), Some(claude.clone())]);
        // Reading the tab of the other takes nothing from it.
        mark_actor(&mut tabs, 0, &script(behind), false, Some(&codex));
        assert_eq!(actors(&tabs), [Some(codex), Some(claude.clone())]);
        // The app itself loads the page in front.
        mark_actor(&mut tabs, 0, &press(), false, None);
        assert_eq!(actors(&tabs), [None, Some(claude)]);
    }

    #[test]
    fn a_held_request_that_goes_on_counts_for_the_tab_that_sent_it() {
        let now = Instant::now();
        let call = AgentCall {
            at: now,
            by: Sender::default(),
        };
        let goes_on = || {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::Decide("i1".into(), crate::intercept::Decision::Continue, answer)
        };
        // The user looks at tab 1, and the request came from tab 2.
        let mut tabs = [tab(1, TabOwner::User), tab(2, TabOwner::User)];
        mark_call(&mut tabs, 0, &goes_on(), Some(1), call);
        assert_eq!(call_in(&tabs, TabId(2), now), Some(call));
        assert_eq!(call_in(&tabs, TabId(1), now), None);
        // Its tab closed, or no tab sent it.
        tabs[1].agent_call = None;
        for gone in [None, Some(2)] {
            mark_call(&mut tabs, 0, &goes_on(), gone, call);
            assert!(tabs.iter().all(|tab| tab.agent_call.is_none()));
        }
    }

    #[test]
    fn each_agent_keeps_the_answer_it_armed() {
        let now = Instant::now();
        let (claude, codex) = (outside(CLAUDE), outside(CODEX));
        let mut tabs = [tab(1, TabOwner::User), owned(2, CLAUDE), owned(3, CODEX)];
        let mut answers = ArmedAnswers::default();
        let arm = |answers: &mut ArmedAnswers, by, text: &str| {
            answers.arm(ArmedAnswer {
                accept: true,
                text: Some(text.to_owned()),
                by,
                at: now,
                held: Vec::new(),
            });
        };
        let taken = |answers: &mut ArmedAnswers, tabs: &[Tab], tab| {
            answers.take(tabs, TabId(tab), now).and_then(|a| a.text)
        };
        // Codex arms one between Claude's and the dialog of Claude's tab.
        arm(&mut answers, claude, "old");
        arm(&mut answers, claude, "claude");
        arm(&mut answers, codex, "codex");
        assert_eq!(taken(&mut answers, &tabs, 2).as_deref(), Some("claude"));
        assert_eq!(taken(&mut answers, &tabs, 2), None);
        assert_eq!(taken(&mut answers, &tabs, 3).as_deref(), Some("codex"));

        // The user takes Codex's tab, which Claude has read a moment ago.
        arm(&mut answers, claude, "claude");
        arm(&mut answers, codex, "codex");
        tabs[2].agent_call = Some(AgentCall {
            at: now,
            by: claude,
        });
        answers.disarm(&tabs[2]);
        assert_eq!(taken(&mut answers, &tabs, 3), None);
        assert_eq!(taken(&mut answers, &tabs, 2).as_deref(), Some("claude"));

        // And the user's own tab, in which Claude worked.
        arm(&mut answers, claude, "claude");
        arm(&mut answers, codex, "codex");
        tabs[0].agent_call = Some(AgentCall {
            at: now,
            by: claude,
        });
        answers.disarm(&tabs[0]);
        assert_eq!(taken(&mut answers, &tabs, 1), None);
        assert_eq!(taken(&mut answers, &tabs, 2), None);
        assert_eq!(taken(&mut answers, &tabs, 3).as_deref(), Some("codex"));
    }

    /// Claude arms an answer for its tab t2 while the user signs in on its tab t4. The user
    /// gives t4 back, and the page there asks about what the user did.
    #[test]
    fn an_answer_armed_while_the_user_held_a_tab_is_not_for_that_tab() {
        let now = Instant::now();
        let mut tabs = [tab(1, TabOwner::User), owned(2, CLAUDE), owned(4, CLAUDE)];
        for state in [
            ControlState::HandedOff {
                reason: "Sign in".to_owned(),
            },
            ControlState::UserTookOver,
        ] {
            tabs[2].control.state = Some(state);
            let answer = ArmedAnswer {
                accept: true,
                text: None,
                by: outside(CLAUDE),
                at: now,
                held: user_held_tabs(&tabs),
            };
            assert_eq!(answer.held, [TabId(4)]);
            tabs[2].control.state = Some(ControlState::Agent);
            tabs[2].agent_call = None;
            assert!(answer.is_for(&tabs, TabId(2), now));
            assert!(!answer.is_for(&tabs, TabId(4), now));
            // Claude goes on in t4 and clicks what it armed the answer for.
            tabs[2].agent_call = Some(AgentCall {
                at: now,
                by: outside(CLAUDE),
            });
            assert!(answer.is_for(&tabs, TabId(4), now));
        }
    }

    #[test]
    fn an_armed_answer_is_for_the_agent_that_armed_it_and_runs_out() {
        let now = Instant::now();
        let armed = |by| ArmedAnswer {
            accept: true,
            text: None,
            by,
            at: now,
            held: Vec::new(),
        };
        let (claude, codex, chat) = (outside(CLAUDE), outside(CODEX), Sender::default());
        let mut tabs = [tab(1, TabOwner::User), owned(2, CLAUDE), owned(3, CODEX)];
        let called = |tabs: &mut [Tab], tab: usize, by| {
            tabs[tab].agent_call = Some(AgentCall { at: now, by });
        };
        // Its own tab, as long as the answer is fresh. Never a dialog of the user's.
        assert!(armed(claude).is_for(&tabs, TabId(2), now));
        assert!(!armed(claude).is_for(&tabs, TabId(2), now + ARMED_FOR));
        for other in [1, 3, 9] {
            assert!(!armed(claude).is_for(&tabs, TabId(other), now), "{other}");
        }
        // In the user's tab only right after its own call there.
        called(&mut tabs, 0, codex);
        assert!(!armed(claude).is_for(&tabs, TabId(1), now));
        called(&mut tabs, 0, claude);
        assert!(armed(claude).is_for(&tabs, TabId(1), now));
        assert!(!armed(claude).is_for(&tabs, TabId(1), now + ACTING_WINDOW));
        // Reading the tab of another agent gives it no say there.
        called(&mut tabs, 2, claude);
        assert!(!armed(claude).is_for(&tabs, TabId(3), now));
        // The app's own agent has no tab of its own, only what it calls.
        assert!(!armed(chat).is_for(&tabs, TabId(1), now));
        called(&mut tabs, 0, chat);
        assert!(armed(chat).is_for(&tabs, TabId(1), now));
        assert!(!armed(chat).is_for(&tabs, TabId(2), now));
    }

    #[test]
    fn only_a_scan_worker_holds_a_tab() {
        let mut driven = tab(2, TabOwner::User);
        driven.control.acted_by = Some(CLAUDE);
        driven.control.outside_acted = ago(3_600);
        let tabs = [
            tab(1, TabOwner::User),
            driven,
            owned(3, CODEX),
            tab(4, TabOwner::User),
        ];
        // The chat and an outside agent mean the tab in front, as the page tools do.
        assert_eq!(held_tab(&tabs, CLAUDE, None), None);
        assert_eq!(held_tab(&tabs, CODEX, None), None);
        let scan = [TabId(2), TabId(4)];
        assert_eq!(held_tab(&tabs, CLAUDE, Some(&scan)), Some(1));
        // A probe worker has no tab. The pages of its scan are the site it works on.
        assert_eq!(held_tab(&tabs, 7, Some(&scan)), Some(1));
        assert_eq!(held_tab(&tabs, 7, Some(&[])), None);
    }

    #[test]
    fn a_window_whose_page_closed_is_not_the_page_of_a_worker_without_a_tab() {
        let mut window = tab(3, TabOwner::User);
        window.control.popup_from = 2;
        let mut tabs = vec![tab(1, TabOwner::User), window, tab(4, TabOwner::User)];
        let scan = [TabId(2), TabId(3), TabId(4)];
        assert_eq!(held_tab(&tabs, 7, Some(&scan)), Some(2));
        // With nothing else left it is still better than the user's tab in front.
        tabs.pop();
        assert_eq!(held_tab(&tabs, 7, Some(&scan)), Some(1));
    }

    #[test]
    fn a_worker_holds_the_tab_it_drove_last_and_not_the_one_in_front() {
        // The scan's pages are the app's tabs: only who drove them tells them apart.
        let driven = |number, slot, seconds| {
            let mut tab = tab(number, TabOwner::User);
            tab.control.acted_by = Some(slot);
            tab.control.outside_acted = ago(seconds);
            tab
        };
        let mut tabs = vec![
            tab(1, TabOwner::User),
            driven(2, CLAUDE, 60),
            driven(3, CLAUDE, 5),
            driven(4, CODEX, 1),
        ];
        assert_eq!(held_tab(&tabs, CLAUDE, Some(&[])), Some(2));
        assert_eq!(held_tab(&tabs, CODEX, Some(&[])), Some(3));
        assert_eq!(held_tab(&tabs, 7, Some(&[])), None);
        // One it only opened is its own, but the one it drove comes first.
        tabs.push(owned(5, CLAUDE));
        assert_eq!(held_tab(&tabs, CLAUDE, Some(&[])), Some(2));
        tabs.push(owned(6, 7));
        assert_eq!(held_tab(&tabs, 7, Some(&[])), Some(5));
    }

    #[test]
    fn an_agent_tab_and_its_popup_start_in_the_agents_hands() {
        assert_eq!(
            TabControl::opened(Some(CODEX)).state,
            Some(ControlState::Agent)
        );
        assert_eq!(TabControl::opened(None).state, None);
        let opener = TabControl::opened(Some(CODEX));
        let popup = popup_control(Some(&opener), false, NEVER_FULL, 7).unwrap();
        assert_eq!(popup.state, Some(ControlState::Agent));
        let users = popup_control(None, false, NEVER_FULL, 7).unwrap();
        assert_eq!(users.state, None);
    }

    #[test]
    fn a_popup_from_a_tab_the_user_holds_is_never_the_agents_to_drive() {
        let popup_of = |state: ControlState| {
            let opener = TabControl {
                state: Some(state),
                ..TabControl::opened(Some(CODEX))
            };
            popup_control(Some(&opener), false, ALWAYS_FULL, 7).unwrap()
        };
        let held = ControlState::HandedOff {
            reason: "Sign in".into(),
        };
        for state in [held, ControlState::UserTookOver] {
            let popup = popup_of(state);
            assert_eq!(popup.state, Some(ControlState::UserTookOver));
            // Not reported to the agent, and not closed over the budget.
            assert_eq!(popup.popup_at, 0);
        }
        assert_eq!(
            popup_of(ControlState::Stopped).state,
            Some(ControlState::Stopped)
        );
        // A user tab handed off right after the agent clicked in it.
        let driven = TabControl {
            outside_acted: ago(1),
            acted_by: Some(CLAUDE),
            state: Some(ControlState::UserTookOver),
            ..TabControl::default()
        };
        let popup = popup_control(Some(&driven), false, NEVER_FULL, 7).unwrap();
        assert_eq!(popup.state, Some(ControlState::UserTookOver));
        // The user's own tab, handed off long after the agent last acted in it: the
        // popup is the user's and still held.
        let handed = TabControl {
            outside_acted: ago(600),
            state: Some(ControlState::HandedOff {
                reason: "Sign in".into(),
            }),
            ..TabControl::default()
        };
        let popup = popup_control(Some(&handed), false, ALWAYS_FULL, 7).unwrap();
        assert_eq!(popup.state, Some(ControlState::UserTookOver));
        assert_eq!(popup.opened_by, TabOwner::User);
        assert_eq!(popup.popup_at, 0);
    }

    #[test]
    fn an_outside_caller_never_closes_a_tab_the_user_holds() {
        let agents = two_agents();
        let mut held = owned(3, CODEX);
        held.control.state = Some(ControlState::UserTookOver);
        let refusal = close_refusal(&held, &agents, Some(CODEX)).unwrap_or_default();
        assert!(refusal.contains("the user has control"), "{refusal}");
        held.control.state = Some(ControlState::Agent);
        assert_eq!(close_refusal(&held, &agents, Some(CODEX)), None);
    }
}
