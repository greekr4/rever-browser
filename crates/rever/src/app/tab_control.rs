//! Who opened each tab, and what an outside agent may do with a tab because of it.
//! This is the one place for per-tab control state: put more of it in [`TabControl`].
//!
//! Several outside agents can share the app (Claude Code and Codex at once). Each
//! call names its agent (see `rever_control::agent`), every agent tab records its
//! agent, and the rules here keep one agent's work out of another's tabs.

use std::time::{Duration, Instant};

use gpui::{Context, Window};
use rever_tools_api::caller::AgentId;
use rever_tools_api::handoff::{ControlState, user_control_refusal};
use rever_tools_api::tool::{
    OUTSIDE_URL_REFUSAL, PopupReceipt, TabAgent, TabOwner, other_agent_tab_refusal,
};
use rever_ui_state::spaces as space_rules;
use url::Url;

use super::space::SCAN_SPACE;
use super::{Browser, Tab, TabKind};
use crate::bridge::{Command, Target};
use crate::engine::TabId;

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
    /// When an outside caller last acted in this tab (navigate, back, forward, reload,
    /// click, type). Reads such as a snapshot or a screenshot do not count.
    pub outside_acted: Option<Instant>,
    /// The outside agent that acted then.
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

/// One outside agent the app has seen.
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

/// The outside agents the app has seen since it started. A tab names its agent by
/// its place here.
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

    /// The process of the agent in `slot`, when its id names one.
    pub(crate) fn pid(&self, slot: Slot) -> Option<u32> {
        let (pid, _) = self.get(Some(slot))?.process?;
        Some(pid)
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
/// outside agent acted in it. Any other popup is the user's, as is every window of a
/// scan. `full` says whether an agent has the most tabs allowed. `None`: an agent tab
/// opened it while its agent is full, so it is closed at once. A user tab's popup
/// over the budget stays the user's: it may be the user's own sign-in window.
pub(crate) fn popup_control(
    opener: Option<&TabControl>,
    scan: bool,
    full: &dyn Fn(Slot) -> bool,
    now_ms: u64,
) -> Option<TabControl> {
    let opener = opener.filter(|_| !scan);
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
            return Some((opener.agent, true));
        }
        opener
            .outside_acted
            .is_some_and(|at| at.elapsed() < ACTING_WINDOW)
            .then_some((opener.acted_by, false))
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
        // Armed files go to one tab's picker; with no tab, to the tab in front.
        Command::ArmFiles(_, target, _) => (
            Some(target.as_ref().map(|(number, _)| Target::Number(*number))),
            true,
        ),
        // The owner is asked on the tab in front before a site is cleared.
        Command::ClearOriginStorage(..) => (Some(None), true),
        // Tab lists, opening, selecting and closing (each with its own rules), and
        // the profile-wide state no single tab holds.
        Command::Viewport(_)
        | Command::AddInitScript(..)
        | Command::RemoveInitScript(..)
        | Command::Decide(..)
        | Command::DropKeptPages(_)
        | Command::WriteClipboard(..)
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
        | Command::ByAgent(..) => (None, false),
    }
}

/// Why a page command that names no tab cannot run: the tab in front is drawn by the app
/// (the view of a running scan) and has no page.
pub(crate) fn no_page_refusal(front: TabKind, command: &Command) -> Option<String> {
    let front_page = matches!(
        command,
        Command::Navigate(None, ..)
            | Command::Back(None, _)
            | Command::Forward(None, _)
            | Command::Input(None, ..)
            | Command::EvaluateIn(None, ..)
            | Command::FrameOf(None, ..)
            | Command::Screenshot(None, ..)
    );
    (front_page && front != TabKind::Web).then(|| {
        "The tab in front is not a web page. Pass \"tab\" with the number of a page tab \
         (browser_tabs lists them) or open one with browser_tabs."
            .to_owned()
    })
}

/// The slots of the agent tabs, those of gone agents too.
fn agent_tabs(tabs: &[Tab]) -> impl Iterator<Item = Option<Slot>> + '_ {
    tabs.iter()
        .filter(|tab| tab.control.opened_by == TabOwner::Agent)
        .map(|tab| tab.control.agent)
}

/// Why the outside agent in `caller` may not open one more tab: it is gone, it has
/// [`AGENT_TAB_BUDGET`] of its own, or all agents together have
/// [`ALL_AGENTS_TAB_CAP`]. Tabs of gone agents count for the cap until closed, and a
/// gone agent's page opens no more windows.
pub(crate) fn open_refusal(caller: Option<Slot>, tabs: &[Tab], agents: &Agents) -> Option<String> {
    let caller = caller?;
    if agents.gone(Some(caller)) {
        return Some(
            "Rever sees that your agent session has ended, so it opens no tab for it. \
             If you call revb through a runner such as make or uv, set REVB_AGENT to one \
             name for your session."
                .to_owned(),
        );
    }
    let own = agent_tabs(tabs)
        .filter(|agent| *agent == Some(caller))
        .count();
    if own >= AGENT_TAB_BUDGET {
        return Some(format!(
            "You already have {own} tabs open. That is the most one agent may have. \
             Reuse one of your tabs by its id, or close one with browser_tabs close. \
             Then try again."
        ));
    }
    let all = agent_tabs(tabs).count();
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
    open_refusal(caller, tabs, agents).map_or(Ok(()), Err)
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
/// of its own tabs or the user's, not another agent's. The app's own callers (`None`)
/// and a closed tab's dialog are for everyone.
pub(crate) fn dialog_for(control: Option<&TabControl>, slot: Option<Slot>) -> bool {
    slot.is_none()
        || control
            .is_none_or(|control| control.opened_by != TabOwner::Agent || control.agent == slot)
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
        .or_else(|| tabs.iter().position(|tab| scan_tabs.contains(&tab.id)))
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
        if self.tabs.iter().any(|tab| tab.id.0 == number) {
            return Err("Could not close that tab. It stays open.".to_owned());
        }
        Ok(())
    }

    /// The popups of `agent`'s actions no result reported yet, each handed out once.
    /// `None` takes every agent's.
    pub(super) fn take_popups(&mut self, agent: Option<&AgentId>) -> Vec<PopupReceipt> {
        let slot = agent.map(|agent| self.agent_slot(agent));
        let mut receipts = take_popup_receipts(&mut self.tabs, slot);
        let before = self.agent_popups_closed.len();
        self.agent_popups_closed
            .retain(|owner| slot.is_some() && *owner != slot);
        let closed = before - self.agent_popups_closed.len();
        receipts.extend((0..closed).map(|_| PopupReceipt {
            closed: true,
            ..PopupReceipt::default()
        }));
        receipts
    }

    /// The slot of the calling outside agent ([`Agents::caller`]). A slot is in use
    /// while a tab, a recent action or an unreported closed popup still names it.
    pub(super) fn agent_slot(&mut self, id: &AgentId) -> Slot {
        let (tabs, closed) = (&self.tabs, &self.agent_popups_closed);
        let in_use = |slot: Slot| {
            closed.contains(&Some(slot))
                || tabs.iter().any(|tab| {
                    tab.control.agent == Some(slot) || tab.control.acted_by == Some(slot)
                })
        };
        self.agents.caller(id, &in_use)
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
/// out, marked as reported now.
fn take_popup_receipts(tabs: &mut [Tab], agent: Option<Slot>) -> Vec<PopupReceipt> {
    tabs.iter_mut()
        .filter(|tab| tab.control.popup_at != 0 && !tab.control.reported)
        .filter(|tab| agent.is_none() || tab.control.agent == agent)
        .map(|tab| {
            tab.control.reported = true;
            PopupReceipt {
                number: tab.id.0,
                url: tab.url.clone(),
                closed: false,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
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
        // A scan's window is the scan's, whoever acted.
        assert_eq!(
            popup_control(Some(&opened), true, NEVER_FULL, 7),
            Some(TabControl::default())
        );
        let popup = popup_control(Some(&opened), false, NEVER_FULL, 7).unwrap();
        assert_eq!((popup.popup_at, popup.reported), (7, false));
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
        let full = |agent: Slot| open_refusal(Some(agent), &[], &agents).is_some();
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
        let arm = |target: Option<u32>| {
            let (answer, _) = futures::channel::oneshot::channel();
            Command::ArmFiles(
                vec!["/tmp/a".into()],
                target.map(|number| (number, "https://a.test".to_owned())),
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
        for command in [hand_off(3), wait(3), ask(3), arm(Some(3))] {
            assert!(refused(CLAUDE, 0, &command), "Claude in Codex's tab");
            assert!(!refused(CODEX, 0, &command), "Codex in its own tab");
        }
        for command in [hand_off(1), wait(2), ask(1), arm(Some(2))] {
            assert!(
                !refused(CLAUDE, 0, &command),
                "the user's tab or Claude's own"
            );
        }
        // No tab of their own: the tab in front decides.
        assert!(refused(CLAUDE, 2, &arm(None)));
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
        assert!(dialog_for(None, Some(CLAUDE)));
        assert!(dialog_for(Some(&theirs), None));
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
            tab
        };
        let mut tabs = vec![
            tab(1, TabOwner::User),
            popup(2, CLAUDE),
            popup(3, CODEX),
            owned(4, CLAUDE),
        ];
        let first = take_popup_receipts(&mut tabs, Some(CLAUDE));
        assert_eq!(
            first,
            [PopupReceipt {
                number: 2,
                url: "https://2.test/".to_owned(),
                closed: false
            }]
        );
        assert!(take_popup_receipts(&mut tabs, Some(CLAUDE)).is_empty());
        let codex = take_popup_receipts(&mut tabs, Some(CODEX));
        assert_eq!(
            codex.iter().map(|popup| popup.number).collect::<Vec<_>>(),
            [3]
        );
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
