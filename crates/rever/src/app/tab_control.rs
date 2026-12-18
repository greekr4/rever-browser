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
use rever_tools_api::tool::{OUTSIDE_URL_REFUSAL, PopupReceipt, TabAgent, TabOwner};
use rever_ui_state::spaces as space_rules;
use url::Url;

use super::space::SCAN_SPACE;
use super::{Browser, Tab, TabKind};
use crate::bridge::{Command, Target};

/// How many tabs one outside agent may have open at a time. Each costs about 77MB.
pub(crate) const AGENT_TAB_BUDGET: usize = 6;

/// How many tabs all outside agents together may have open: three agents' worth.
pub(crate) const ALL_AGENTS_TAB_CAP: usize = 18;

/// How many agents the app tells apart in one run.
// shortcut: any local process can send any id, so the list is capped and later ids
// share the legacy agent's slot; forget gone agents if 64 ever gets in the way.
const MOST_AGENTS: usize = 64;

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
    /// Its process ended. Never set for an agent whose id names no process.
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
    /// process name, and every agent's process checked again.
    pub(crate) fn caller(&mut self, id: &AgentId) -> Slot {
        self.refresh();
        let process = rever_control::agent::pid_of(id.as_str());
        self.add(
            id,
            || rever_control::agent::label_base(id.as_str()),
            process,
        )
    }

    /// The slot of `id`, added with a label made from `base` when it is new: `claude`,
    /// then `claude 2` for a second agent of the same name.
    pub(crate) fn add(
        &mut self,
        id: &AgentId,
        base: impl FnOnce() -> String,
        process: Option<(u32, u64)>,
    ) -> Slot {
        if let Some(slot) = self.find(id) {
            return slot;
        }
        if self.entries.len() >= MOST_AGENTS {
            let legacy = AgentId::legacy();
            return match self.find(&legacy) {
                Some(slot) => slot,
                None => self.push(legacy, "shared".to_owned(), None),
            };
        }
        self.push(id.clone(), base(), process)
    }

    fn find(&self, id: &AgentId) -> Option<Slot> {
        let slot = self.entries.iter().position(|agent| agent.id == *id)?;
        Some(slot as Slot)
    }

    fn push(&mut self, id: AgentId, base: String, process: Option<(u32, u64)>) -> Slot {
        let same = self
            .entries
            .iter()
            .filter(|agent| agent.base == base)
            .count();
        let label = match same {
            0 => base.clone(),
            _ => format!("{base} {}", same + 1),
        };
        self.entries.push(Agent {
            id,
            base,
            label,
            process,
            gone: false,
        });
        (self.entries.len() - 1) as Slot
    }

    /// Mark the agents whose process ended. An ended process never comes back: a
    /// new one with the same pid has another start time.
    pub(crate) fn refresh(&mut self) {
        for agent in self.entries.iter_mut().filter(|agent| !agent.gone) {
            if let Some((pid, started)) = agent.process {
                agent.gone = !rever_control::agent::running(pid, started);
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

    /// The owner of an agent tab, as `browser_tabs` shows it.
    pub(crate) fn tag(&self, control: &TabControl) -> Option<TabAgent> {
        if control.opened_by != TabOwner::Agent {
            return None;
        }
        let agent = self.get(control.agent)?;
        Some(TabAgent {
            id: agent.id.clone(),
            label: agent.label.clone(),
            gone: agent.gone,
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
    // The user holds the opener (or stopped it): the window is the user's doing (a
    // sign-in window), so the agent may not drive it, hears nothing of it, and it is
    // never closed over the budget.
    let held = opener
        .and_then(|opener| opener.state.as_ref())
        .filter(|state| state.user_has_it());
    if let Some(state) = held {
        return Some(TabControl {
            opened_by: TabOwner::Agent,
            agent,
            state: Some(match state {
                ControlState::Stopped => ControlState::Stopped,
                _ => ControlState::UserTookOver,
            }),
            ..TabControl::default()
        });
    }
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
    match command {
        Command::Navigate(target, ..) => (Some(*target), true),
        Command::Evaluate(target, ..)
        | Command::EvaluateIn(target, ..)
        | Command::Screenshot(target, ..) => (Some(*target), false),
        Command::Back(_) | Command::Forward(_) | Command::Reload(_) | Command::Input(..) => {
            (Some(None), true)
        }
        _ => (None, false),
    }
}

/// The slots of the agent tabs whose agent still runs: the tabs that count for a
/// budget.
fn live_agent_tabs<'a>(
    tabs: &'a [Tab],
    agents: &'a Agents,
) -> impl Iterator<Item = Option<Slot>> + 'a {
    tabs.iter()
        .filter(|tab| tab.control.opened_by == TabOwner::Agent)
        .map(|tab| tab.control.agent)
        .filter(move |agent| !agents.gone(*agent))
}

/// Why the outside agent in `caller` may not open one more tab: it has
/// [`AGENT_TAB_BUDGET`] of its own, or all agents together have
/// [`ALL_AGENTS_TAB_CAP`]. Tabs of gone agents count for neither.
pub(crate) fn open_refusal(caller: Option<Slot>, tabs: &[Tab], agents: &Agents) -> Option<String> {
    let caller = caller?;
    let own = live_agent_tabs(tabs, agents)
        .filter(|agent| *agent == Some(caller))
        .count();
    if own >= AGENT_TAB_BUDGET {
        return Some(format!(
            "You already have {own} tabs open. That is the most one agent may have. \
             Reuse one of your tabs by its id, or close one with browser_tabs close. \
             Then try again."
        ));
    }
    let all = live_agent_tabs(tabs, agents).count();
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
    other_agent(tab, agents, caller).map(|label| {
        format!(
            "Tab t{} belongs to another agent ({label}) that is still working in it. \
             Two agents in one tab undo each other's work. Use your own tabs: open one \
             with browser_tabs open.",
            tab.id.0
        )
    })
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

/// Where the tab a command names is in `tabs` now. An index out of range is the
/// active tab, as before; a number whose tab closed is none, so a command that named
/// it fails instead of landing on another tab.
pub(crate) fn target_position(
    tabs: &[Tab],
    active: usize,
    target: Option<Target>,
) -> Option<usize> {
    match target {
        None => Some(active),
        Some(Target::Index(index)) => Some(if index < tabs.len() { index } else { active }),
        Some(Target::Number(number)) => tabs.iter().position(|tab| tab.id.0 == number),
    }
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
        let slot = agent.map(|agent| self.agents.caller(agent));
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

    /// Why the outside agent in `caller` may not run `command`: it would drive or
    /// select another agent's tab.
    pub(super) fn agent_refusal(&self, caller: Option<Slot>, command: &Command) -> Option<String> {
        let caller = caller?;
        let index = match command {
            Command::SelectTab(index, _) => Some(*index).filter(|index| *index < self.tabs.len()),
            _ => match command_reach(command) {
                (Some(target), true) => self.target_index(target),
                _ => None,
            },
        }?;
        drive_refusal(&self.tabs[index], &self.agents, caller)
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
    use crate::engine::TabId;

    /// Claude in slot 0 and Codex in slot 1: two agents that share the app.
    const CLAUDE: Slot = 0;
    const CODEX: Slot = 1;

    fn two_agents() -> Agents {
        let mut agents = Agents::default();
        for (raw, name) in [("pid:11:1", "claude"), ("pid:22:2", "codex")] {
            agents.add(&AgentId::from_wire(Some(raw)), || name.to_owned(), None);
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
        );
        assert_eq!(agents.label(Some(second)), "claude 2");
        assert_eq!(agents.label(Some(CODEX)), "codex");
        // The same id is the same agent, whatever label it would get now.
        let again = agents.add(
            &AgentId::from_wire(Some("pid:22:2")),
            || "other".into(),
            None,
        );
        assert_eq!(again, CODEX);
        // Callers that send no id share one agent.
        let legacy = agents.caller(&AgentId::legacy());
        assert_eq!(agents.label(Some(legacy)), "shared");
        assert_eq!(agents.caller(&AgentId::legacy()), legacy);
    }

    #[test]
    fn past_the_most_agents_a_new_id_shares_the_legacy_slot() {
        let mut agents = Agents::default();
        for n in 0..MOST_AGENTS {
            agents.add(
                &AgentId::from_wire(Some(&format!("env:{n}"))),
                || "agent".into(),
                None,
            );
        }
        let late = agents.add(
            &AgentId::from_wire(Some("env:late")),
            || "agent".into(),
            None,
        );
        assert_eq!(agents.label(Some(late)), "shared");
        let later = agents.add(
            &AgentId::from_wire(Some("env:later")),
            || "agent".into(),
            None,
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
        let tag = agents.tag(&owned(3, CODEX).control).unwrap();
        assert_eq!((tag.label.as_str(), tag.gone), ("codex", true));
        assert_eq!(agents.tag(&tab(1, TabOwner::User).control), None);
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
            rever_tools_api::tool::Input::Key { key: "a".into() },
            answer,
        );
        assert_eq!(command_reach(&input), (Some(None), true));
        let (answer, _) = futures::channel::oneshot::channel();
        let target = Some(Target::Number(3));
        let navigate = Command::Navigate(target, "https://a.test/".into(), answer);
        assert_eq!(command_reach(&navigate), (Some(target), true));
        // A snapshot or an extract is a script of the tool: it reads.
        let (answer, _) = futures::channel::oneshot::channel();
        let read = Command::Evaluate(target, "document.title".into(), answer);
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
    fn all_agents_together_stop_at_eighteen_and_gone_tabs_count_for_none() {
        let mut agents = two_agents();
        let third = agents.add(
            &AgentId::from_wire(Some("pid:33:3")),
            || "agent".into(),
            None,
        );
        let fourth = agents.add(
            &AgentId::from_wire(Some("pid:44:4")),
            || "agent".into(),
            None,
        );
        let mut tabs: Vec<Tab> = Vec::new();
        for (index, slot) in [CLAUDE, CODEX, third].into_iter().enumerate() {
            tabs.extend((1..=6).map(|n| owned(index as u32 * 10 + n, slot)));
        }
        let refusal = open_check(&tabs, &agents, Some(fourth)).expect_err("refused");
        assert!(refusal.contains("together already have 18"), "{refusal}");
        assert!(refusal.contains("agent (gone)"), "{refusal}");
        // Codex ended: its six tabs stay open but count for nobody.
        agents.entries[CODEX as usize].gone = true;
        assert_eq!(open_check(&tabs, &agents, Some(fourth)), Ok(()));
        tabs.extend((1..=6).map(|n| owned(100 + n, CODEX)));
        agents.entries[CODEX as usize].gone = false;
        assert!(open_check(&tabs, &agents, Some(CODEX)).is_err());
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
    fn the_shared_legacy_agent_is_one_agent_among_the_others() {
        let mut agents = two_agents();
        let legacy = agents.caller(&AgentId::legacy());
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
    fn a_numbered_target_never_falls_onto_another_tab() {
        let mut tabs = vec![tab(1, TabOwner::User), owned(2, CLAUDE), owned(3, CLAUDE)];
        assert_eq!(target_position(&tabs, 0, Some(Target::Number(3))), Some(2));
        tabs.remove(1);
        assert_eq!(target_position(&tabs, 0, Some(Target::Number(3))), Some(1));
        tabs.remove(1);
        // t3 is gone: no tab, not the one in front.
        assert_eq!(target_position(&tabs, 0, Some(Target::Number(3))), None);
        // Indexes keep their old meaning.
        assert_eq!(target_position(&tabs, 0, Some(Target::Index(5))), Some(0));
        assert_eq!(target_position(&tabs, 0, None), Some(0));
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
