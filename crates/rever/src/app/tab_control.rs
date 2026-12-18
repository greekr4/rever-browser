//! Who opened each tab, and what an outside agent may do with a tab because of it.
//! This is the one place for per-tab control state: put more of it in [`TabControl`].

use std::time::Duration;

use gpui::{Context, Window};
use rever_tools_api::handoff::{ControlState, user_control_refusal};
use rever_tools_api::tool::TabOwner;

use super::space::SCAN_SPACE;
use super::{Browser, Tab, TabKind};

/// How many tabs outside agents may have open in one app at a time. Each costs
/// about 77MB.
pub(crate) const AGENT_TAB_BUDGET: usize = 6;

/// A popup that opens this soon after an outside agent's command came from its action.
// shortcut: the same "a tool ran in the last 3 seconds" guess as answer_control; track
// each call from start to end if a user's popup gets counted as the agent's.
pub(crate) const ACTING_WINDOW: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TabControl {
    pub opened_by: TabOwner,
    /// Epoch milliseconds when an outside agent's action opened this tab as a popup;
    /// 0 for any other tab.
    pub popup_at: u64,
    /// Who holds the tab while an agent works in it: the agent, or the user it was
    /// handed to. `None` for the user's own tab until an agent hands it off. Only the
    /// user's buttons on the pill give a held tab back (see `handoff`).
    pub state: Option<ControlState>,
}

impl TabControl {
    /// A tab a command opened: an outside agent's is the agent's. The app's own
    /// agents and menus open the user's tabs, as before.
    pub(crate) fn opened(external: bool) -> Self {
        Self {
            opened_by: if external {
                TabOwner::Agent
            } else {
                TabOwner::User
            },
            popup_at: 0,
            state: external.then_some(ControlState::Agent),
        }
    }

    /// A window a page opened: the agent's when an outside agent was acting.
    pub(crate) fn popup(external_acting: bool, now_ms: u64) -> Self {
        if external_acting {
            Self {
                opened_by: TabOwner::Agent,
                popup_at: now_ms,
                state: Some(ControlState::Agent),
            }
        } else {
            Self::default()
        }
    }
}

/// Why an outside agent may not open one more tab: it already has `open` of its own.
pub(crate) fn open_refusal(external: bool, open: usize) -> Option<String> {
    (external && open >= AGENT_TAB_BUDGET).then(|| {
        format!(
            "Agents already have {open} tabs open. That is the most allowed. \
             Reuse one of your tabs by its id, or close one with browser_tabs close. \
             Then try again."
        )
    })
}

/// Why a caller may not close `tab`. An outside caller closes only agent tabs; the
/// app's own agents may close any page tab.
pub(crate) fn close_refusal(tab: &Tab, external: bool) -> Option<String> {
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
        && external
    {
        return Some(user_control_refusal(tab.id.0, state));
    }
    tab.control
        .opened_by
        .close_refusal(external)
        .map(str::to_owned)
}

impl Browser {
    /// Close the tab with this number for a tool, if the caller may close it.
    pub(super) fn close_numbered_tab(
        &mut self,
        number: u32,
        external: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        let index = self
            .tabs
            .iter()
            .position(|tab| tab.id.0 == number)
            .ok_or_else(|| format!("no open tab t{number}"))?;
        if let Some(refusal) = close_refusal(&self.tabs[index], external) {
            return Err(refusal);
        }
        self.close_tab(index, window, cx);
        if self.tabs.iter().any(|tab| tab.id.0 == number) {
            return Err("Could not close that tab. The last tab stays open.".to_owned());
        }
        Ok(())
    }
}

/// How many agent tabs are open now.
pub(crate) fn agent_tabs(tabs: &[Tab]) -> usize {
    tabs.iter()
        .filter(|tab| tab.control.opened_by == TabOwner::Agent)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::space::SpaceId;
    use crate::engine::TabId;

    fn tab(owner: TabOwner) -> Tab {
        let mut tab = Tab::new(TabId(1), SpaceId(0), "https://a.test/".into(), "".into());
        tab.control.opened_by = owner;
        tab
    }

    #[test]
    fn only_an_outside_agent_tab_is_the_agents() {
        assert_eq!(TabControl::opened(true).opened_by, TabOwner::Agent);
        assert_eq!(TabControl::opened(false).opened_by, TabOwner::User);
        assert_eq!(
            TabControl::popup(true, 5),
            TabControl {
                opened_by: TabOwner::Agent,
                popup_at: 5,
                state: Some(ControlState::Agent),
            }
        );
        assert_eq!(TabControl::opened(true).state, Some(ControlState::Agent));
        assert_eq!(TabControl::opened(false).state, None);
        assert_eq!(TabControl::popup(false, 5), TabControl::default());
    }

    #[test]
    fn budget_refuses_the_seventh_agent_tab_and_says_what_to_do() {
        assert_eq!(open_refusal(true, AGENT_TAB_BUDGET - 1), None);
        let refusal = open_refusal(true, AGENT_TAB_BUDGET).expect("refused");
        assert!(refusal.contains("Reuse"), "{refusal}");
        assert!(refusal.contains("browser_tabs close"), "{refusal}");
        // The app's own agents keep opening tabs as before.
        assert_eq!(open_refusal(false, 40), None);
    }

    #[test]
    fn an_outside_caller_never_closes_a_user_tab() {
        assert!(close_refusal(&tab(TabOwner::User), true).is_some());
        assert_eq!(close_refusal(&tab(TabOwner::Agent), true), None);
        assert_eq!(close_refusal(&tab(TabOwner::User), false), None);
        let mut scan = tab(TabOwner::Agent);
        scan.space = SCAN_SPACE;
        assert!(close_refusal(&scan, false).is_some());
    }

    #[test]
    fn an_outside_caller_never_closes_a_tab_the_user_holds() {
        let mut held = tab(TabOwner::Agent);
        held.control.state = Some(ControlState::UserTookOver);
        let refusal = close_refusal(&held, true).unwrap_or_default();
        assert!(refusal.contains("the user has control"), "{refusal}");
        // The app's own agent and the agent's own tab otherwise close as before.
        assert_eq!(close_refusal(&held, false), None);
        held.control.state = Some(ControlState::Agent);
        assert_eq!(close_refusal(&held, true), None);
    }

    #[test]
    fn agent_tabs_counts_only_agent_tabs() {
        let tabs = [
            tab(TabOwner::User),
            tab(TabOwner::Agent),
            tab(TabOwner::Agent),
        ];
        assert_eq!(agent_tabs(&tabs), 2);
    }
}
