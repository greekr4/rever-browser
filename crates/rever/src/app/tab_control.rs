//! Who opened each tab, and what an outside agent may do with a tab because of it.
//! This is the one place for per-tab control state: put more of it in [`TabControl`].

use std::time::{Duration, Instant};

use gpui::{Context, Window};
use rever_tools_api::handoff::{ControlState, user_control_refusal};
use rever_tools_api::tool::{OUTSIDE_URL_REFUSAL, PopupReceipt, TabOwner};
use rever_ui_state::spaces as space_rules;
use url::Url;

use super::space::SCAN_SPACE;
use super::{Browser, Tab, TabKind};
use crate::bridge::{Command, Target};

/// How many tabs outside agents may have open in one app at a time. Each costs
/// about 77MB.
pub(crate) const AGENT_TAB_BUDGET: usize = 6;

/// A popup a tab opens this soon after an outside caller acted in that tab came from
/// that action.
// shortcut: a guess by time, kept to the one tab the caller acted in; track each call
// from start to end if a user's popup from that same tab gets counted as the agent's.
pub(crate) const ACTING_WINDOW: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TabControl {
    pub opened_by: TabOwner,
    /// Epoch milliseconds when an outside agent's action opened this tab as a popup;
    /// 0 for any other tab.
    pub popup_at: u64,
    /// When an outside caller last acted in this tab (navigate, back, forward, reload,
    /// click, type). Reads such as a snapshot or a screenshot do not count.
    pub outside_acted: Option<Instant>,
    /// The popup note for this tab went out in a result already.
    pub reported: bool,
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
            state: external.then_some(ControlState::Agent),
            ..Self::default()
        }
    }
}

/// Who a window a page opened belongs to, from the tab that opened it: an agent tab's
/// popup is the agent's whenever it opens, and so is one a tab opens just after an
/// outside caller acted in it. Any other popup is the user's, as is every window of a
/// scan. `None`: an agent tab opened it while agents already have `agent_tabs` of the
/// most allowed, so it is closed at once. A user tab's popup over the budget stays the
/// user's: it may be the user's own sign-in window.
pub(crate) fn popup_control(
    opener: Option<&TabControl>,
    scan: bool,
    agent_tabs: usize,
    now_ms: u64,
) -> Option<TabControl> {
    let opener = opener.filter(|_| !scan);
    let owned = opener.is_some_and(|opener| opener.opened_by == TabOwner::Agent);
    let driven = opener.is_some_and(|opener| {
        opener
            .outside_acted
            .is_some_and(|at| at.elapsed() < ACTING_WINDOW)
    });
    // The user holds the opener (or stopped it): the window is the user's doing (a
    // sign-in window), so the agent may not drive it, hears nothing of it, and it is
    // never closed over the budget. It belongs to whoever the opener belongs to.
    let held = opener.and_then(|opener| {
        let state = opener.state.as_ref().filter(|state| state.user_has_it())?;
        Some((opener.opened_by, state))
    });
    if let Some((opened_by, state)) = held {
        return Some(TabControl {
            opened_by,
            state: Some(match state {
                ControlState::Stopped => ControlState::Stopped,
                _ => ControlState::UserTookOver,
            }),
            ..TabControl::default()
        });
    }
    let full = agent_tabs >= AGENT_TAB_BUDGET;
    if owned && full {
        return None;
    }
    if !(owned || driven) || full {
        return Some(TabControl::default());
    }
    Some(TabControl {
        opened_by: TabOwner::Agent,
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

/// Whether a caller may open one more tab now, `tabs` being the open ones.
pub(crate) fn open_check(tabs: &[Tab], external: bool) -> Result<(), String> {
    open_refusal(external, agent_tabs(tabs)).map_or(Ok(()), Err)
}

/// Why a caller may not close `tab`. Only outside callers close tabs through tools,
/// and only agent tabs.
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

/// Where the tab with this number is in `tabs`, if the caller may close it. The last
/// tab of a space stays: closing it would take the user's space away.
pub(crate) fn close_check(tabs: &[Tab], number: u32, external: bool) -> Result<usize, String> {
    let index = tabs
        .iter()
        .position(|tab| tab.id.0 == number)
        .ok_or_else(|| format!("no open tab t{number}"))?;
    if let Some(refusal) = close_refusal(&tabs[index], external) {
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
        external: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        let index = close_check(&self.tabs, number, external)?;
        self.close_tab(index, window, cx);
        if self.tabs.iter().any(|tab| tab.id.0 == number) {
            return Err("Could not close that tab. It stays open.".to_owned());
        }
        Ok(())
    }

    /// The popups of agents' actions no result reported yet, each handed out once.
    pub(super) fn take_popups(&mut self) -> Vec<PopupReceipt> {
        let mut receipts = take_popup_receipts(&mut self.tabs);
        let closed = std::mem::take(&mut self.agent_popups_closed);
        receipts.extend((0..closed).map(|_| PopupReceipt {
            closed: true,
            ..PopupReceipt::default()
        }));
        receipts
    }
}

/// The popup tabs among `tabs` whose note has not gone out, marked as reported now.
fn take_popup_receipts(tabs: &mut [Tab]) -> Vec<PopupReceipt> {
    tabs.iter_mut()
        .filter(|tab| tab.control.popup_at != 0 && !tab.control.reported)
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

    fn tab(number: u32, owner: TabOwner) -> Tab {
        let url = format!("https://{number}.test/");
        let mut tab = Tab::new(TabId(number), SpaceId(0), url, "".into());
        tab.control.opened_by = owner;
        tab
    }

    fn ago(seconds: u64) -> Option<Instant> {
        Instant::now().checked_sub(Duration::from_secs(seconds))
    }

    #[test]
    fn only_an_outside_agent_tab_is_the_agents() {
        assert_eq!(TabControl::opened(true).opened_by, TabOwner::Agent);
        assert_eq!(TabControl::opened(false).opened_by, TabOwner::User);
    }

    #[test]
    fn a_popup_from_the_users_tab_stays_the_users_while_an_agent_works_elsewhere() {
        // The agent acts in its own tab; the user's tab never had an outside action.
        let users = TabControl::default();
        let popup = popup_control(Some(&users), false, 1, 7).unwrap();
        assert_eq!(popup, TabControl::default());
        assert_eq!(
            popup_control(None, false, 1, 7),
            Some(TabControl::default())
        );
    }

    #[test]
    fn a_popup_is_the_agents_when_its_opener_is_an_agent_tab_or_was_just_driven() {
        let agent = |control: TabControl| {
            popup_control(Some(&control), false, 0, 7).map(|control| control.opened_by)
        };
        let opened = TabControl::opened(true);
        assert_eq!(agent(opened.clone()), Some(TabOwner::Agent));
        // An agent tab's late popup (a timer long after the click) is still the agent's.
        let late = TabControl {
            outside_acted: ago(600),
            ..TabControl::opened(true)
        };
        assert_eq!(agent(late), Some(TabOwner::Agent));
        // A user tab the outside caller clicked in a moment ago.
        let driven = TabControl {
            outside_acted: ago(1),
            ..TabControl::default()
        };
        assert_eq!(agent(driven), Some(TabOwner::Agent));
        let stale = TabControl {
            outside_acted: ago(4),
            ..TabControl::default()
        };
        assert_eq!(agent(stale), Some(TabOwner::User));
        // A scan's window is the scan's, whoever acted.
        assert_eq!(
            popup_control(Some(&opened), true, 0, 7),
            Some(TabControl::default())
        );
        let popup = popup_control(Some(&opened), false, 0, 7).unwrap();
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
        let opener = TabControl::opened(true);
        assert!(popup_control(Some(&opener), false, AGENT_TAB_BUDGET - 1, 7).is_some());
        assert_eq!(
            popup_control(Some(&opener), false, AGENT_TAB_BUDGET, 7),
            None
        );
        // The user's popups never count against it.
        let users = TabControl::default();
        assert!(popup_control(Some(&users), false, AGENT_TAB_BUDGET, 7).is_some());
        // A user tab the agent just drove: over the budget its popup stays the user's.
        let driven = TabControl {
            outside_acted: ago(1),
            ..TabControl::default()
        };
        assert_eq!(
            popup_control(Some(&driven), false, AGENT_TAB_BUDGET, 7),
            Some(TabControl::default())
        );
    }

    #[test]
    fn budget_refuses_the_seventh_agent_tab_and_says_what_to_do() {
        let mut tabs: Vec<Tab> = (1..=6).map(|n| tab(n, TabOwner::Agent)).collect();
        tabs.push(tab(7, TabOwner::User));
        let refusal = open_check(&tabs, true).expect_err("refused");
        assert!(refusal.contains("Reuse"), "{refusal}");
        assert!(refusal.contains("browser_tabs close"), "{refusal}");
        // The app's own agents keep opening tabs as before.
        assert_eq!(open_check(&tabs, false), Ok(()));
        tabs.remove(0);
        assert_eq!(open_check(&tabs, true), Ok(()));
    }

    #[test]
    fn close_is_for_outside_callers_and_their_agent_tabs_only() {
        let tabs = [
            tab(1, TabOwner::User),
            tab(2, TabOwner::Agent),
            tab(3, TabOwner::Agent),
        ];
        assert_eq!(close_check(&tabs, 2, true), Ok(1));
        assert!(close_check(&tabs, 1, true).is_err_and(|text| text.contains("user's tab")));
        assert!(close_check(&tabs, 9, true).is_err_and(|text| text.contains("t9")));
        // The app's own agents and scan workers close nothing, not even agent tabs.
        for number in [1, 2] {
            assert_eq!(
                close_check(&tabs, number, false),
                Err(rever_tools_api::tool::CLOSE_IS_FOR_OUTSIDE_AGENTS.to_owned())
            );
        }
        let mut scan = tab(4, TabOwner::Agent);
        scan.space = SCAN_SPACE;
        assert!(close_refusal(&scan, true).is_some());
    }

    #[test]
    fn the_last_tab_of_a_space_is_never_closed() {
        let mut alone = tab(2, TabOwner::Agent);
        alone.space = SpaceId(5);
        let tabs = [tab(1, TabOwner::User), alone];
        assert!(close_check(&tabs, 2, true).is_err_and(|text| text.contains("only tab")));
    }

    #[test]
    fn each_popup_is_reported_once() {
        let mut popup = tab(2, TabOwner::Agent);
        popup.control.popup_at = 7;
        let mut tabs = vec![tab(1, TabOwner::User), popup, tab(3, TabOwner::Agent)];
        let first = take_popup_receipts(&mut tabs);
        assert_eq!(
            first,
            [PopupReceipt {
                number: 2,
                url: "https://2.test/".to_owned(),
                closed: false
            }]
        );
        assert!(take_popup_receipts(&mut tabs).is_empty());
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
        let mut tabs = vec![
            tab(1, TabOwner::User),
            tab(2, TabOwner::Agent),
            tab(3, TabOwner::Agent),
        ];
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
        assert_eq!(TabControl::opened(true).state, Some(ControlState::Agent));
        assert_eq!(TabControl::opened(false).state, None);
        let opener = TabControl::opened(true);
        let popup = popup_control(Some(&opener), false, 0, 7).unwrap();
        assert_eq!(popup.state, Some(ControlState::Agent));
        let users = popup_control(None, false, 0, 7).unwrap();
        assert_eq!(users.state, None);
    }

    #[test]
    fn a_popup_from_a_tab_the_user_holds_is_never_the_agents_to_drive() {
        let popup_of = |state: ControlState| {
            let opener = TabControl {
                state: Some(state),
                ..TabControl::opened(true)
            };
            popup_control(Some(&opener), false, AGENT_TAB_BUDGET, 7).unwrap()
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
            state: Some(ControlState::UserTookOver),
            ..TabControl::default()
        };
        let popup = popup_control(Some(&driven), false, 0, 7).unwrap();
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
        let popup = popup_control(Some(&handed), false, AGENT_TAB_BUDGET, 7).unwrap();
        assert_eq!(popup.state, Some(ControlState::UserTookOver));
        assert_eq!(popup.opened_by, TabOwner::User);
        assert_eq!(popup.popup_at, 0);
    }

    #[test]
    fn an_outside_caller_never_closes_a_tab_the_user_holds() {
        let mut held = tab(3, TabOwner::Agent);
        held.control.state = Some(ControlState::UserTookOver);
        let refusal = close_refusal(&held, true).unwrap_or_default();
        assert!(refusal.contains("the user has control"), "{refusal}");
        held.control.state = Some(ControlState::Agent);
        assert_eq!(close_refusal(&held, true), None);
    }

    #[test]
    fn agent_tabs_counts_only_agent_tabs() {
        let tabs = [
            tab(1, TabOwner::User),
            tab(2, TabOwner::Agent),
            tab(3, TabOwner::Agent),
        ];
        assert_eq!(agent_tabs(&tabs), 2);
    }
}
