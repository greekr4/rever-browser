//! Handing a tab to the user and back: who holds an agent tab, what an agent learns
//! when it waits for the user, and the approvals the user gives one at a time.

use std::time::Duration;

use serde_json::Value;

use crate::tool::{TabInfo, TabRef};

/// Who holds a tab an agent works in. The user's own tabs have none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlState {
    /// The agent drives the tab.
    Agent,
    /// The agent gave the tab to the user (a sign in, a CAPTCHA) and waits for
    /// Continue. `reason` is the agent's own text, cleaned.
    HandedOff { reason: String },
    /// The user clicked or typed in the tab, or pressed Take over.
    UserTookOver,
    /// The user pressed Stop: the agent must leave this tab alone.
    Stopped,
}

impl ControlState {
    /// Whether an outside caller is kept from driving the tab. Only the user's own
    /// button on the pill gives it back.
    pub fn user_has_it(&self) -> bool {
        !matches!(self, ControlState::Agent)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ControlState::Agent => "agent",
            ControlState::HandedOff { .. } => "handed-off",
            ControlState::UserTookOver => "user",
            ControlState::Stopped => "stopped",
        }
    }
}

/// The words a refused call starts with.
pub const USER_HAS_CONTROL: &str = "the user has control of this tab";

/// Why an outside caller may not drive tab `t<number>` while the user holds it.
pub fn user_control_refusal(number: u32, state: &ControlState) -> String {
    if *state == ControlState::Stopped {
        return format!(
            "{USER_HAS_CONTROL} (t{number}). The user stopped the agent here. \
             Do not drive this tab again. Tell the user and end your turn."
        );
    }
    format!(
        "{USER_HAS_CONTROL} (t{number}). Call browser_wait_for_user {{ tab: \"t{number}\" }} \
         and go on when it returns done."
    )
}

/// The state after an agent hands tab `t<number>` to the user. An agent never undoes
/// the user's hold: a tab the user took over or stopped stays so.
pub fn handed_off(
    number: u32,
    current: Option<&ControlState>,
    reason: String,
) -> Result<ControlState, String> {
    match current {
        Some(state @ (ControlState::UserTookOver | ControlState::Stopped)) => {
            Err(user_control_refusal(number, state))
        }
        _ => Ok(ControlState::HandedOff { reason }),
    }
}

/// Everything an agent learns from waiting for the user. Nothing about what the
/// user typed or did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserOutcome {
    /// The user pressed Continue (or Give back).
    Done,
    /// The tab closed.
    Closed,
    /// The user pressed Stop.
    Stopped,
    /// The wait ran out first.
    Timeout,
    /// No agent handed this tab to the user, so there is nothing to wait for.
    NotHandedOff,
}

impl UserOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            UserOutcome::Done => "done",
            UserOutcome::Closed => "closed",
            UserOutcome::Stopped => "stopped",
            UserOutcome::Timeout => "timeout",
            UserOutcome::NotHandedOff => "not handed off",
        }
    }
}

/// What a tool asks the user to allow, each time, with the facts the user decides
/// on. The pill words it in the app's language, never with agent text.
pub use rever_core::approval::ApprovalDetail;

/// How long the user has to answer the pill.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);

/// The tab the owner is asked on: the one they are looking at. The question names
/// the site below it, so any visible tab will do; a background tab never shows the
/// pill. Not a tab the owner stopped the agent in.
pub fn approval_tab(tabs: &[TabInfo]) -> Option<u32> {
    tabs.iter()
        .find(|tab| tab.active)
        .filter(|tab| tab.control != Some(ControlState::Stopped))
        .map(|tab| tab.number)
}

/// The user's answer to an approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    Allowed,
    Denied,
    TimedOut,
}

/// Tools that show a request captured while the user held its tab only with its
/// contents hidden (rever-tools-traffic's `held` module). An outside caller that
/// names such a request to any other tool is refused, so a tool added later stays
/// closed until it learns the hiding and joins this list.
pub const HIDING_TOOLS: &[&str] = &[
    "get_request",
    "get_request_initiator",
    "get_ws_frames",
    "har_export",
    "list_requests",
    "list_websockets",
    "request_diff",
    "scan_secrets",
];

/// What an outside caller gets when it names a hidden request to another tool.
pub const HELD_REQUEST_REFUSAL: &str = "That request was captured while the user had the tab, so its contents are hidden from you. get_request and list_requests show where it went.";

/// Whether any string in `args`, at any depth, is the id of one of the `held`
/// requests. Every argument counts, whatever its name, so no name can be missed.
pub fn names_held_request(args: &Value, held: &[String]) -> bool {
    match args {
        Value::String(text) => held.iter().any(|id| id == text),
        Value::Array(items) => items.iter().any(|item| names_held_request(item, held)),
        Value::Object(map) => map.values().any(|value| names_held_request(value, held)),
        _ => false,
    }
}

/// Read tools that show what is in a page, its cookies or its storage, and
/// repeater_send, whose fetch runs in the page with its cookies: refused on a tab
/// the user holds as the drive tools are, so a sign in stays the user's alone.
/// Listing tabs and waiting for the user stay open.
pub const PAGE_READS: &[&str] = &[
    "browser_screenshot",
    "browser_snapshot",
    "browser_wait_for",
    "console_exceptions",
    "console_get_props",
    "console_logs",
    "cookie_list",
    "dom_extract",
    "get_ws_frames",
    "local_storage_get",
    "repeater_send",
    "session_storage_get",
];

/// The tab an outside call of `tool` acts on, as an index of `tabs`: its `tab`
/// argument when the tool takes one (`takes_tab`), else the selected tab. A `tab`
/// the tool does not read never counts. `None` when the call names no tab (listing
/// or opening tabs) or the argument is bad, which the tool itself then reports.
pub fn drive_target(tool: &str, args: &Value, takes_tab: bool, tabs: &[TabInfo]) -> Option<usize> {
    let named = || match TabRef::parse(args.get("tab")) {
        Ok(Some(tab)) => tab.index_in(tabs).ok(),
        _ => None,
    };
    match tool {
        // Waiting is how an agent gets the tab back, so it is never refused.
        "browser_wait_for_user" => None,
        // The app gives an armed answer to a dialog of the agent that armed it and to none
        // of a tab the user holds, so it works in no tab yet.
        "browser_handle_dialog" => None,
        "browser_tabs" => match args.get("action").and_then(Value::as_str) {
            Some("select" | "close") => named().or_else(|| {
                args.get("index")
                    .and_then(Value::as_u64)
                    .and_then(|index| usize::try_from(index).ok())
                    .filter(|index| *index < tabs.len())
            }),
            // finish skips a tab the user holds: the app refuses to close it.
            _ => None,
        },
        _ if takes_tab && args.get("tab").is_some_and(|tab| !tab.is_null()) => named(),
        _ => tabs.iter().position(|tab| tab.active),
    }
}

/// Why an outside drive or page read call of `tool` must not run now: the tab it
/// acts on is held by the user. `takes_tab`: the tool's schema has a `tab` argument.
pub fn held_refusal(tool: &str, args: &Value, takes_tab: bool, tabs: &[TabInfo]) -> Option<String> {
    let tab = &tabs[drive_target(tool, args, takes_tab, tabs)?];
    let state = tab.control.as_ref().filter(|state| state.user_has_it())?;
    Some(user_control_refusal(tab.number, state))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn tab(number: u32, active: bool, control: Option<ControlState>) -> TabInfo {
        TabInfo {
            number,
            active,
            control,
            ..TabInfo::default()
        }
    }

    fn tabs() -> Vec<TabInfo> {
        vec![
            tab(1, false, None),
            tab(
                3,
                true,
                Some(ControlState::HandedOff {
                    reason: "Sign in".into(),
                }),
            ),
            tab(5, false, Some(ControlState::Agent)),
        ]
    }

    #[test]
    fn a_drive_call_on_a_held_tab_is_refused_with_the_wait_hint() {
        let refusal = held_refusal("browser_click", &json!({ "ref": "r1" }), true, &tabs())
            .expect("the selected tab is held");
        assert!(refusal.starts_with(USER_HAS_CONTROL), "{refusal}");
        assert!(refusal.contains("browser_wait_for_user"), "{refusal}");
        assert!(refusal.contains("t3"), "{refusal}");
        let named = held_refusal("browser_navigate", &json!({ "tab": "t3" }), true, &tabs());
        assert!(named.is_some());
    }

    /// Cookies, storage and an in-page fetch of a tab the user holds for a sign in
    /// stay the user's until they give the tab back.
    #[test]
    fn cookie_storage_and_repeater_calls_on_a_held_tab_are_refused() {
        for tool in [
            "cookie_list",
            "local_storage_get",
            "session_storage_get",
            "repeater_send",
        ] {
            assert!(PAGE_READS.contains(&tool), "{tool}");
            assert!(
                held_refusal(tool, &json!({}), false, &tabs()).is_some(),
                "{tool}"
            );
        }
    }

    #[test]
    fn a_drive_call_on_another_tab_runs() {
        assert_eq!(
            held_refusal("browser_navigate", &json!({ "tab": "t5" }), true, &tabs()),
            None
        );
        assert_eq!(
            held_refusal("browser_click", &json!({ "tab": 0 }), true, &tabs()),
            None
        );
    }

    #[test]
    fn waiting_listing_and_opening_are_never_refused() {
        let held = json!({ "tab": "t3" });
        assert_eq!(
            held_refusal("browser_wait_for_user", &held, true, &tabs()),
            None
        );
        for action in ["list", "open", "finish"] {
            let args = json!({ "action": action });
            assert_eq!(held_refusal("browser_tabs", &args, true, &tabs()), None);
        }
    }

    /// The user signs in on the shown tab. An agent works on in a tab of its own.
    #[test]
    fn an_answer_is_armed_while_the_user_holds_the_shown_tab() {
        let args = json!({ "accept": true });
        assert_eq!(
            held_refusal("browser_handle_dialog", &args, false, &tabs()),
            None
        );
    }

    #[test]
    fn closing_or_selecting_a_held_tab_is_refused() {
        for args in [
            json!({ "action": "close", "tab": "t3" }),
            json!({ "action": "select", "index": 1 }),
        ] {
            assert!(
                held_refusal("browser_tabs", &args, true, &tabs()).is_some(),
                "{args}"
            );
        }
    }

    #[test]
    fn a_tab_argument_the_tool_does_not_read_never_moves_the_target() {
        // set_viewport acts on the shown tab (t3, held).
        let elsewhere = json!({ "tab": "t5" });
        assert!(held_refusal("set_viewport", &elsewhere, false, &tabs()).is_some());
        // A tool that reads `tab` acts on t5, which the agent holds.
        assert_eq!(
            held_refusal("browser_snapshot", &elsewhere, true, &tabs()),
            None
        );
    }

    #[test]
    fn a_held_request_is_found_under_any_argument_name() {
        let held = ["7.12".to_owned()];
        for args in [
            json!({ "requestId": "7.12" }),
            json!({ "a": "1.1", "b": "7.12" }),
            json!({ "scriptRequestId": "7.12" }),
            json!({ "requestIds": ["1.1", "7.12"] }),
            json!({ "steps": [{ "args": { "id": "7.12" } }] }),
        ] {
            assert!(names_held_request(&args, &held), "{args}");
        }
        assert!(!names_held_request(&json!({ "requestId": "7.1" }), &held));
        assert!(!names_held_request(&json!({ "requestId": "7.12" }), &[]));
    }

    #[test]
    fn a_stopped_tab_tells_the_agent_to_leave_it() {
        let tabs = [tab(7, true, Some(ControlState::Stopped))];
        let refusal = held_refusal("browser_type", &json!({}), true, &tabs).unwrap_or_default();
        assert!(refusal.contains("stopped"), "{refusal}");
        assert!(!refusal.contains("browser_wait_for_user"), "{refusal}");
    }

    #[test]
    fn an_agent_hand_off_never_undoes_the_users_hold() {
        let reason = || "Sign in".to_owned();
        for held in [ControlState::UserTookOver, ControlState::Stopped] {
            assert!(handed_off(3, Some(&held), reason()).is_err(), "{held:?}");
        }
        let handed = ControlState::HandedOff { reason: reason() };
        for current in [None, Some(&ControlState::Agent), Some(&handed)] {
            assert_eq!(handed_off(3, current, reason()), Ok(handed.clone()));
        }
    }

    #[test]
    fn only_the_agent_state_lets_an_outside_caller_drive() {
        assert!(!ControlState::Agent.user_has_it());
        assert!(ControlState::UserTookOver.user_has_it());
        assert!(ControlState::Stopped.user_has_it());
        assert!(
            ControlState::HandedOff {
                reason: String::new()
            }
            .user_has_it()
        );
    }
}
