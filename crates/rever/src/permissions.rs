//! Which tool calls of the chat agent count as risky.
//!
//! The app's own tools follow the shared risky-tool rules (`rever_tool_profile`). A
//! tool from outside the app — the CLI's shell, its file tools — acts on this machine
//! rather than on the page, so it is risky too. Auto-approve answers risky calls like
//! any other. With it off every call that comes here is asked about: what only reads does
//! not ([`rever_tool_profile::asking`]).

use rever_chat_core::RiskyTools;
use rever_chat_core::acp_permission::{AUTO_APPROVE_STORAGE_KEY, PermissionStore};
use rever_tool_profile::risky_tools::{allow_once_option, is_own_cli};
use rever_ui_chat::permission_prompt::ToolRules;
use rever_ui_state::storage::Storage;
use serde_json::Value;

use crate::agent::SESSION_ID;

/// The rules the chat's permission queue decides by.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChatRules;

/// The name of the tool a Claude CLI request is for, when it is not one of the app's.
/// Requests of other agents (Codex over ACP) carry a title, not a tool name, and are
/// left to the shared rules.
fn outside_tool(request: &Value) -> Option<String> {
    if request["sessionId"] != SESSION_ID {
        return None;
    }
    let name = request.pointer("/toolCall/title")?.as_str()?;
    // ToolSearch only loads tool descriptions.
    if name == "ToolSearch" {
        return None;
    }
    // The app's tools are a CLI, so a line of its commands is the app's own work.
    if name == "Bash" {
        let command = request
            .pointer("/toolCall/rawInput/command")
            .and_then(Value::as_str)?;
        return (!is_own_cli(command)).then(|| name.to_owned());
    }
    Some(name.to_owned())
}

impl RiskyTools for ChatRules {
    fn shell_http_tool(&self) -> &str {
        ToolRules.shell_http_tool()
    }

    fn matched_risky_tool(&self, request: &Value) -> Option<String> {
        ToolRules
            .matched_risky_tool(request)
            .or_else(|| outside_tool(request))
    }

    fn gated_tool_name(&self, request: &Value) -> Option<String> {
        ToolRules.gated_tool_name(request)
    }

    fn extract_target_host(&self, raw_input: Option<&Value>) -> Option<String> {
        ToolRules.extract_target_host(raw_input)
    }

    // Never "always allow": a session grant lives in the queue, and every other line is
    // decided here again.
    fn choose_allow_option(&self, request: &Value) -> String {
        allow_once_option(request)
    }

    fn find_reject_option(&self, request: &Value) -> String {
        ToolRules.find_reject_option(request)
    }

    fn sanitize_selection(&self, request: &Value, option_id: &str) -> String {
        ToolRules.sanitize_selection(request, option_id)
    }
}

/// The chat's queue with the auto-approve setting the profile was left with. It is on until
/// the user turns it off.
// shortcut: the approvals are not written to the audit log yet; connect
// `ApprovalAuditStore` when the log's panel is ported.
pub(crate) fn open_queue(storage: &dyn Storage) -> PermissionStore<ChatRules> {
    let mut queue = PermissionStore::new(ChatRules, |_| {});
    let stored = storage.get(AUTO_APPROVE_STORAGE_KEY);
    queue.set_acp_auto_approve(stored.as_deref() != Some("off"));
    queue
}

/// Switch auto-approve, for the next start too. What it is from now on.
pub(crate) fn toggle_auto_approve(
    queue: &mut PermissionStore<ChatRules>,
    storage: &dyn Storage,
) -> bool {
    let on = !queue.acp_auto_approve();
    queue.set_acp_auto_approve(on);
    let stored = if on { "on" } else { "off" };
    if let Err(error) = storage.set(AUTO_APPROVE_STORAGE_KEY, stored) {
        eprintln!("rever: {AUTO_APPROVE_STORAGE_KEY} was not saved: {error}");
    }
    on
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rever_agent::claude_cli_protocol::to_permission_request;
    use rever_chat_core::acp_permission::{
        ApproveOptions, RequestPermissionOutcome, RequestPermissionResponse,
    };
    use rever_chat_core::red_team_mode::RedTeamMode;
    use rever_ui_state::storage::MemoryStorage;
    use serde_json::json;

    use super::*;

    /// The Claude CLI's request for `tool`, as the queue receives it.
    fn cli_request(tool: &str, input: Value) -> Value {
        to_permission_request(SESSION_ID, &json!({ "tool_name": tool, "input": input }))
    }

    /// Hands `request` to a fresh queue with auto-approve on: whether it waits for
    /// the user, and the answer given so far.
    fn ask(request: Value) -> (bool, Option<RequestPermissionResponse>) {
        ask_as(true, request)
    }

    /// [`ask`] with auto-approve set to `auto`.
    fn ask_as(auto: bool, request: Value) -> (bool, Option<RequestPermissionResponse>) {
        let mut store = PermissionStore::new(ChatRules, |_| {});
        store.set_acp_auto_approve(auto);
        let answer = Arc::new(Mutex::new(None));
        let given = answer.clone();
        let waits = store
            .request_permission_from_user(request, &RedTeamMode::new(), move |response| {
                *given.lock().unwrap() = Some(response);
            })
            .is_some();
        let answer = answer.lock().unwrap().take();
        (waits, answer)
    }

    #[test]
    fn a_profile_keeps_whether_the_chat_asks_every_time() {
        let profile = MemoryStorage::new();
        // A new profile starts with auto-approve.
        assert!(open_queue(&profile).acp_auto_approve());
        for on in [false, true] {
            assert_eq!(toggle_auto_approve(&mut open_queue(&profile), &profile), on);
            assert_eq!(open_queue(&profile).acp_auto_approve(), on);
        }
    }

    #[test]
    fn allows_regular_app_tools_without_asking() {
        let (waits, answer) = ask(cli_request(
            "Bash",
            json!({"command":"revb call list_requests"}),
        ));
        assert!(!waits);
        assert!(answer.is_some(), "the call was not answered");
    }

    #[test]
    fn auto_approve_does_not_ask_for_risky_app_tools() {
        let (waits, answer) = ask(cli_request(
            "Bash",
            json!({"command":"revb call intruder_run"}),
        ));
        assert!(!waits);
        assert!(answer.is_some(), "the call was not answered");
    }

    #[test]
    fn without_auto_approve_asks_user_for_risky_app_tools() {
        let (waits, answer) = ask_as(
            false,
            cli_request("Bash", json!({"command":"revb call intruder_run"})),
        );
        assert!(waits);
        assert_eq!(answer, None);
    }

    #[test]
    fn auto_approve_does_not_ask_for_outside_tools() {
        // The agent's shell acts on this computer. Auto-approve covers it too.
        let (waits, answer) = ask(cli_request("Bash", json!({ "command": "ls" })));
        assert!(!waits);
        assert!(answer.is_some(), "the call was not answered");
    }

    #[test]
    fn without_auto_approve_asks_for_outside_tools() {
        let (waits, _) = ask_as(false, cli_request("Bash", json!({ "command": "ls" })));
        assert!(waits);
    }

    /// Whether `line` waits for the user after "allow for this session" on `granted`.
    fn asks_after_grant(granted: &str, line: &str) -> bool {
        let mut store = PermissionStore::new(ChatRules, |_| {});
        store.set_acp_auto_approve(false);
        let mut waits = |command: &str| {
            let request = cli_request("Bash", json!({ "command": command }));
            let waits = store
                .request_permission_from_user(request, &RedTeamMode::new(), |_| {})
                .is_some();
            store.approve_current_permission(ApproveOptions {
                grant_session: true,
            });
            waits
        };
        assert!(waits(granted), "{granted}");
        waits(line)
    }

    #[test]
    fn a_session_grant_covers_one_call_of_its_tool() {
        let granted = "revb call payload_probe '{\"url\":\"http://a.test/\"}'";
        for line in [
            "revb call payload_probe '{\"url\":\"http://b.test/\"}'",
            "revb call payload_probe --url http://b.test/",
            "cd /a && revb call payload_probe '{}' 2>&1 | head -40",
        ] {
            assert!(!asks_after_grant(granted, line), "{line}");
        }
        for line in [
            "revb call payload_probe '{}' && ls",
            "revb call payload_probe '{}' | tee x",
            "revb call payload_probe '{}'; revb run steps.json",
            "revb run payload_probe.json",
            "revb call payload_probe '{}'; revb call burst_send '{}'",
            "revb call payload_probe '{}'; revb call payload_probe '{}'",
            "revb call list_requests '{}'; revb call payload_probe '{}'",
            "revb call run_steps '{\"steps\":[{\"tool\":\"payload_probe\"}]}'",
            "revb call payload_probe '{\"url\":'",
            "revb call burst_send '{}'",
        ] {
            assert!(asks_after_grant(granted, line), "{line}");
        }
    }

    #[test]
    fn a_line_that_is_more_than_one_call_gives_no_session_grant() {
        let call = "revb call payload_probe '{}'";
        for granted in [
            "revb call payload_probe '{}' && ls",
            "revb call payload_probe '{}'; revb call burst_send '{}'",
        ] {
            assert!(asks_after_grant(granted, call), "{granted}");
            assert!(asks_after_grant(granted, granted), "{granted}");
        }
        let curl = "curl http://a.test/";
        assert!(asks_after_grant(curl, curl));
        assert!(asks_after_grant(curl, "curl http://a.test/; ls"));
    }

    #[test]
    fn an_automatic_yes_is_for_one_line_only() {
        // Codex keeps an "always" as a rule of its own and asks no more.
        let (waits, answer) = ask(json!({
            "sessionId": "codex-1",
            "toolCall": { "toolCallId": "c1", "title": "ls", "rawInput": { "command": "ls" } },
            "options": [
                { "optionId": "once", "kind": "allow_once" },
                { "optionId": "always", "kind": "allow_always" },
                { "optionId": "no", "kind": "reject_once" },
            ],
        }));
        assert!(!waits);
        assert_eq!(
            answer.map(|answer| answer.outcome),
            Some(RequestPermissionOutcome::Selected {
                option_id: "once".to_owned()
            })
        );
    }

    #[test]
    fn does_not_ask_for_toolsearch_reading_tool_descriptions() {
        let (waits, _) = ask(cli_request("ToolSearch", json!({ "query": "macro" })));
        assert!(!waits);
    }

    #[test]
    fn similarly_named_external_tool_is_outside_tool() {
        let request = cli_request("external_list_requests", json!({}));
        assert_eq!(
            outside_tool(&request).as_deref(),
            Some("external_list_requests")
        );
    }

    #[test]
    fn other_agent_request_is_not_treated_as_outside_tool() {
        let request = json!({ "sessionId": "codex-1", "toolCall": { "title": "Run ls" } });
        assert_eq!(outside_tool(&request), None);
    }
}
