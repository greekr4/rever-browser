//! Which tool calls of the chat agent count as risky.
//!
//! The app's own tools follow the shared risky-tool rules (`rever_tool_profile`). A
//! tool from outside the app — the CLI's shell, its file tools — acts on this machine
//! rather than on the page, so it is risky too. Auto-approve answers risky calls like
//! any other. With it off every call is asked about.

use rever_chat_core::RiskyTools;
use rever_tool_profile::risky_tools::is_own_cli;
use rever_ui_chat::permission_prompt::ToolRules;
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
    // The app's tools are a CLI, so a single `revb` command is the app's own work.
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

    // A gated tool is never answered "always allow": the grant lives in the queue.
    fn gated_tool_name(&self, request: &Value) -> Option<String> {
        ToolRules
            .gated_tool_name(request)
            .or_else(|| outside_tool(request))
    }

    fn extract_target_host(&self, raw_input: Option<&Value>) -> Option<String> {
        ToolRules.extract_target_host(raw_input)
    }

    fn choose_allow_option(&self, request: &Value) -> String {
        ToolRules.choose_allow_option(request)
    }

    fn find_reject_option(&self, request: &Value) -> String {
        ToolRules.find_reject_option(request)
    }

    fn sanitize_selection(&self, request: &Value, option_id: &str) -> String {
        ToolRules.sanitize_selection(request, option_id)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rever_agent::claude_cli_protocol::to_permission_request;
    use rever_chat_core::acp_permission::{PermissionStore, RequestPermissionResponse};
    use rever_chat_core::red_team_mode::RedTeamMode;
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

    #[test]
    fn a_revb_command_that_reads_a_file_is_the_shells_work() {
        for command in ["revb run steps.json", "revb eval -", "revb install"] {
            let request = cli_request("Bash", json!({ "command": command }));
            assert_eq!(outside_tool(&request).as_deref(), Some("Bash"), "{command}");
        }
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
