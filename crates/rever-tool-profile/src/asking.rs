//! Which calls the user is asked about on "Ask every time": each one that does something.
//! What only reads goes without a question.
//!
//! One rule for every agent of the app. One with an API key calls a tool by its name
//! ([`only_reads`]), the Claude Code CLI and the ACP agents with a shell line
//! ([`line_only_reads`]).

use serde_json::Value;

use crate::external_access::READ_TOOLS;
use crate::risky_tools::{own_cli_call, own_cli_parts, part_revb_command, revb_words};

/// Tools beside [`READ_TOOLS`] that change nothing: they show more of the page, read the
/// logins the capture holds, or give the tab to the user and wait for them.
const ALSO_READ: [&str; 5] = [
    "auth_dump",
    "browser_hand_off",
    "browser_scroll",
    "browser_scroll_element",
    "browser_wait_for_user",
];

/// Whether a call of `tool` only reads. Every other one presses, types, opens an address,
/// sends, runs a script or changes something Rever keeps, and so may a tool nobody listed.
pub fn only_reads(tool: &str, args: Option<&Value>) -> bool {
    match tool {
        // Reads the cookies of another browser and puts them into this one.
        "import_browser_cookies" => false,
        // They send for the source map a script names, on whatever host.
        "get_original_source" | "list_sources" | "resolve_source" => false,
        // Runs parts of the script to make it readable.
        "deob_auto" => false,
        "browser_tabs" => args.and_then(|args| args.get("action")?.as_str()) == Some("list"),
        _ => READ_TOOLS.contains(&tool) || ALSO_READ.contains(&tool),
    }
}

/// Whether a line of the app's own CLI ([`crate::risky_tools::own_cli_line`]) only reads:
/// every tool it calls does, and it opens no address.
pub fn line_only_reads(command: &str) -> bool {
    let parts = own_cli_parts(command).unwrap_or_default();
    let mut revb = parts
        .iter()
        .filter_map(|part| part_revb_command(part))
        .peekable();
    revb.peek().is_some()
        && revb.all(
            |command| match revb_words(command).get(1).map(String::as_str) {
                Some("call") => own_cli_call(command)
                    .is_some_and(|(tool, args)| only_reads(&tool, args.as_ref())),
                Some("md") => false,
                // The others print what revb and the app say of themselves.
                _ => true,
            },
        )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::external_access::{DRIVE_TOOLS, SEND_TOOLS, USER_ALLOWS_TOOLS, WRITE_TOOLS};

    #[test]
    fn a_look_goes_without_a_question_and_an_act_does_not() {
        for tool in [
            "browser_snapshot",
            "browser_screenshot",
            "browser_scroll",
            "browser_wait_for",
            "list_requests",
            "get_request",
            "cookie_list",
            "scope_status",
        ] {
            assert!(only_reads(tool, None), "{tool}");
        }
        for tool in [
            "browser_click",
            "browser_type",
            "browser_drag",
            "browser_file_upload",
            "browser_navigate",
            "browser_evaluate",
            "replay_request",
            "repeater_send",
            "ws_send",
            "cookie_set",
            "local_storage_clear",
            "clear_site_data",
            "import_browser_cookies",
            "resolve_source",
            "deob_auto",
            "intercept_add",
            "scope_add",
            "lab_target",
            "run_macro",
            // A saved command goes out with the login of the tab.
            "cli_run",
            "cli_writes",
            "sqli_probe",
            "a_tool_of_tomorrow",
        ] {
            assert!(!only_reads(tool, Some(&json!({}))), "{tool}");
        }
        for (action, reads) in [("list", true), ("open", false), ("close", false)] {
            let args = json!({ "action": action });
            assert_eq!(only_reads("browser_tabs", Some(&args)), reads, "{action}");
        }
        assert!(!only_reads("browser_tabs", None));
    }

    /// The lists for the callers outside of the app sort every tool there is.
    #[test]
    fn no_tool_that_sends_or_changes_something_only_reads() {
        let acts = [WRITE_TOOLS, SEND_TOOLS, USER_ALLOWS_TOOLS].concat();
        for tool in acts {
            assert!(!only_reads(tool, None), "{tool}");
        }
        let looks = DRIVE_TOOLS.iter().filter(|tool| only_reads(tool, None));
        assert_eq!(
            looks.copied().collect::<Vec<_>>(),
            [
                "browser_hand_off",
                "browser_scroll",
                "browser_scroll_element",
                "browser_wait_for_user"
            ]
        );
    }

    #[test]
    fn a_line_only_reads_when_every_command_in_it_does() {
        for line in [
            "revb list",
            "revb describe browser_click",
            "revb call list_requests '{}'",
            "cd /a && revb call browser_snapshot '{\"tab\":\"t3\"}' 2>&1 | head -40",
            "revb call browser_tabs '{\"action\":\"list\"}'; revb call get_request --id 3",
        ] {
            assert!(line_only_reads(line), "{line}");
        }
        for line in [
            "revb md https://a.test/",
            "revb call browser_click '{\"ref\":\"r3\"}'",
            "revb call list_requests '{}' && revb call cookie_delete '{\"name\":\"a\"}'",
            "revb call browser_tabs '{\"action\":\"open\",\"url\":\"https://a.test/\"}'",
            "revb call browser_tabs --action list",
            // Not a line of the app's own CLI.
            "ls",
            "revb run steps.json",
            "revb call list_requests '{}' && ls",
            "",
        ] {
            assert!(!line_only_reads(line), "{line}");
        }
    }
}
