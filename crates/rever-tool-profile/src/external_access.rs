//! What an external caller may run over the control socket.
//!
//! The app's own agent workers hold a per-run key and may call every tool.
//! Anyone else reached the socket with the token from `control-endpoint.json`
//! and gets the read, drive and send tools below. Every registered tool must sit
//! in exactly one of the lists; a tool in none counts as a write.

/// The stable code of a refused call.
pub const APPROVAL_REQUIRED: &str = "approval_required";

/// The text a refused call returns.
pub fn refusal_message(tool: &str) -> String {
    format!(
        "{tool} is not open to outside agents. Do it in Rever yourself, or ask the agent inside Rever."
    )
}

/// Tools that only read what Rever already holds: captured traffic, the page as
/// it is, its cookies and web storage, stored findings and saved definitions.
/// None of them runs page script of the caller's choosing, and none sends a request but for
/// the source map a captured script names. What of these an agent of the app is asked about
/// all the same is in [`crate::asking`].
pub const READ_TOOLS: &[&str] = &[
    // Captured traffic and console.
    "console_exceptions",
    "console_get_props",
    "console_logs",
    "find_api_base",
    "get_request",
    "get_request_initiator",
    "get_ws_frames",
    "har_export",
    "list_endpoints",
    "list_requests",
    "list_websockets",
    "request_diff",
    "scan_secrets",
    "value_origin",
    "ws_capture_list",
    // Waits, then returns a row list_requests already gives.
    "wait_for_request",
    // Offline decoding and analysis.
    "crypto_chain",
    "decode_token",
    "decode_value",
    "detect_antibot_vm",
    "export_client",
    "export_python_client",
    "hash_iter",
    "header_preset_list",
    "hmac_compute",
    "magic_hash_lookup",
    "protobuf_decode",
    "security_inspect",
    // Scripts and WebAssembly already loaded.
    "bundle_assets",
    "crypto_trace_list",
    "deob_auto",
    "deob_detect",
    "detect_bundler",
    "extract_context",
    "get_original_source",
    "grep_script",
    "grep_scripts",
    "grep_wasm",
    "inspect_listeners",
    "list_scripts",
    "list_sources",
    "list_wasm",
    "resolve_source",
    "wasm_decompile",
    "wasm_info",
    "wasm_xref",
    // The page as it is.
    "browser_screenshot",
    "browser_snapshot",
    // Its url and loadState checks are fixed app scripts and the caller's
    // value only enters them as a JSON literal.
    "browser_wait_for",
    "dom_extract",
    "dialog_history",
    "inject_list",
    "list_downloads",
    "override_list",
    "sw_caches",
    "sw_list",
    "wait_for_download",
    // Cookies and web storage, values included (owner decision 2026-12-21). The
    // storage reads are a fixed app script; none works on a tab the user holds
    // (rever_tools_api::handoff::PAGE_READS).
    "cookie_list",
    "local_storage_get",
    "session_storage_get",
    // Debugger and intercept state.
    "bp_list",
    "bp_status",
    "intercept_list",
    "intercept_pending",
    // Findings, scope and saved CLIs and macros.
    "finding_export",
    "finding_list",
    "scope_status",
    "cli_describe",
    "cli_export",
    "cli_list",
    "get_macro",
    "list_macros",
    // The rest of a long result.
    "tool_result_more",
    "import_browser_cookies", // Writes Rever's jar but no cookie leaves Rever (owner decision).
];

/// Tools that drive the page the way a person would: go to a page, click, type,
/// scroll, switch tabs. Typing into a password field is refused for external
/// callers inside browser_type, browser_type_selector and browser_press_key, and
/// inside browser_insert_text and browser_paste.
pub const DRIVE_TOOLS: &[&str] = &[
    "browser_click",
    "browser_click_modified",
    "browser_click_selector",
    "browser_drag",
    "browser_draw",
    // Hand a tab to the user and wait for it back: no page state, no page data.
    "browser_hand_off",
    "browser_handle_dialog",
    "browser_history",
    "browser_hover",
    "browser_hover_selector",
    "browser_insert_text",
    "browser_navigate",
    "browser_paste",
    "browser_press_key",
    "browser_scroll",
    "browser_scroll_element",
    "browser_select_option",
    "browser_tabs",
    "browser_type",
    "browser_type_selector",
    "browser_wait_for_user",
    "set_viewport",
    "vision_judge",
];

/// Tools that hand out more than cookies and storage, or start a program.
/// External callers are refused them as they are refused writes.
pub const APPROVAL_TOOLS: &[&str] = &[
    // Also returns recent Authorization and API key headers, which captured
    // requests show an outside caller masked.
    "auth_dump",
    // Only runs the webcrack program; deob_auto and wasm_decompile skip
    // their programs for outside callers instead.
    "deobfuscate_script",
];

/// Tools that send one request the caller chose, as the app's Client tab does:
/// replay a captured request or send a new one (owner decision 2026-12-21). The
/// scope guard still applies, a request captured while the user held its tab
/// stays refused (rever_tools_api::handoff::HIDING_TOOLS), and repeater_send,
/// whose fetch runs in the page, is refused on a tab the user holds. Bulk and
/// crafted sends (burst_send, intruder_run, raw_http) and probes stay writes.
pub const SEND_TOOLS: &[&str] = &["replay_request", "repeater_send"];

/// Tools that act beyond driving the page: they send requests in bulk or crafted
/// by hand, probe, run script, change cookies, storage, rules or stored state.
pub const WRITE_TOOLS: &[&str] = &[
    // Traffic and console.
    "console_clear",
    "console_eval",
    "fetch_body",
    "import_har",
    "ws_capture_enable",
    "ws_send",
    // Inspect.
    "graphql_introspect",
    "header_preset_apply",
    "header_preset_disable",
    "header_preset_save",
    // Scripts.
    "crypto_trace_start",
    "crypto_trace_stop",
    "exec_trace",
    // Browser. ui_crawl clicks every control it finds.
    "browser_evaluate",
    "ui_crawl",
    // Page state.
    "cookie_delete",
    "cookie_set",
    "dialog_clear_history",
    "dialog_inject_override",
    "dialog_set_auto_dismiss",
    "dom_remove",
    "dom_set_attr",
    "dom_set_style",
    "dom_set_text",
    "inject_add",
    "inject_remove",
    "inject_run_now",
    "inject_toggle",
    "local_storage_clear",
    "local_storage_delete",
    "local_storage_set",
    "override_add",
    "override_remove",
    "session_storage_clear",
    "session_storage_delete",
    "session_storage_set",
    "sw_unregister",
    // Debugger and intercept.
    "bp_add",
    "bp_eval_in_frame",
    "bp_remove",
    "bp_resume",
    "bp_step_into",
    "bp_step_out",
    "bp_step_over",
    "intercept_add",
    "intercept_continue",
    "intercept_fail",
    "intercept_fulfill",
    "intercept_remove",
    // Red Team.
    "finding_add",
    "finding_remove",
    "finding_update",
    "lab_target",
    "redteam_start",
    "scope_add",
    "scope_clear",
    "scope_set",
    // Saved CLIs and macros.
    "cli_arm",
    "cli_compile",
    "cli_run",
    "cli_writes",
    "create_macro",
    "delete_macro",
    "remove_macro_steps",
    "run_macro",
    "run_steps",
    "update_macro",
    // Requests.
    "burst_send",
    "grpc_call",
    "intruder_run",
    "raw_http",
    // Probes.
    "cache_poison_probe",
    "cmd_probe",
    "cors_probe",
    "crlf_test",
    "csrf_probe",
    "file_upload_probe",
    "graphql_probe",
    "host_header_probe",
    "http_smuggling_probe",
    "idor_probe",
    "jwt_probe",
    "lfi_probe",
    "noauth_probe",
    "nosqli_probe",
    "oauth_probe",
    "open_redirect_probe",
    "path_probe",
    "path_write_probe",
    "payload_probe",
    "pickle_gadget",
    "race_probe",
    "redteam_alt_session_set",
    "refused_path_probe",
    "script_runs",
    "shown_where",
    "sqli_probe",
    "ssrf_probe",
    "ssti_probe",
    "websocket_probe",
    "xxe_probe",
    // The app's tool profile.
    "tool_profile_set",
];

/// Tools an external caller reaches only through the user's Allow on the pill of
/// that tab, asked inside the tool on every call. browser_file_upload sends a local
/// file to the page, so it never runs on the caller's word alone. clear_site_data
/// clears one origin's cookies and storage, never the profile, and replies with
/// counts only.
pub const USER_ALLOWS_TOOLS: &[&str] = &["browser_file_upload", "clear_site_data"];

/// Whether `name` sits in one of the lists.
pub fn is_classified(name: &str) -> bool {
    READ_TOOLS.contains(&name)
        || DRIVE_TOOLS.contains(&name)
        || APPROVAL_TOOLS.contains(&name)
        || SEND_TOOLS.contains(&name)
        || WRITE_TOOLS.contains(&name)
        || USER_ALLOWS_TOOLS.contains(&name)
}

/// Whether an external caller may run `name`. Unknown tools are writes.
pub fn external_may_call(name: &str) -> bool {
    READ_TOOLS.contains(&name)
        || DRIVE_TOOLS.contains(&name)
        || SEND_TOOLS.contains(&name)
        || USER_ALLOWS_TOOLS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_tools_are_allowed() {
        for name in [
            "list_requests",
            "get_request",
            "browser_snapshot",
            "dom_extract",
        ] {
            assert!(external_may_call(name), "{name}");
        }
    }

    #[test]
    fn drive_tools_are_allowed() {
        for name in [
            "browser_navigate",
            "browser_click",
            "browser_click_selector",
            "browser_type",
            "browser_type_selector",
            "browser_press_key",
            "browser_scroll",
            "browser_hover",
            "browser_tabs",
            "set_viewport",
            "vision_judge",
        ] {
            assert!(DRIVE_TOOLS.contains(&name), "{name}");
            assert!(external_may_call(name), "{name}");
        }
    }

    /// Both commit text the way a person's IME or paste would: no script of the
    /// caller's choosing, and the system clipboard is never read or written (the
    /// paste event carries the text). A password, one-time code or card field is
    /// refused inside the tools, judged on the element that has the focus right
    /// before the commit (rever-snapshot's page script, `insertText`).
    #[test]
    fn insert_text_and_paste_drive_the_page() {
        for name in ["browser_insert_text", "browser_paste"] {
            assert!(DRIVE_TOOLS.contains(&name), "{name}");
            assert!(!WRITE_TOOLS.contains(&name), "{name}");
            assert!(external_may_call(name), "{name}");
        }
    }

    /// An outside agent must be able to give a tab to the user for a sign in or a
    /// CAPTCHA and wait for it back. Neither tool changes the page or its storage,
    /// sends a request or returns page data: the hand-off only shows the app's pill,
    /// and the wait answers done, closed, stopped or timeout and nothing about what
    /// the user did. Only the user's own button gives the tab back.
    #[test]
    fn hand_off_and_wait_for_user_are_drive_tools() {
        for name in ["browser_hand_off", "browser_wait_for_user"] {
            assert!(DRIVE_TOOLS.contains(&name), "{name}");
            assert!(external_may_call(name), "{name}");
        }
    }

    #[test]
    fn write_tools_are_refused() {
        for name in [
            "browser_evaluate",
            "console_eval",
            "bp_eval_in_frame",
            "exec_trace",
            "inject_run_now",
            "intruder_run",
            "raw_http",
            "grpc_call",
            "burst_send",
            "sqli_probe",
            "idor_probe",
            "noauth_probe",
            "intercept_add",
            "override_add",
            "inject_add",
            "header_preset_apply",
            "bp_add",
            "run_macro",
            "ws_send",
            "cookie_set",
            "cookie_delete",
            "local_storage_set",
            "session_storage_delete",
            "finding_add",
            "run_steps",
            "tool_profile_set",
        ] {
            assert!(WRITE_TOOLS.contains(&name), "{name}");
            assert!(!external_may_call(name), "{name}");
        }
    }

    #[test]
    fn unknown_tools_count_as_writes() {
        assert!(!is_classified("brand_new_tool"));
        assert!(!external_may_call("brand_new_tool"));
    }

    #[test]
    fn approval_tools_stay_refused() {
        for name in [
            // Also hands out Authorization headers, which captured requests mask.
            "auth_dump",
            // Starts the webcrack program, which an outside caller may not do.
            "deobfuscate_script",
        ] {
            assert!(APPROVAL_TOOLS.contains(&name), "{name}");
            assert!(is_classified(name));
            assert!(!external_may_call(name), "{name}");
        }
    }

    /// The owner opened cookie and web storage reads to outside agents on
    /// 2026-12-21. Writing or clearing them stays closed.
    #[test]
    fn cookie_and_storage_reads_are_open_and_their_writes_are_not() {
        for name in ["cookie_list", "local_storage_get", "session_storage_get"] {
            assert!(READ_TOOLS.contains(&name), "{name}");
            assert!(external_may_call(name), "{name}");
        }
        for name in [
            "cookie_set",
            "cookie_delete",
            "local_storage_set",
            "local_storage_delete",
            "local_storage_clear",
            "session_storage_set",
            "session_storage_delete",
            "session_storage_clear",
        ] {
            assert!(WRITE_TOOLS.contains(&name), "{name}");
            assert!(!external_may_call(name), "{name}");
        }
    }

    /// The owner opened one chosen request at a time to outside agents on
    /// 2026-12-21: the app's replay and repeater. Bulk, crafted and probing sends
    /// stay closed.
    #[test]
    fn replay_and_repeater_are_open_and_bulk_sends_are_not() {
        for name in ["replay_request", "repeater_send"] {
            assert!(SEND_TOOLS.contains(&name), "{name}");
            assert!(!WRITE_TOOLS.contains(&name), "{name}");
            assert!(external_may_call(name), "{name}");
        }
        for name in [
            "burst_send",
            "intruder_run",
            "raw_http",
            "grpc_call",
            "ws_send",
            "fetch_body",
            "redteam_start",
        ] {
            assert!(!external_may_call(name), "{name}");
        }
    }

    /// Every probe stays closed to outside agents, whatever else opens.
    #[test]
    fn probes_stay_refused() {
        let probes: Vec<&str> = WRITE_TOOLS
            .iter()
            .copied()
            .filter(|name| name.ends_with("_probe") || name.ends_with("_test"))
            .collect();
        assert!(probes.len() >= 20, "{probes:?}");
        for name in probes.iter().chain(&["pickle_gadget"]) {
            assert!(!external_may_call(name), "{name}");
        }
    }

    /// An outside caller reaches browser_file_upload only through the user's Allow:
    /// the tool asks on the pill each time and attaches nothing on Deny or no answer.
    /// It is not a drive tool, since a file leaves the user's disk.
    #[test]
    fn file_upload_waits_for_the_users_allow() {
        assert!(USER_ALLOWS_TOOLS.contains(&"browser_file_upload"));
        assert!(!DRIVE_TOOLS.contains(&"browser_file_upload"));
        assert!(external_may_call("browser_file_upload"));
    }

    /// clear_site_data is open to outside agents only because it asks the owner on
    /// the pill every time and clears nothing unless they press Allow. It is not a
    /// read and not a drive: it changes stored state, so it stays out of both.
    #[test]
    fn clear_site_data_is_open_only_because_the_owner_is_asked() {
        assert!(USER_ALLOWS_TOOLS.contains(&"clear_site_data"));
        assert!(!READ_TOOLS.contains(&"clear_site_data"));
        assert!(!DRIVE_TOOLS.contains(&"clear_site_data"));
        assert!(!WRITE_TOOLS.contains(&"clear_site_data"));
        assert!(external_may_call("clear_site_data"));
    }

    /// Nothing an outside agent reaches clears more than one origin. Every other
    /// tool that clears or deletes (cookies, storage, service workers and their
    /// caches, the console, rules) stays a write for outside callers.
    #[test]
    fn profile_wide_clears_stay_closed_to_outside_callers() {
        for name in [
            "cookie_delete",
            "local_storage_clear",
            "session_storage_clear",
            "sw_unregister",
        ] {
            assert!(WRITE_TOOLS.contains(&name), "{name}");
            assert!(!external_may_call(name), "{name}");
        }
        let clears = |name: &str| {
            [
                "clear",
                "delete",
                "remove",
                "unregister",
                "wipe",
                "purge",
                "reset",
                "forget",
                "flush",
                "erase",
                "evict",
                "empty",
                "logout",
                "signout",
            ]
            .iter()
            .any(|word| name.split('_').any(|part| part == *word))
        };
        for name in READ_TOOLS
            .iter()
            .chain(DRIVE_TOOLS)
            .chain(SEND_TOOLS)
            .chain(USER_ALLOWS_TOOLS)
            .filter(|name| clears(name))
        {
            assert_eq!(*name, "clear_site_data", "{name} clears and is open");
        }
    }

    #[test]
    fn refusal_names_the_tool_and_where_to_do_it() {
        let text = refusal_message("browser_evaluate");
        assert!(text.starts_with("browser_evaluate "), "{text}");
        assert!(text.contains("in Rever yourself") && text.contains("agent inside Rever"));
        assert!(!text.contains("read-only"), "{text}");
    }

    #[test]
    fn no_tool_is_in_two_lists_or_listed_twice() {
        let mut all: Vec<&str> = READ_TOOLS
            .iter()
            .chain(DRIVE_TOOLS)
            .chain(APPROVAL_TOOLS)
            .chain(SEND_TOOLS)
            .chain(WRITE_TOOLS)
            .chain(USER_ALLOWS_TOOLS)
            .copied()
            .collect();
        let count = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), count, "a tool is listed twice");
    }

    /// wait_for_request only waits, then returns the row list_requests already
    /// gives for the same request: it sends nothing and reads no header or
    /// body. `returns_first_match_as_its_list_requests_row` in
    /// rever-tools-traffic checks the row is the same.
    #[test]
    fn wait_for_request_reads_no_more_than_list_requests() {
        assert!(READ_TOOLS.contains(&"list_requests"));
        assert!(READ_TOOLS.contains(&"wait_for_request"));
        assert!(external_may_call("wait_for_request"));
    }
}
