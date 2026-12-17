//! What an external caller may run over the control socket.
//!
//! The app's own agent workers hold a per-run key and may call every tool.
//! Anyone else reached the socket with the token from `control-endpoint.json`
//! and gets the read tools below. Every registered tool must sit in exactly one
//! of the two lists; a tool in neither counts as a write.

use serde_json::Value;

/// The stable code of a refused write.
pub const APPROVAL_REQUIRED: &str = "approval_required";

/// The text a refused write returns.
pub const APPROVAL_REQUIRED_MESSAGE: &str =
    "This action needs approval in Rever. External agents are read-only for now.";

/// Tools that only read what Rever already holds: captured traffic, the page as
/// it is, stored findings and saved definitions. None of them sends a request,
/// runs page script of the caller's choosing or changes stored state.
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
    "ws_capture_list",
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
    "browser_wait_for",
    "dom_extract",
    "dialog_history",
    "inject_list",
    "list_downloads",
    "override_list",
    "sw_caches",
    "sw_list",
    "wait_for_download",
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

/// Tools that read the user's session secrets (cookies, tokens in storage).
/// External callers are refused them as they are refused writes.
pub const APPROVAL_TOOLS: &[&str] = &[
    "auth_dump",
    "cookie_list",
    "local_storage_get",
    "session_storage_get",
    // Only runs the webcrack program; deob_auto and wasm_decompile skip
    // their programs for outside callers instead.
    "deobfuscate_script",
];

/// Tools that act: they click, type, navigate, send or replay requests, run
/// script, change cookies, storage, rules or stored state, or call a model.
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
    // Browser. `browser_tabs` is a read for `action: "list"` only.
    "browser_click",
    "browser_click_modified",
    "browser_click_selector",
    "browser_drag",
    "browser_draw",
    "browser_evaluate",
    "browser_file_upload",
    "browser_handle_dialog",
    "browser_history",
    "browser_hover",
    "browser_hover_selector",
    "browser_navigate",
    "browser_paste",
    "browser_press_key",
    "browser_scroll",
    "browser_scroll_element",
    "browser_select_option",
    "browser_tabs",
    "browser_type",
    "browser_type_selector",
    "set_viewport",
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
    "vision_judge",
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
    "replay_request",
    // Red Team.
    "finding_add",
    "finding_remove",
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
    "repeater_send",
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
    "sqli_probe",
    "ssrf_probe",
    "ssti_probe",
    "websocket_probe",
    "xxe_probe",
    // The app's tool profile.
    "tool_profile_set",
];

/// Whether `name` sits in one of the two lists.
pub fn is_classified(name: &str) -> bool {
    READ_TOOLS.contains(&name) || APPROVAL_TOOLS.contains(&name) || WRITE_TOOLS.contains(&name)
}

/// Whether an external caller may run `name` with `args`. Unknown tools are writes.
pub fn external_may_call(name: &str, args: &Value) -> bool {
    match name {
        "browser_tabs" => args.get("action").and_then(Value::as_str) == Some("list"),
        _ => READ_TOOLS.contains(&name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn read_tools_are_allowed() {
        for name in [
            "list_requests",
            "get_request",
            "browser_snapshot",
            "dom_extract",
        ] {
            assert!(external_may_call(name, &json!({})), "{name}");
        }
    }

    #[test]
    fn write_tools_are_refused() {
        for name in [
            "browser_click",
            "browser_navigate",
            "browser_evaluate",
            "console_eval",
            "replay_request",
            "cookie_set",
            "finding_add",
            "run_steps",
            "tool_profile_set",
        ] {
            assert!(!external_may_call(name, &json!({})), "{name}");
        }
    }

    #[test]
    fn unknown_tools_count_as_writes() {
        assert!(!is_classified("brand_new_tool"));
        assert!(!external_may_call("brand_new_tool", &json!({})));
    }

    #[test]
    fn browser_tabs_is_a_read_for_list_only() {
        assert!(external_may_call(
            "browser_tabs",
            &json!({ "action": "list" })
        ));
        for args in [
            json!({ "action": "select", "index": 0 }),
            json!({ "action": "open", "url": "https://example.com" }),
            json!({ "action": "LIST" }),
            json!({ "action": ["list"] }),
            json!({}),
            json!(null),
        ] {
            assert!(!external_may_call("browser_tabs", &args), "{args}");
        }
    }

    #[test]
    fn secret_reads_need_approval() {
        for name in [
            "cookie_list",
            "auth_dump",
            "local_storage_get",
            "session_storage_get",
            // Starts the webcrack program, which an outside caller may not do.
            "deobfuscate_script",
        ] {
            assert!(APPROVAL_TOOLS.contains(&name), "{name}");
            assert!(!READ_TOOLS.contains(&name), "{name}");
            assert!(is_classified(name));
            assert!(!external_may_call(name, &json!({})), "{name}");
        }
    }

    #[test]
    fn no_tool_is_in_both_lists_or_listed_twice() {
        let mut all: Vec<&str> = READ_TOOLS
            .iter()
            .chain(APPROVAL_TOOLS)
            .chain(WRITE_TOOLS)
            .copied()
            .collect();
        let count = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), count, "a tool is listed twice");
    }
}
