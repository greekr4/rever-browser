//! Port of `src/renderer/src/ai/format-error.ts` — pure error-text formatting for chat turns.

/// `msg` is the error's message: the TypeScript took an `unknown` and read
/// `e.message` or `String(e)`, which in Rust is the caller's `err.to_string()`.
pub fn format_connection_error(msg: &str) -> String {
    if msg.contains("ENOENT") || msg.contains("spawn") {
        return format!("Agent binary not found. Check your PATH. ({msg})");
    }
    if msg.contains("timeout") || msg.contains("Timeout") {
        return "ACP server did not respond in time.".to_string();
    }
    // `/rate limit/i` without the `u` flag folds ASCII letters only.
    if msg.to_ascii_lowercase().contains("rate limit") {
        // claude-agent-acp reports an unavailable model (e.g. sonnet[1m] on an
        // account without 1M-context / extra-usage access) as a bare
        // "API Error: Rate limit reached". Say what to do about it.
        return format!(
            "{msg}. The selected model may not be available on this account (1M-context models need extra-usage access) — switch model or wait and retry."
        );
    }
    msg.to_string()
}

/// When a codex turn failed because the chosen model is not in the ChatGPT account's
/// accessible catalog, the model id named in the error (empty if it could not be read).
/// `None` for any other failure. The picker should then drop that model and fall back to
/// an accessible one. Codex reports this as `code: model_not_found` /
/// `subreason: model_not_in_accessible_catalog`, with a message like
/// "The 'gpt-6-luna' model is not supported when using Codex with a ChatGPT account."
pub fn inaccessible_model(msg: &str) -> Option<String> {
    let lower = msg.to_ascii_lowercase();
    let detected = lower.contains("model_not_in_accessible_catalog")
        || lower.contains("not supported when using codex")
        || (lower.contains("model_not_found") && lower.contains("accessible"));
    if !detected {
        return None;
    }
    // The id is the first single-quoted token: "The 'gpt-6-luna' model is not supported".
    let id = msg
        .split_once('\'')
        .and_then(|(_, rest)| rest.split_once('\''))
        .map(|(id, _)| id.to_owned())
        .unwrap_or_default();
    Some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_error_appends_model_unavailable_hint() {
        let out = format_connection_error("Internal error: API Error: Rate limit reached");
        assert!(out.contains("Rate limit reached"));
        assert!(out.contains("switch model"));
    }

    #[test]
    fn enoent_becomes_missing_binary_hint() {
        assert!(format_connection_error("spawn claude-agent-acp ENOENT").contains("not found"));
    }

    #[test]
    fn other_messages_are_returned_as_is() {
        assert_eq!(format_connection_error("boom"), "boom");
    }

    #[test]
    fn inaccessible_model_is_detected_and_its_id_read() {
        let err = r#"{"error":{"message":"The 'gpt-6-luna' model is not supported when using Codex with a ChatGPT account.","code":"model_not_found","subreason":"model_not_in_accessible_catalog"}}"#;
        assert_eq!(inaccessible_model(err), Some("gpt-6-luna".to_owned()));
        // Detected even when only the subreason survives, with no readable id.
        assert_eq!(
            inaccessible_model("turn failed: model_not_in_accessible_catalog"),
            Some(String::new())
        );
    }

    #[test]
    fn inaccessible_model_ignores_unrelated_failures() {
        assert_eq!(inaccessible_model("API Error: Rate limit reached"), None);
        assert_eq!(inaccessible_model("the agent exited (1)"), None);
        // model_not_found alone (a plain typo'd id) is not the accessible-catalog case.
        assert_eq!(inaccessible_model("model_not_found: 'gpt-9'"), None);
    }

    // Not in the TypeScript test file: the timeout branch and the branch order.
    #[test]
    fn timeout_becomes_slow_response_hint_and_spawn_matches_first() {
        assert_eq!(
            format_connection_error("Request Timeout"),
            "ACP server did not respond in time."
        );
        assert_eq!(
            format_connection_error("spawn timeout"),
            "Agent binary not found. Check your PATH. (spawn timeout)"
        );
    }
}
