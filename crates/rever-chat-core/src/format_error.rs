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

/// Why a turn brought no whole answer, read from the words the agent ended it with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TurnTrouble {
    /// Not signed in, or the key is missing or was refused.
    SignIn,
    /// The account has nothing left to pay with.
    Credit,
    /// A usage or rate limit, and when it opens again in the agent's words, if it said so.
    Limit(Option<String>),
    /// The conversation does not fit into the model.
    TooLong,
    /// The answer ends at the model's output limit.
    Cut,
    /// The agent used up the steps it takes for one message.
    Steps,
    Refused,
    /// The provider's server is overloaded or failed.
    Busy,
    /// The connection could not be made, or ended before the answer did.
    Connection,
    /// Something else: only the agent's own words say it.
    Other,
}

/// Why a turn that stopped for this `reason` is no whole answer, in words [`turn_trouble`]
/// knows. `None` for a normal end. The reasons are those of ACP and the Messages API and
/// the finish reasons of the Chat Completions providers.
pub fn unfinished(reason: &str) -> Option<&'static str> {
    Some(match reason {
        "max_tokens" | "length" => "the reply hit the output limit",
        "max_turn_requests" => "the agent reached its limit of steps for one message",
        "refusal" | "content_filter" | "sensitive" => "the model declined this request",
        "model_context_window_exceeded" => "the conversation is too long for the model",
        "insufficient_system_resource" => "the server is overloaded",
        "network_error" | "aborted" => "the connection broke before the end of the reply",
        _ => return None,
    })
}

/// The first group that fits decides, so a group stands before the ones whose words its
/// messages can hold too: "check your plan and billing details" comes with a 429.
static TROUBLES: [(TurnTrouble, &[&str]); 9] = [
    (
        TurnTrouble::Refused,
        &[
            "declined this request",
            "usage policy",
            "content filtering policy",
            "content_filter",
            "can't help with this",
        ],
    ),
    (
        TurnTrouble::Credit,
        &[
            "credit balance",
            "usage credits",
            "insufficient balance",
            "insufficient_quota",
            "billing details",
            "402",
        ],
    ),
    (
        TurnTrouble::TooLong,
        &[
            "is too long",
            "context window",
            "context length",
            "context limit",
            "maximum context",
            "request too large",
            "413",
        ],
    ),
    (
        TurnTrouble::Cut,
        &["output limit", "output token maximum", "max_output_tokens"],
    ),
    (
        TurnTrouble::Steps,
        &["limit of steps", "maximum number of turns", "max_turns"],
    ),
    (
        TurnTrouble::SignIn,
        &[
            "not signed in",
            "not logged in",
            "please run /login",
            "login expired",
            "sign in again",
            "failed to authenticate",
            "authentication required",
            "invalid api key",
            "api key set",
            "401",
        ],
    ),
    (
        TurnTrouble::Busy,
        &[
            "overloaded",
            "at capacity",
            "high load",
            "temporarily limiting",
            "500",
            "502",
            "503",
            "504",
            "529",
        ],
    ),
    (
        TurnTrouble::Limit(None),
        &[
            "usage limit",
            "rate limit",
            "limit reached",
            "hit your",
            "quota exceeded",
            "429",
        ],
    ),
    (
        TurnTrouble::Connection,
        &[
            "unable to connect",
            "error sending request",
            "error decoding response body",
            "connection broke",
            "connection closed",
            "connection error",
            "connection lost",
            "stream disconnected",
            "mid-response",
        ],
    ),
];

/// What the words of a failed turn say about its cause.
pub fn turn_trouble(msg: &str) -> TurnTrouble {
    let text = msg.to_ascii_lowercase();
    let written = |word: &&str| word.parse::<u16>().is_err() && text.contains(*word);
    // The words of a limit say more than the number beside them.
    let limited = TROUBLES.iter().any(|(trouble, words)| {
        matches!(trouble, TurnTrouble::Limit(_)) && words.iter().any(written)
    });
    let status = status_in(&text).filter(|_| !limited);
    let says =
        |word: &&str| written(word) || status.is_some_and(|status| word.parse() == Ok(status));
    match TROUBLES.iter().find(|(_, words)| words.iter().any(says)) {
        Some((TurnTrouble::Limit(_), _)) => TurnTrouble::Limit(opens_again(msg)),
        Some((trouble, _)) => trouble.clone(),
        None => TurnTrouble::Other,
    }
}

/// The HTTP status that `text`, in lower case, names as one: behind "answered", "API Error:",
/// "HTTP" or "status", or in brackets at the start. The numbers of "Limit 500, Used 500" are none.
fn status_in(text: &str) -> Option<u16> {
    // What stands before the number in "HTTP/1.1 429", "status code: 429", "HTTP status client
    // error (401 Unauthorized)" and "API Error: Request rejected (429)".
    const BETWEEN: [&str; 12] = [
        "0", "1", "2", "client", "code", "error", "is", "rejected", "repeated", "request",
        "server", "status",
    ];
    let words: Vec<&str> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let status = |words: &[&str]| {
        let word = words.iter().find(|word| !BETWEEN.contains(word))?;
        word.parse().ok().filter(|n: &u16| (400..600).contains(n))
    };
    let named = (0..words.len()).find_map(|i| {
        let names = matches!(words[i], "answered" | "http" | "status")
            || words[i] == "error" && i > 0 && words[i - 1] == "api";
        names.then(|| status(&words[i + 1..])).flatten()
    });
    named.or_else(|| {
        text.starts_with(['(', '['])
            .then(|| status(&words))
            .flatten()
    })
}

/// When a limit opens again, as the agent wrote it: "3:45pm", "in 2 hours 5 minutes".
fn opens_again(msg: &str) -> Option<String> {
    let text = msg.to_ascii_lowercase();
    ["resets ", "reset at ", "try again "]
        .iter()
        .filter_map(|word| Some(&msg[text.find(word)? + word.len()..]))
        .find_map(|rest| {
            let ends = ["\n", " · ", ". ", "; ", ", or "];
            let end = ends.iter().filter_map(|end| rest.find(end)).min();
            let mut when = &rest[..end.unwrap_or(rest.len())];
            if let Some((inside, _)) = when.split_once(')')
                && !inside.contains('(')
            {
                when = inside;
            }
            let when = when.trim().trim_end_matches('.');
            // "try again later" names no time, and a long rest is no time either.
            (when.contains(|c: char| c.is_ascii_digit()) && when.chars().count() <= 40)
                .then(|| when.to_owned())
        })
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

    #[test]
    fn a_turn_that_ended_badly_is_told_by_the_words_the_agents_use() {
        use TurnTrouble::*;
        let limit = |when: &str| Limit(Some(when.to_owned()));
        let cases = [
            // Claude Code, as its documentation of errors lists them.
            ("Not logged in · Please run /login", SignIn),
            ("Login expired · Please run /login", SignIn),
            ("API Error: 401 Invalid authentication credentials", SignIn),
            (
                "You've hit your session limit · resets 3:45pm",
                limit("3:45pm"),
            ),
            (
                "You've hit your weekly limit · resets Mon 12:00am",
                limit("Mon 12:00am"),
            ),
            (
                "You've hit your limit · resets 3pm (Asia/Seoul)",
                limit("3pm (Asia/Seoul)"),
            ),
            (
                "spend limit reached (daily; resets 2026-08-09 00:00 UTC)",
                limit("2026-08-09 00:00 UTC"),
            ),
            ("You've hit your monthly spend limit", Limit(None)),
            (
                "API Error: Request rejected (429) · [1302][Rate limit reached]",
                Limit(None),
            ),
            ("Credit balance is too low", Credit),
            ("Prompt is too long", TooLong),
            (
                "Context limit reached · /compact or /clear to continue",
                TooLong,
            ),
            ("API Error: Repeated 529 Overloaded errors", Busy),
            ("API Error: 500 Internal server error", Busy),
            (
                "Server is temporarily limiting requests (not your usage limit)",
                Busy,
            ),
            ("API Error: Unable to connect to API", Connection),
            (
                "Claude's response exceeded the 32000 output token maximum",
                Cut,
            ),
            (
                "Claude Code is unable to respond to this request, which appears to violate our Usage Policy",
                Refused,
            ),
            // Codex.
            ("Authentication required", SignIn),
            (
                "You've hit your usage limit. Upgrade to Plus to continue using Codex (https://a.test), or try again in 3 hours 12 minutes.",
                limit("in 3 hours 12 minutes"),
            ),
            (
                "Codex ran out of room in the model's context window. Start a new thread",
                TooLong,
            ),
            (
                "Selected model is at capacity. Please try a different model.",
                Busy,
            ),
            ("stream disconnected before completion", Connection),
            (
                "stream disconnected before completion: Incomplete response returned, reason: content_filter",
                Refused,
            ),
            // The providers by key.
            (
                "No OpenAI API key set. Add one in the model picker.",
                SignIn,
            ),
            (
                "OpenAI answered 401 Unauthorized: Incorrect API key provided: sk-***",
                SignIn,
            ),
            (
                "OpenAI answered 429 Too Many Requests: Rate limit reached for gpt-4o: Limit 30000, Used 29401. Please try again in 1.5s. Visit https://a.test",
                limit("in 1.5s"),
            ),
            (
                "OpenAI answered 429 Too Many Requests: You exceeded your current quota, please check your plan and billing details.",
                Credit,
            ),
            (
                "DeepSeek answered 402 Payment Required: Insufficient Balance",
                Credit,
            ),
            (
                "Anthropic answered 400 Bad Request: prompt is too long: 205429 tokens > 200000 maximum",
                TooLong,
            ),
            (
                "GLM answered 429 Too Many Requests: try again later",
                Limit(None),
            ),
            (
                "OpenAI answered 429 Too Many Requests: Rate limit reached on requests per min (RPM): Limit 500, Used 500, Requested 1. Please try again in 120ms.",
                limit("in 120ms"),
            ),
            (
                "You've hit your usage limit. Try again at Dec 30th, 2026 3:45 PM.",
                limit("at Dec 30th, 2026 3:45 PM"),
            ),
            // The numbers of a limit are no status, and its words say more than one.
            (
                "OpenAI: Rate limit reached on requests per min (RPM): Limit 500, Used 500, Requested 1. Please try again in 120ms.",
                limit("in 120ms"),
            ),
            (
                "API Error: 503 Usage limit reached, resets 3pm",
                limit("3pm"),
            ),
            ("The tool wrote 500 of 502 rows and ended", Other),
            ("No answer from http://localhost:503/v1 in 429 ms", Other),
            // Where a status stands.
            ("OpenAI answered 503 Service Unavailable", Busy),
            ("HTTP/1.1 401 Unauthorized", SignIn),
            ("unexpected status 429 Too Many Requests", Limit(None)),
            ("request failed, status code: 502", Busy),
            (
                "HTTP status client error (401 Unauthorized) for url (https://a.test/500)",
                SignIn,
            ),
            ("API Error: Request rejected (429)", Limit(None)),
            ("[529] try later", Busy),
            // These name the sign-in or a quota and have another cause, which only they tell.
            (
                "Claude Opus is not available with the Claude Pro plan. Run /logout and /login for the plan to take effect.",
                Other,
            ),
            (
                "Your organization has disabled API key authentication · Unset ANTHROPIC_API_KEY",
                Other,
            ),
            (
                "Failed to refresh OAuth token: the disk that holds the config directory, or your disk quota on it, is full",
                Other,
            ),
            (
                "Claude Code CLI could not be started (claude: Resource temporarily unavailable (os error 35))",
                Other,
            ),
            // A number that only holds a status is none.
            ("request 14291 failed at 4015", Other),
            ("the agent opened no session", Other),
        ];
        for (words, trouble) in cases {
            assert_eq!(turn_trouble(words), trouble, "{words}");
        }
    }

    #[test]
    fn every_stop_reason_that_is_no_normal_end_has_its_cause() {
        use TurnTrouble::*;
        for (reason, trouble) in [
            ("max_tokens", Cut),
            ("length", Cut),
            ("max_turn_requests", Steps),
            ("refusal", Refused),
            ("content_filter", Refused),
            ("sensitive", Refused),
            ("model_context_window_exceeded", TooLong),
            ("insufficient_system_resource", Busy),
            ("network_error", Connection),
            ("aborted", Connection),
        ] {
            let why = unfinished(reason).unwrap_or_default();
            assert_eq!(turn_trouble(why), trouble, "{reason}: {why}");
        }
        for normal in [
            "end_turn",
            "stop",
            "tool_calls",
            "tool_use",
            "stop_sequence",
            "cancelled",
        ] {
            assert_eq!(unfinished(normal), None, "{normal}");
        }
    }
}
