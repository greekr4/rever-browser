//! Port of `src/renderer/src/ai/provider-notice.ts` — detects the model provider's
//! safeguard / model-fallback notice.
//!
//! The ACP agent streams the notice as plain `agent_message_chunk` text — there is
//! no structured stopReason for it (unlike a hard 'refusal'). The transport runs
//! this on the turn's full accumulated text at finish (not per-delta: the notice is
//! split across chunk boundaries mid-stream) to surface a distinct UI banner instead
//! of letting the notice blend into the answer.
//!
//! Matched against the stable phrasing the Claude Agent SDK emits, e.g.
//!   "Fable 5.1's safeguards stopped the response above …"
//!   "Model fallback: claude-fable-5-1 declined this request (cyber); retried …"
//!   "Opus 4.8's safeguards flagged this message."
//! Kept conservative (two-token signatures) so ordinary prose that merely
//! mentions "safeguards" or "fallback" does not trip it.
//!
//! The three TypeScript patterns are matched by hand rather than with the regex
//! crate: its `\s`, `\b` and case folding are Unicode-aware, and it counts the
//! `{0,120}` gap in code points where JavaScript counts UTF-16 units.

use serde_json::Value;

use crate::is_js_whitespace;

const MODEL_FALLBACK: &str = "model fallback";
const DECLINED: &str = "declined this request";

/// JavaScript's `\w` without the `u` flag.
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Start offsets of `phrase` with a `\b` on both sides. The phrases start and end
/// with a letter, so a boundary is simply "no word character next to it".
fn bounded<'a>(text: &'a str, phrase: &'a str) -> impl Iterator<Item = usize> + 'a {
    text.match_indices(phrase).filter_map(move |(at, _)| {
        let before = text[..at].bytes().next_back();
        let after = text[at + phrase.len()..].bytes().next();
        (!before.is_some_and(is_word_byte) && !after.is_some_and(is_word_byte)).then_some(at)
    })
}

/// `[\s\S]{0,max}?` between two matches, counted in UTF-16 units like JavaScript.
fn gap_fits(gap: &str, max: usize) -> bool {
    gap.encode_utf16().take(max + 1).count() <= max
}

/// `/safeguards?\s+(?:stopped|flagged)\b/`
fn safeguard_stopped(text: &str) -> bool {
    text.match_indices("safeguard").any(|(at, word)| {
        let rest = &text[at + word.len()..];
        let rest = rest.strip_prefix('s').unwrap_or(rest);
        let verb = rest.trim_start_matches(is_js_whitespace);
        verb.len() < rest.len()
            && ["stopped", "flagged"].iter().any(|v| {
                verb.strip_prefix(v)
                    .is_some_and(|tail| !tail.bytes().next().is_some_and(is_word_byte))
            })
    })
}

/// `/\bmodel fallback\b[\s\S]{0,120}?\bdeclined this request\b/`
fn fallback_declined(text: &str) -> bool {
    bounded(text, MODEL_FALLBACK).any(|at| {
        let from = at + MODEL_FALLBACK.len();
        let rest = &text[from..];
        bounded(rest, DECLINED)
            .next()
            .is_some_and(|declined| gap_fits(&rest[..declined], 120))
    })
}

/// `/\bdeclined this request\b[\s\S]{0,40}?\(cyber\)/`
fn declined_cyber(text: &str) -> bool {
    bounded(text, DECLINED).any(|at| {
        let rest = &text[at + DECLINED.len()..];
        rest.find("(cyber)")
            .is_some_and(|cyber| gap_fits(&rest[..cyber], 40))
    })
}

pub fn detect_safeguard_notice(text: Option<&str>) -> bool {
    let Some(text) = text.filter(|text| !text.is_empty()) else {
        return false;
    };
    // The `i` flag without `u` folds ASCII letters only, and every pattern is ASCII.
    let text = text.to_ascii_lowercase();
    safeguard_stopped(&text) || fallback_declined(&text) || declined_cyber(&text)
}

/// A message Claude's safeguards refused, as the Claude Code CLI reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Refusal {
    /// What the safeguards took it for (`cyber`), when they said it.
    pub category: Option<String>,
    /// The model that answers in the session from then on, when the CLI changed it.
    pub model: Option<String>,
}

/// The refusal a line of the CLI's stream reports. One refusal can take several lines: a
/// notice in words, the change of the model, and a result that ends on the refusal.
pub fn refusal_of(message: &Value) -> Option<Refusal> {
    // The stream writes snake_case and the transcript on disk camelCase.
    let text = |names: [&str; 2]| {
        names
            .iter()
            .find_map(|name| message[*name].as_str())
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    };
    let kind = message["type"].as_str()?;
    let refused = match message["subtype"].as_str().unwrap_or_default() {
        "model_refusal_fallback" | "model_refusal_no_fallback" => kind == "system",
        "informational" => kind == "system" && detect_safeguard_notice(message["content"].as_str()),
        _ => kind == "result" && message["stop_reason"] == "refusal",
    };
    refused.then(|| Refusal {
        category: text(["api_refusal_category", "apiRefusalCategory"]),
        model: text(["fallback_model", "fallbackModel"]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_refusal_names_its_category_and_the_model_that_goes_on() {
        let named = Some(Refusal {
            category: Some("cyber".into()),
            model: Some("claude-opus-4-8".into()),
        });
        let bare = Some(Refusal::default());
        let cases = [
            (
                json!({ "type": "system", "subtype": "model_refusal_fallback",
                    "original_model": "claude-opus-5-6", "fallback_model": "claude-opus-4-8",
                    "api_refusal_category": "cyber" }),
                named.clone(),
            ),
            (
                json!({ "type": "system", "subtype": "model_refusal_fallback",
                    "originalModel": "claude-opus-5-6", "fallbackModel": "claude-opus-4-8",
                    "apiRefusalCategory": "cyber" }),
                named,
            ),
            (
                json!({ "type": "system", "subtype": "model_refusal_no_fallback",
                    "original_model": "claude-opus-5-6", "api_refusal_category": null }),
                bare.clone(),
            ),
            (
                json!({ "type": "system", "subtype": "informational",
                    "content": "Opus 5.6's safeguards stopped the response above" }),
                bare.clone(),
            ),
            (
                json!({ "type": "result", "subtype": "success", "stop_reason": "refusal" }),
                bare,
            ),
            (
                json!({ "type": "system", "subtype": "informational", "content": "Compacted" }),
                None,
            ),
            (
                json!({ "type": "result", "subtype": "success", "stop_reason": "end_turn" }),
                None,
            ),
            // A page the worker read is no notice of the CLI.
            (
                json!({ "type": "user", "content": "safeguards flagged this message" }),
                None,
            ),
        ];
        for (message, wanted) in cases {
            assert_eq!(refusal_of(&message), wanted, "{message}");
        }
    }

    #[test]
    fn detects_safeguard_stopped_response_notice() {
        assert!(detect_safeguard_notice(Some(
            "Fable 5.1's safeguards stopped the response above · continuing once with that noted"
        )));
    }

    #[test]
    fn detects_model_fallback_notice() {
        assert!(detect_safeguard_notice(Some(
            "Model fallback: claude-fable-5-1 declined this request (cyber); retried with claude-opus-4-8."
        )));
    }

    #[test]
    fn detects_safeguards_flagged_this_message_notice() {
        assert!(detect_safeguard_notice(Some(
            "Opus 4.8's safeguards flagged this message."
        )));
    }

    #[test]
    fn detects_notice_mixed_into_answer_body() {
        let mixed = "Sure, here is what I found.\n\nModel fallback: claude-fable-5-1 declined this request (cyber); retried with claude-opus-4-8.\n\nThe endpoint is /api/v2/search.";
        assert!(detect_safeguard_notice(Some(mixed)));
    }

    #[test]
    fn ignores_ordinary_answer() {
        assert!(!detect_safeguard_notice(Some(
            "The login endpoint is POST /api/auth with a bearer token."
        )));
    }

    #[test]
    fn ignores_sentence_merely_mentioning_safeguard() {
        assert!(!detect_safeguard_notice(Some(
            "You could add a safeguard here to validate the input before sending."
        )));
    }

    #[test]
    fn empty_input_is_false() {
        assert!(!detect_safeguard_notice(Some("")));
        // undefined and null both arrive as None.
        assert!(!detect_safeguard_notice(None));
    }

    // The cases below are not in the TypeScript test file: they pin the regex
    // details the hand-written matcher has to reproduce.

    #[test]
    fn word_boundary_and_whitespace_rules_match_regex() {
        assert!(detect_safeguard_notice(Some("SAFEGUARD\u{FEFF}Flagged.")));
        assert!(!detect_safeguard_notice(Some("safeguards stoppedx")));
        assert!(!detect_safeguard_notice(Some("safeguardsstopped")));
        // U+0085 is whitespace for Rust but not for JavaScript's \s.
        assert!(!detect_safeguard_notice(Some("safeguards\u{85}stopped")));
        // A non-ASCII letter is not a word character, so the boundary holds.
        assert!(detect_safeguard_notice(Some("safeguards stopped가")));
        assert!(!detect_safeguard_notice(Some(
            "remodel fallback: x declined this request"
        )));
    }

    #[test]
    fn gap_limit_counts_utf16_units() {
        let within = format!("model fallback {} declined this request", "a".repeat(118));
        let beyond = format!("model fallback {} declined this request", "a".repeat(119));
        assert!(detect_safeguard_notice(Some(&within)));
        assert!(!detect_safeguard_notice(Some(&beyond)));

        // An astral character is two UTF-16 units: 20 of them fill the 40 allowed.
        let cyber = |gap: &str| format!("it declined this request{gap}(cyber)");
        assert!(detect_safeguard_notice(Some(&cyber(&"😀".repeat(20)))));
        assert!(!detect_safeguard_notice(Some(&cyber(
            &("😀".repeat(20) + "a")
        ))));
    }

    // Checked against the TypeScript with bun.
    #[test]
    fn handles_matches_restarting_later_and_ascii_only_case_folding() {
        // "undeclined" has no boundary, but the bounded phrase after it is in reach.
        assert!(detect_safeguard_notice(Some(
            "model fallback: undeclined this request then it declined this request"
        )));
        // The first "model fallback" is too far away; the second one matches.
        assert!(detect_safeguard_notice(Some(&format!(
            "model fallback {} model fallback: declined this request",
            "a".repeat(300)
        ))));
        assert!(detect_safeguard_notice(Some(&format!(
            "declined this request {} declined this request (cyber)",
            "y".repeat(50)
        ))));
        // No leading \b on the first pattern.
        assert!(detect_safeguard_notice(Some("xsafeguards stopped")));
        // U+200B is not \s, and "ſ" does not fold to "s" without the u flag.
        assert!(!detect_safeguard_notice(Some("safeguards\u{200B}stopped")));
        assert!(!detect_safeguard_notice(Some("ſafeguards stopped")));
        assert!(!detect_safeguard_notice(Some("safeguards ſtopped")));
    }
}
