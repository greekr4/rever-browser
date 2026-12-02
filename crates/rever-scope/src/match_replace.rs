//! Match & Replace: user-set rules that rewrite outgoing requests before they
//! are sent, Burp-style. Two kinds:
//!
//! * [`MatchKind::Header`] sets a request header (`pattern` is the header name,
//!   `replacement` its new value), optionally only on requests whose URL holds
//!   `url_filter`. Applied live to every outgoing request by the network request
//!   editor (`rever::intercept`), which also carries the Repeater's replays.
//! * [`MatchKind::Url`] replaces a substring of the request URL (`pattern` →
//!   `replacement`). Applied on the Repeater replay path, where the app builds
//!   the request URL itself; a live page fetch's URL is fixed by the engine
//!   before the header-only network editor runs, so a Url rule does not reach it.
//!
//! Like [`crate::scope_rules`], one process-wide list is the single source: the
//! editor writes it (and persists it to settings), and both consumers read it.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::lock;

/// What a rule matches on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchKind {
    /// Match a request header by name; set it to the replacement value.
    Header,
    /// Match a substring of the request URL; replace it with the replacement.
    Url,
}

/// One Match & Replace rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchReplaceRule {
    /// Off rules are kept but skipped, so one can be parked without deleting it.
    pub enabled: bool,
    pub kind: MatchKind,
    /// Header rule: the header name (matched case-insensitively). Url rule: the
    /// substring to find in the URL.
    pub pattern: String,
    /// Header rule: the value to set. Url rule: the substring to put in place.
    pub replacement: String,
    /// Header rule only: apply only when the request URL holds this substring.
    /// Empty means every request. Ignored by Url rules.
    #[serde(default)]
    pub url_filter: String,
}

/// The header changes the enabled Header rules make to a request to `url`, as
/// `(name, value)` pairs to set. A rule with an empty `pattern` is skipped.
pub fn apply_header_edits(rules: &[MatchReplaceRule], url: &str) -> Vec<(String, String)> {
    rules
        .iter()
        .filter(|rule| rule.enabled && rule.kind == MatchKind::Header)
        .filter(|rule| !rule.pattern.trim().is_empty())
        .filter(|rule| rule.url_filter.is_empty() || url.contains(&rule.url_filter))
        .map(|rule| (rule.pattern.trim().to_owned(), rule.replacement.clone()))
        .collect()
}

/// `url` after every enabled Url rule has replaced its substring, in list order.
/// A rule with an empty `pattern` is skipped (an empty find would splice the
/// replacement between every character).
pub fn apply_url(rules: &[MatchReplaceRule], url: &str) -> String {
    rules
        .iter()
        .filter(|rule| rule.enabled && rule.kind == MatchKind::Url)
        .filter(|rule| !rule.pattern.is_empty())
        .fold(url.to_owned(), |acc, rule| {
            acc.replace(&rule.pattern, &rule.replacement)
        })
}

static RULES: Mutex<Vec<MatchReplaceRule>> = Mutex::new(Vec::new());

pub fn set_rules(rules: Vec<MatchReplaceRule>) {
    *lock(&RULES) = rules;
}

pub fn get_rules() -> Vec<MatchReplaceRule> {
    lock(&RULES).clone()
}

pub fn clear_rules() {
    lock(&RULES).clear();
}

/// The header edits for `url` under the current rules; for the network editor.
pub fn header_edits(url: &str) -> Vec<(String, String)> {
    apply_header_edits(&lock(&RULES), url)
}

/// `url` rewritten under the current Url rules; for the Repeater replay path.
pub fn rewrite_url(url: &str) -> String {
    apply_url(&lock(&RULES), url)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(pattern: &str, value: &str, url_filter: &str) -> MatchReplaceRule {
        MatchReplaceRule {
            enabled: true,
            kind: MatchKind::Header,
            pattern: pattern.into(),
            replacement: value.into(),
            url_filter: url_filter.into(),
        }
    }

    fn url(pattern: &str, replacement: &str) -> MatchReplaceRule {
        MatchReplaceRule {
            enabled: true,
            kind: MatchKind::Url,
            pattern: pattern.into(),
            replacement: replacement.into(),
            url_filter: String::new(),
        }
    }

    #[test]
    fn header_rule_sets_its_value_on_every_request_when_no_filter() {
        let rules = [header("X-Token", "abc", "")];
        assert_eq!(
            apply_header_edits(&rules, "https://a.com/x"),
            [("X-Token".to_owned(), "abc".to_owned())]
        );
    }

    #[test]
    fn header_rule_with_url_filter_applies_only_to_matching_urls() {
        let rules = [header("Authorization", "Bearer t", "api.a.com")];
        assert_eq!(
            apply_header_edits(&rules, "https://api.a.com/v1"),
            [("Authorization".to_owned(), "Bearer t".to_owned())]
        );
        assert!(apply_header_edits(&rules, "https://cdn.a.com/img.png").is_empty());
    }

    #[test]
    fn disabled_rule_and_empty_pattern_are_skipped() {
        let off = MatchReplaceRule {
            enabled: false,
            ..header("X-A", "1", "")
        };
        let blank = header("   ", "2", "");
        assert!(apply_header_edits(&[off, blank], "https://a.com").is_empty());
    }

    #[test]
    fn only_header_rules_change_headers_and_only_url_rules_change_the_url() {
        let rules = [header("X-A", "1", ""), url("a.com", "b.com")];
        assert_eq!(apply_header_edits(&rules, "https://a.com").len(), 1);
        assert_eq!(apply_url(&rules, "https://a.com/x"), "https://b.com/x");
    }

    #[test]
    fn url_rules_apply_in_order_and_cover_host_and_path() {
        let rules = [url("//stage.a.com", "//prod.a.com"), url("/v1/", "/v2/")];
        assert_eq!(
            apply_url(&rules, "https://stage.a.com/v1/users"),
            "https://prod.a.com/v2/users"
        );
    }

    #[test]
    fn disabled_or_empty_url_rule_leaves_the_url_unchanged() {
        let off = MatchReplaceRule {
            enabled: false,
            ..url("a.com", "b.com")
        };
        let blank = url("", "x");
        let input = "https://a.com/x";
        assert_eq!(apply_url(&[off, blank], input), input);
    }

    #[test]
    fn global_store_round_trips_and_feeds_the_consumers() {
        clear_rules();
        assert!(get_rules().is_empty());
        set_rules(vec![header("X-Env", "test", ""), url("a.com", "b.com")]);
        assert_eq!(
            header_edits("https://a.com"),
            [("X-Env".to_owned(), "test".to_owned())]
        );
        assert_eq!(rewrite_url("https://a.com/x"), "https://b.com/x");
        clear_rules();
    }
}
