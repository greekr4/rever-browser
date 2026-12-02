//! The user-facing target scope: host/path glob rules with an include list and
//! an exclude list, Burp-style.
//!
//! This is the one shared scope the Scope editor writes, the Traffic panel's
//! "in-scope only" filter reads, and — via [`crate::scope::set_scope`], which the
//! editor feeds the include hosts into — the Red Team fence honors. Keeping both
//! consumers derived from one stored scope is why there is a single source here.
//!
//! A rule is a glob matched case-insensitively. `*` stands for any run of
//! characters (including `/`) and `?` for one. A rule with no `/` matches the
//! host; one with a `/` matches `host` + path. A bare host with no wildcard
//! ("example.com") also covers its subdomains, as a Burp host scope does.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::lock;

/// The include and exclude rule lists. An empty include list means no scope is
/// enforced: every URL is in scope, as before the user set one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRules {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl ScopeRules {
    /// Whether `url` is in scope: inside an include rule and outside every
    /// exclude rule. With no include rules, everything is in scope.
    pub fn contains(&self, url: &str) -> bool {
        if self.include.is_empty() {
            return true;
        }
        let Some((host, host_path)) = targets(url) else {
            // An unparseable target can't be placed; don't hide it from a filter.
            return true;
        };
        if self
            .exclude
            .iter()
            .any(|rule| rule_matches(rule, &host, &host_path))
        {
            return false;
        }
        self.include
            .iter()
            .any(|rule| rule_matches(rule, &host, &host_path))
    }

    /// The hostnames of the include rules, for the existing registrable-domain
    /// fence ([`crate::scope::set_scope`]). A rule's host is its part before the
    /// first `/`, with a leading `*.` or `*` wildcard dropped.
    pub fn include_hosts(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for rule in &self.include {
            let host = rule_host(rule);
            if !host.is_empty() && !out.contains(&host) {
                out.push(host);
            }
        }
        out
    }
}

/// Split an editor line into rules: whitespace- or comma-separated, trimmed,
/// lowercased, de-duplicated. Empty tokens are dropped.
pub fn parse_list(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in text.split([',', ' ', '\t', '\n', '\r']) {
        let token = token.trim().to_lowercase();
        if !token.is_empty() && !out.contains(&token) {
            out.push(token);
        }
    }
    out
}

/// The host part of a rule: before the first `/`, without a `*.`/`*` prefix.
fn rule_host(rule: &str) -> String {
    let before_path = rule.split('/').next().unwrap_or("").trim();
    let host = before_path
        .strip_prefix("*.")
        .or_else(|| before_path.strip_prefix('*'))
        .unwrap_or(before_path);
    host.to_lowercase()
}

/// `host` and `host` + path (no query/fragment) for a URL, both lowercased.
fn targets(url: &str) -> Option<(String, String)> {
    let parsed = Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_lowercase();
    let host_path = format!("{host}{}", parsed.path());
    Some((host, host_path))
}

fn rule_matches(rule: &str, host: &str, host_path: &str) -> bool {
    let rule = rule.trim().to_lowercase();
    if rule.is_empty() {
        return false;
    }
    let (pattern, target) = if rule.contains('/') {
        (rule.as_str(), host_path)
    } else {
        (rule.as_str(), host)
    };
    if glob_match(pattern, target) {
        return true;
    }
    // A bare host with no wildcard also covers its subdomains.
    if !rule.contains('/') && !rule.contains(['*', '?']) {
        return host == rule || host.ends_with(&format!(".{rule}"));
    }
    false
}

/// Case-sensitive (callers lowercase first) glob with `*` = any run, `?` = one
/// character. Linear with backtracking only on `*`, so pathological patterns
/// cost O(n·m) at worst — fine for the short rules a scope holds.
fn glob_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while t < txt.len() {
        if p < pat.len() && (pat[p] == '?' || pat[p] == txt[t]) {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == '*' {
            star = Some(p);
            mark = t;
            p += 1;
        } else if let Some(sp) = star {
            p = sp + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == '*' {
        p += 1;
    }
    p == pat.len()
}

static RULES: Mutex<ScopeRules> = Mutex::new(ScopeRules {
    include: Vec::new(),
    exclude: Vec::new(),
});

pub fn set_rules(rules: ScopeRules) {
    *lock(&RULES) = rules;
}

pub fn get_rules() -> ScopeRules {
    lock(&RULES).clone()
}

pub fn clear_rules() {
    *lock(&RULES) = ScopeRules::default();
}

/// Whether a scope is enforced (has at least one include rule).
pub fn enabled() -> bool {
    !lock(&RULES).include.is_empty()
}

/// Whether `url` is in the current shared scope. With no scope set, true.
pub fn url_in_scope(url: &str) -> bool {
    lock(&RULES).contains(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isolated;

    fn rules(include: &[&str], exclude: &[&str]) -> ScopeRules {
        ScopeRules {
            include: include.iter().map(|s| s.to_string()).collect(),
            exclude: exclude.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn empty_scope_lets_everything_through() {
        let scope = ScopeRules::default();
        assert!(scope.contains("https://anything.test/x"));
    }

    #[test]
    fn bare_host_matches_itself_and_subdomains_only() {
        let scope = rules(&["example.com"], &[]);
        assert!(scope.contains("https://example.com/"));
        assert!(scope.contains("https://api.example.com/v1"));
        assert!(!scope.contains("https://notexample.com/"));
        assert!(!scope.contains("https://example.com.evil.test/"));
    }

    #[test]
    fn wildcard_host_glob_matches() {
        let scope = rules(&["*.example.com"], &[]);
        assert!(scope.contains("https://api.example.com/"));
        // "*.example.com" needs a label before the dot, so the apex does not match.
        assert!(!scope.contains("https://example.com/"));
        assert!(!scope.contains("https://other.test/"));
    }

    #[test]
    fn path_glob_matches_host_and_path() {
        let scope = rules(&["api.example.com/v1/*"], &[]);
        assert!(scope.contains("https://api.example.com/v1/orders"));
        assert!(!scope.contains("https://api.example.com/v2/orders"));
    }

    #[test]
    fn exclude_overrides_include() {
        let scope = rules(&["example.com"], &["example.com/logout*"]);
        assert!(scope.contains("https://example.com/home"));
        assert!(!scope.contains("https://example.com/logout?all=1"));
    }

    #[test]
    fn include_hosts_strips_wildcards_and_paths() {
        let scope = rules(&["*.example.com", "api.other.io/v1/*", "example.com"], &[]);
        assert_eq!(
            scope.include_hosts(),
            ["example.com", "api.other.io", "example.com"]
                .into_iter()
                // de-dup keeps the first "example.com"; the second is dropped.
                .take(2)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn parse_list_splits_trims_lowercases_and_dedups() {
        assert_eq!(
            parse_list("  Example.com,  api.example.com\n*.cdn.test  example.com "),
            ["example.com", "api.example.com", "*.cdn.test"]
        );
        assert!(parse_list("   ").is_empty());
    }

    #[test]
    fn glob_star_and_question_mark() {
        assert!(glob_match("a*c", "abbbc"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("a*", "a"));
    }

    #[test]
    fn global_state_round_trips() {
        let _clean = isolated(clear_rules);
        assert!(!enabled());
        assert!(url_in_scope("https://whatever.test/"));
        set_rules(rules(&["example.com"], &[]));
        assert!(enabled());
        assert!(url_in_scope("https://api.example.com/x"));
        assert!(!url_in_scope("https://evil.test/x"));
        assert_eq!(get_rules().include, ["example.com"]);
    }

    #[test]
    fn unparseable_url_is_not_hidden() {
        let scope = rules(&["example.com"], &[]);
        assert!(scope.contains("not a url"));
    }
}
