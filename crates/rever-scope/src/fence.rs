//! Port of `src/main/mcp/fence.ts` — the capture-not-send fence, P1 of
//! docs/feature-plan-red-team-ui-crawl.md.
//!
//! While a Red Team UI crawl holds the fence, a browser-originated request that
//! would change server state is answered with a synthetic 204 and recorded,
//! instead of reaching the server. The endpoint's shape is already captured by
//! Network.* (requestWillBeSent fires before Fetch.requestPaused), which is the
//! whole point; the server side stays untouched. Idempotent reads pass through.
//!
//! Blocked = any non-idempotent method, or an auth-invalidation path (logout /
//! revoke) at any method so a stray click can't log the scan out mid-run. Scope
//! is enforced by the caller — the decision here is method/path only. The hold
//! is ref-counted so parallel per-tab crawls can each take it; it lifts only
//! when the last releases.

use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::lock;
use crate::scope::{is_loopback_ipv4, scope_key};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FenceReason {
    Mutation,
    AuthInvalidation,
    /// The host the scope admitted resolves only to addresses no outbound
    /// request may reach (private ranges, cloud metadata, ...).
    ForbiddenIp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FenceBlock {
    pub method: String,
    pub url: String,
    /// Epoch milliseconds.
    pub ts: u64,
    pub reason: FenceReason,
}

const BLOCKS_CAP: usize = 1000;

struct State {
    holders: usize,
    /// Holders of the strict fence. It holds writes to any host and not only to the
    /// scope. An API scan takes it while model workers click through pages.
    strict: usize,
    blocks: VecDeque<FenceBlock>,
    // Extra lab targets — non-loopback hosts the user owns and has explicitly
    // marked safe to mutate (e.g. an authorized staging domain), via the
    // lab_target tool. Stored as scope_key()s so loopback-style entries are
    // port-specific; a bare host opens all its ports. Opt-in and off by default.
    lab_hosts: Vec<String>,
}

static STATE: Mutex<State> = Mutex::new(State {
    holders: 0,
    strict: 0,
    blocks: VecDeque::new(),
    lab_hosts: Vec::new(),
});

/// Loopback = your own machine, so mutating it during a red-team scan is safe and
/// expected (local dev app, a localhost CTF/benchmark). The fence steps aside for
/// loopback BY DEFAULT, so the red team CONFIRMS mutation-only vulns (SSTI,
/// SQLi/cmd-injection via POST, auth bypass) out of the box instead of stopping at
/// "candidate". Every non-loopback host stays fenced unless explicitly marked.
pub fn is_loopback_host(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    let hostname = parsed.host_str().unwrap_or("").to_lowercase();
    hostname == "localhost"
        || hostname.ends_with(".localhost")
        || hostname == "::1"
        || hostname == "[::1]"
        || is_loopback_ipv4(&hostname)
}

pub fn set_lab_hosts<S: AsRef<str>>(hosts: &[S]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for h in hosts {
        if let Some(key) = scope_key(h.as_ref())
            && !out.contains(&key)
        {
            out.push(key);
        }
    }
    lock(&STATE).lab_hosts = out.clone();
    out
}

pub fn get_lab_hosts() -> Vec<String> {
    lock(&STATE).lab_hosts.clone()
}

pub fn clear_lab_hosts() {
    lock(&STATE).lab_hosts.clear();
}

/// Whether `url`'s host was marked a disposable lab target (fence steps aside).
pub fn is_lab_host(url: &str) -> bool {
    let state = lock(&STATE);
    if state.lab_hosts.is_empty() {
        return false;
    }
    let Some(key) = scope_key(url) else {
        return false;
    };
    let bare = key.split(':').next().unwrap_or("");
    state.lab_hosts.contains(&key) || (bare != key && state.lab_hosts.iter().any(|h| h == bare))
}

const MUTATION_METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];

// Session-ending paths, blocked at any method. ASCII-only case folding, as in
// JavaScript's /i without the u flag.
static AUTH_INVALIDATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i-u)(?:^|[/._-])(?:logout|log-?off|sign-?out|signoff|revoke|deauth|unauth)(?:[/._?&=-]|$)",
    )
    .expect("built-in pattern compiles")
});

pub fn acquire_fence() {
    let mut state = lock(&STATE);
    if state.holders == 0 {
        state.blocks.clear(); // fresh ledger per crawl session
    }
    state.holders += 1;
}

pub fn release_fence() {
    let mut state = lock(&STATE);
    state.holders = state.holders.saturating_sub(1);
}

pub fn is_fence_active() -> bool {
    lock(&STATE).holders > 0
}

/// Hold writes to every host while model workers act on pages. A click can post to
/// a host outside the scope (a payment provider) and the plain fence lets that go.
/// The IP guard does not follow it: a LAN target would lose its own reads.
pub fn acquire_strict_fence() {
    let mut state = lock(&STATE);
    if state.holders == 0 && state.strict == 0 {
        state.blocks.clear();
    }
    state.strict += 1;
}

pub fn release_strict_fence() {
    let mut state = lock(&STATE);
    state.strict = state.strict.saturating_sub(1);
}

pub fn is_strict_fence_active() -> bool {
    lock(&STATE).strict > 0
}

/// Why the request hook answers this request with a 204 instead of sending it.
/// The plain fence holds writes inside an active scope. The strict fence holds
/// them anywhere. Loopback and lab hosts pass either way ([`fence_reason`]).
pub fn hold_reason(method: &str, url: &str) -> Option<FenceReason> {
    use crate::scope::{get_scope, scope_block_for_url};
    let scoped =
        is_fence_active() && get_scope().enabled && scope_block_for_url(Some(url)).is_none();
    if !scoped && !is_strict_fence_active() {
        return None;
    }
    fence_reason(method, url)
}

/// Whether this request mutates server state (so the fence must hold it).
pub fn fence_reason(method: &str, url: &str) -> Option<FenceReason> {
    // Disposable lab target (loopback by default, or explicitly marked): allow
    // mutations through so the red team can confirm the vuln.
    if is_loopback_host(url) || is_lab_host(url) {
        return None;
    }
    let parsed = Url::parse(url).ok();
    let path = parsed.as_ref().map_or(url, |u| u.path());
    if AUTH_INVALIDATION.is_match(path) {
        return Some(FenceReason::AuthInvalidation);
    }
    if MUTATION_METHODS.contains(&method.to_uppercase().as_str()) {
        return Some(FenceReason::Mutation);
    }
    None
}

/// The mass-send gate for the Intruder (대량 전송) and Sequencer tools. Unlike the
/// crawl fence above (which holds state-changing requests during a scan), this is
/// an always-on allowlist for tools that fire many crafted requests: a send may
/// leave only for a loopback host, a marked lab target, or a host inside an
/// ACTIVE scope. With no scope set, only loopback/lab pass, so a payload flood
/// never reaches an arbitrary public host. Returns a block message when refused,
/// `None` when the target is allowed.
pub fn active_send_block(url: &str) -> Option<String> {
    use crate::scope::{get_scope, scope_block_for_url};
    if is_loopback_host(url) || is_lab_host(url) {
        return None;
    }
    if !get_scope().enabled {
        return Some(format!(
            "Refusing to send to {url}: no active scope. This tool only reaches loopback, a lab target, or a host inside an active scope. Set a scope (스코프 편집) or mark a lab target first."
        ));
    }
    // Scope is active: the shared membership check decides (and names the scope
    // in its message when the host is outside it).
    scope_block_for_url(Some(url))
}

pub fn record_fence_block(method: &str, url: &str, reason: FenceReason) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let mut state = lock(&STATE);
    state.blocks.push_back(FenceBlock {
        method: method.to_string(),
        url: url.to_string(),
        ts,
        reason,
    });
    while state.blocks.len() > BLOCKS_CAP {
        state.blocks.pop_front();
    }
}

pub fn get_fence_blocks() -> Vec<FenceBlock> {
    lock(&STATE).blocks.iter().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isolated;

    fn reset() {
        // Drain any holders left by a test so the ref-count starts clean.
        while is_fence_active() {
            release_fence();
        }
        while is_strict_fence_active() {
            release_strict_fence();
        }
        clear_lab_hosts();
        crate::scope::clear_scope();
    }

    #[test]
    fn blocks_non_idempotent_methods_as_mutation() {
        let _clean = isolated(reset);
        for m in ["POST", "PUT", "PATCH", "DELETE", "post", "delete"] {
            assert_eq!(
                fence_reason(m, "https://x.test/api/items"),
                Some(FenceReason::Mutation)
            );
        }
    }

    #[test]
    fn lets_idempotent_reads_through() {
        let _clean = isolated(reset);
        for m in ["GET", "HEAD", "OPTIONS"] {
            assert_eq!(fence_reason(m, "https://x.test/api/items"), None);
        }
    }

    #[test]
    fn blocks_auth_invalidation_paths_regardless_of_method() {
        let _clean = isolated(reset);
        for url in [
            "https://x.test/logout",
            "https://x.test/auth/sign-out",
            "https://x.test/session/revoke",
        ] {
            assert_eq!(
                fence_reason("GET", url),
                Some(FenceReason::AuthInvalidation)
            );
        }
    }

    #[test]
    fn does_not_block_logout_like_substring_off_token_boundary() {
        let _clean = isolated(reset);
        assert_eq!(
            fence_reason("GET", "https://x.test/products/logouter-brand"),
            None
        );
    }

    #[test]
    fn loopback_lets_mutating_requests_through_by_default() {
        let _clean = isolated(reset);
        assert_eq!(fence_reason("POST", "http://localhost:1337/"), None);
        assert_eq!(fence_reason("POST", "http://127.0.0.1:5000/x"), None);
        assert_eq!(fence_reason("DELETE", "http://[::1]/api"), None);
    }

    #[test]
    fn blocks_non_loopback_hosts_by_default_and_passes_lab_target_hosts() {
        let _clean = isolated(reset);
        assert_eq!(
            fence_reason("POST", "https://staging.example.com/api"),
            Some(FenceReason::Mutation)
        );
        set_lab_hosts(&["https://staging.example.com/"]);
        assert_eq!(
            fence_reason("POST", "https://staging.example.com/api"),
            None
        );
        // Other external hosts that were not marked stay fenced.
        assert_eq!(
            fence_reason("POST", "https://x.test/api"),
            Some(FenceReason::Mutation)
        );
    }

    #[test]
    fn only_loopback_targets_are_true() {
        assert!(is_loopback_host("http://localhost:1337/"));
        assert!(is_loopback_host("http://127.0.0.1:8080/x"));
        assert!(is_loopback_host("http://[::1]:3000/"));
        assert!(is_loopback_host("https://app.localhost/"));
    }

    #[test]
    fn public_hosts_are_false() {
        assert!(!is_loopback_host("https://example.com/"));
        assert!(!is_loopback_host("https://127.0.0.1.evil.com/"));
        assert!(!is_loopback_host("not a url"));
    }

    #[test]
    fn manages_lab_host_list_with_set_get_clear() {
        let _clean = isolated(reset);
        assert_eq!(get_lab_hosts(), Vec::<String>::new());
        set_lab_hosts(&["http://localhost:1337/", "bad host"]);
        assert_eq!(get_lab_hosts(), ["localhost:1337"]);
        clear_lab_hosts();
        assert_eq!(get_lab_hosts(), Vec::<String>::new());
    }

    #[test]
    fn is_lab_host_matches_per_port() {
        let _clean = isolated(reset);
        set_lab_hosts(&["localhost:1337"]);
        assert!(is_lab_host("http://localhost:1337/path"));
        assert!(!is_lab_host("http://localhost:1338/"));
    }

    #[test]
    fn active_only_while_held_and_ref_counted() {
        let _clean = isolated(reset);
        assert!(!is_fence_active());
        acquire_fence();
        acquire_fence();
        assert!(is_fence_active());
        release_fence();
        assert!(is_fence_active()); // one holder still left
        release_fence();
        assert!(!is_fence_active());
    }

    #[test]
    fn active_send_allows_loopback_and_lab_but_blocks_public_without_scope() {
        let _clean = isolated(reset);
        crate::scope::clear_scope();
        // Loopback and lab targets always pass.
        assert_eq!(active_send_block("http://localhost:8080/x"), None);
        set_lab_hosts(&["https://staging.example.com/"]);
        assert_eq!(active_send_block("https://staging.example.com/api"), None);
        // A public host on another domain with no scope set is refused (no flood).
        let block = active_send_block("https://other-public.test/x").expect("blocked");
        assert!(block.contains("no active scope"));
        clear_lab_hosts();
    }

    #[test]
    fn active_send_honors_an_active_scope() {
        let _clean = isolated(reset);
        crate::scope::set_scope(&["example.com"]);
        // In-scope host passes; out-of-scope host is refused.
        assert_eq!(active_send_block("https://api.example.com/x"), None);
        let block = active_send_block("https://evil.test/x").expect("blocked");
        assert!(block.contains("Out of scope"));
        crate::scope::clear_scope();
    }

    #[test]
    fn first_acquire_clears_previous_block_ledger() {
        let _clean = isolated(reset);
        acquire_fence();
        record_fence_block("POST", "https://x.test/a", FenceReason::Mutation);
        release_fence();
        assert_eq!(get_fence_blocks().len(), 1);
        acquire_fence(); // fresh session clears
        assert_eq!(get_fence_blocks().len(), 0);
        release_fence();
    }

    #[test]
    fn the_plain_fence_holds_writes_inside_the_scope_only() {
        let _clean = isolated(reset);
        crate::scope::set_scope(&["shop.test"]);
        acquire_fence();
        assert_eq!(
            hold_reason("POST", "https://api.shop.test/cart"),
            Some(FenceReason::Mutation)
        );
        assert_eq!(hold_reason("POST", "https://pay.example.com/charge"), None);
    }

    #[test]
    fn the_strict_fence_holds_writes_to_any_host_but_loopback_and_lab() {
        let _clean = isolated(reset);
        crate::scope::set_scope(&["127.0.0.1:8099"]);
        acquire_strict_fence();
        assert_eq!(
            hold_reason("POST", "https://pay.example.com/charge"),
            Some(FenceReason::Mutation)
        );
        assert_eq!(
            hold_reason("POST", "http://127.0.0.1:8099/api/review"),
            None
        );
        assert_eq!(hold_reason("GET", "https://pay.example.com/status"), None);
        release_strict_fence();
        assert_eq!(hold_reason("POST", "https://pay.example.com/charge"), None);
    }

    #[test]
    fn nothing_is_held_without_a_fence() {
        let _clean = isolated(reset);
        crate::scope::set_scope(&["shop.test"]);
        assert_eq!(hold_reason("POST", "https://shop.test/cart"), None);
    }
}
