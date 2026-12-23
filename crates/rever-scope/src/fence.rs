//! The capture-not-send fence, P1 of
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

use std::collections::{BTreeMap, VecDeque};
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
    /// A path that reads like it deletes or cancels something, held at any method
    /// while the strict fence is held ([`DESTRUCTIVE_PATH`]).
    DestructivePath,
    /// A WebSocket handshake while the strict fence is held: frames never pass the
    /// request hook, so the socket is not opened at all.
    WebSocket,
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
    /// The request keys of the tabs a scan opened, while the strict fence is held:
    /// its rules of [`strict_hold_reason`] apply to them and not to the owner's tabs.
    scan_tabs: Vec<u64>,
    blocks: VecDeque<FenceBlock>,
    /// What was held while the strict fence was: each endpoint ([`held_key`]) and
    /// whether a read was among it. [`held_before`] asks it after the release.
    held: BTreeMap<String, bool>,
    // Extra lab targets — non-loopback hosts the user owns and has explicitly
    // marked safe to mutate (e.g. an authorized staging domain), via the
    // lab_target tool. Stored as scope_key()s so loopback-style entries are
    // port-specific; a bare host opens all its ports. Opt-in and off by default.
    lab_hosts: Vec<String>,
    // Verified-owned hosts: externally hosted sites the user has PROVEN they own
    // by passing the ownership-verification challenge (crate::owned). Loaded from
    // disk at startup and matched by EXACT host (owned_key), never folded to the
    // registrable domain. is_lab_host folds these in, so the fence and every
    // probe treat a verified host exactly as a lab host. Off by default.
    owned_hosts: Vec<String>,
}

static STATE: Mutex<State> = Mutex::new(State {
    holders: 0,
    strict: 0,
    scan_tabs: Vec::new(),
    blocks: VecDeque::new(),
    held: BTreeMap::new(),
    lab_hosts: Vec::new(),
    owned_hosts: Vec::new(),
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

/// Whether `url`'s host is a disposable target the fence steps aside for: a host
/// marked this session via the lab_target tool, OR a verified-owned host the user
/// proved they control ([`is_verified_owned_host`]). Folding the two means every
/// probe and send-gate that already gates on a lab host treats a verified-owned
/// host identically, with no extra probe types and no change to the throttles.
pub fn is_lab_host(url: &str) -> bool {
    is_session_lab_host(url) || is_verified_owned_host(url)
}

/// A host marked a lab target for this session only, via the lab_target tool
/// (scope_key match, so subdomains are included). Does not include verified-owned
/// hosts; [`is_lab_host`] is the combined check the fence uses.
pub fn is_session_lab_host(url: &str) -> bool {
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

/// Replace the in-memory verified-owned-host list (exact-host keys from
/// [`crate::owned::owned_key`]). The persistent store owns the file and calls
/// this to keep the fence in step; it is not the public add/remove path.
pub fn set_owned_hosts<S: AsRef<str>>(hosts: &[S]) {
    lock(&STATE).owned_hosts = hosts.iter().map(|h| h.as_ref().to_string()).collect();
}

pub fn get_owned_hosts() -> Vec<String> {
    lock(&STATE).owned_hosts.clone()
}

pub fn clear_owned_hosts() {
    lock(&STATE).owned_hosts.clear();
}

/// Whether `url`'s EXACT host (hostname plus any port, never the registrable
/// domain) is in the verified-owned set. A bare stored host covers all its ports.
pub fn is_verified_owned_host(url: &str) -> bool {
    let state = lock(&STATE);
    if state.owned_hosts.is_empty() {
        return false;
    }
    let Some(key) = crate::owned::owned_key(url) else {
        return false;
    };
    let bare = key.split(':').next().unwrap_or("");
    state.owned_hosts.contains(&key) || (bare != key && state.owned_hosts.iter().any(|h| h == bare))
}

/// The trust tier of `url`, for the panel's badge. Loopback and lab (session)
/// and verified-owned hosts all let the fence step aside; an external host does
/// not until the user proves they own it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustTier {
    /// The user's own machine (localhost / 127.x / ::1): active probes by default.
    Loopback,
    /// A host proven owned via the verification challenge.
    VerifiedOwned,
    /// A host marked a lab target for this session via the lab_target tool.
    Lab,
    /// An external host that is none of the above: active probes are held off.
    External,
}

pub fn trust_tier(url: &str) -> TrustTier {
    if is_loopback_host(url) {
        TrustTier::Loopback
    } else if is_verified_owned_host(url) {
        TrustTier::VerifiedOwned
    } else if is_session_lab_host(url) {
        TrustTier::Lab
    } else {
        TrustTier::External
    }
}

const MUTATION_METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];
/// The only methods the strict fence lets through: any other one may write.
const READ_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

// Session-ending paths or queries (`?action=logout`), blocked at any method.
// ASCII-only case folding, as in JavaScript's /i without the u flag.
static AUTH_INVALIDATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i-u)(?:^|[/._?&=-])(?:logout|log-?off|sign-?out|signoff|revoke|deauth|unauth)(?:[/._?&=-]|$)",
    )
    .expect("built-in pattern compiles")
});

// Paths or queries that read like they delete or cancel something. The strict fence
// holds them at any method, so a GET with a side effect (`/subscription/cancel?id=`
// or `/email?action=unsubscribe`) is not sent. A substring in any case, so
// `deleteItem` and `cancelled` count too: a read held by mistake only loses its
// response shape.
static DESTRUCTIVE_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)delete|remove|destroy|unsubscribe|cancel|withdraw|deactivate|purge")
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
    if state.strict == 0 {
        state.held.clear();
    }
    state.strict += 1;
}

pub fn release_strict_fence() {
    let mut state = lock(&STATE);
    state.strict = state.strict.saturating_sub(1);
    if state.strict == 0 {
        state.scan_tabs.clear();
    }
}

/// Count the tab whose requests carry `key` as a scan's own until the strict fence is
/// released. Without the strict fence there is nothing to count it for.
pub fn add_scan_tab(key: u64) {
    let mut state = lock(&STATE);
    if state.strict > 0 && !state.scan_tabs.contains(&key) {
        state.scan_tabs.push(key);
    }
}

/// Whether requests carrying `key` come from a tab a scan opened ([`add_scan_tab`]).
pub fn is_scan_tab(key: u64) -> bool {
    lock(&STATE).scan_tabs.contains(&key)
}

pub fn is_strict_fence_active() -> bool {
    lock(&STATE).strict > 0
}

/// Why the request hook answers this request with a 204 instead of sending it.
/// The plain fence holds writes inside an active scope. The strict fence holds
/// them anywhere, and there every method but GET, HEAD and OPTIONS is a write.
/// Loopback and lab hosts pass either way ([`fence_reason`]).
pub fn hold_reason(method: &str, url: &str) -> Option<FenceReason> {
    use crate::scope::{get_scope, scope_block_for_url};
    let scoped =
        is_fence_active() && get_scope().enabled && scope_block_for_url(Some(url)).is_none();
    let strict = is_strict_fence_active();
    if !scoped && !strict {
        return None;
    }
    fence_reason(method, url).or_else(|| {
        (strict && !is_read(method) && !is_loopback_host(url) && !is_lab_host(url))
            .then_some(FenceReason::Mutation)
    })
}

fn is_read(method: &str) -> bool {
    READ_METHODS.contains(&method.to_ascii_uppercase().as_str())
}

/// Whether sending `method` to `url` would repeat a call the strict fence held. The
/// explorers of a scan press buttons on a foreign site and what they set off is
/// recorded, not sent. The fence is given back before the tests of the scan, and none
/// of them may send that call then. Counts from the last [`acquire_strict_fence`] to
/// [`forget_held`]. A write to the same endpoint counts whatever its method.
pub fn held_before(method: &str, url: &str) -> bool {
    let state = lock(&STATE);
    if state.held.is_empty() {
        return false;
    }
    let held = |key: &str| {
        let read_too = state.held.get(key);
        read_too.is_some_and(|read_too| *read_too || !is_read(method))
    };
    let shape = endpoint_shape(url);
    held(&shape)
        || parameters(url)
            .iter()
            .any(|parameter| held(&format!("{shape}{parameter}")))
}

/// Why a tool did not send a call that [`held_before`] knows.
pub const HELD_BACK: &str = "not sent: the scan held this call back while it used the pages, and no tool sends it until the scan ends";

/// The scan ended: nothing counts as held before.
pub fn forget_held() {
    lock(&STATE).held.clear();
}

/// What the held list calls `url`, held for `reason`: its [`endpoint_shape`]. When only a
/// parameter reads like a delete or a sign out, that parameter is part of the name:
/// `/index.php?action=delete` says nothing about the other pages of that script.
fn held_key(url: &str, reason: FenceReason) -> String {
    let shape = endpoint_shape(url);
    let words = match reason {
        FenceReason::DestructivePath => &DESTRUCTIVE_PATH,
        FenceReason::AuthInvalidation => &AUTH_INVALIDATION,
        _ => return shape,
    };
    let whole = path_and_query(url);
    let path = whole.split('?').next().unwrap_or_default();
    if words.is_match(path) {
        return shape;
    }
    match parameters(url).iter().find(|one| words.is_match(one)) {
        Some(parameter) => format!("{shape}{parameter}"),
        None => shape,
    }
}

/// The parameters in the query of `url`, each as `?name=value` in lower case, a value
/// with a digit as `*`.
fn parameters(url: &str) -> Vec<String> {
    let Ok(url) = Url::parse(url) else {
        return Vec::new();
    };
    url.query_pairs()
        .map(|(name, value)| format!("?{}={}", name.to_lowercase(), folded(&value.to_lowercase())))
        .collect()
}

/// `part`, or `*` when it holds a digit: most likely an id.
/// shortcut: an id without a digit (`/members/alice`) stays, so the same call for
/// `/members/bob` is another endpoint; fold by the paths of the capture if that matters.
fn folded(part: &str) -> &str {
    if part.contains(|c: char| c.is_ascii_digit()) {
        "*"
    } else {
        part
    }
}

/// The host and the path of `url` with every segment that holds a digit as `*`, so that
/// a test with another id is the same endpoint. `/orders/7/cancel` is `/orders/*/cancel`.
fn endpoint_shape(url: &str) -> String {
    let Ok(url) = Url::parse(url) else {
        return url.to_owned();
    };
    let path = percent_encoding::percent_decode_str(url.path())
        .decode_utf8_lossy()
        .to_lowercase();
    let mut shape = format!(
        "{}:{}",
        url.host_str().unwrap_or_default(),
        url.port_or_known_default().unwrap_or_default()
    );
    for part in path.split('/').filter(|part| !part.is_empty()) {
        shape.push('/');
        shape.push_str(folded(part));
    }
    shape
}

/// Who sent a request, for the strict fence's rules of [`strict_hold_reason`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Sender {
    /// A tab a scan opened ([`is_scan_tab`]), or no tab at all (a beacon): a request
    /// nobody can tell apart from the scan's is treated as the scan's.
    pub scan: bool,
    /// A document, XHR, fetch or other request, and not a script, style or image.
    pub page_request: bool,
    /// A WebSocket opening handshake.
    pub websocket: bool,
}

/// Why the request hook answers a scan's request with a 204 while the strict fence
/// is held: a WebSocket handshake, whose frames would never pass the hook, or a
/// page request to a destructive path ([`DESTRUCTIVE_PATH`]) at any method. The
/// owner's own tabs, loopback and lab hosts pass.
pub fn strict_hold_reason(url: &str, sender: Sender) -> Option<FenceReason> {
    if !sender.scan || !is_strict_fence_active() || is_loopback_host(url) || is_lab_host(url) {
        return None;
    }
    if sender.websocket {
        return Some(FenceReason::WebSocket);
    }
    (sender.page_request && DESTRUCTIVE_PATH.is_match(&path_and_query(url)))
        .then_some(FenceReason::DestructivePath)
}

/// The path and the query of `url` percent-decoded, as the server reads them.
fn path_and_query(url: &str) -> String {
    let raw = Url::parse(url).map_or_else(
        |_| url.to_owned(),
        |url| match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        },
    );
    percent_encoding::percent_decode_str(&raw)
        .decode_utf8_lossy()
        .into_owned()
}

/// Whether this request mutates server state (so the fence must hold it).
pub fn fence_reason(method: &str, url: &str) -> Option<FenceReason> {
    // Disposable lab target (loopback by default, or explicitly marked): allow
    // mutations through so the red team can confirm the vuln.
    if is_loopback_host(url) || is_lab_host(url) {
        return None;
    }
    if AUTH_INVALIDATION.is_match(&path_and_query(url)) {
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
    if state.strict > 0 {
        *state.held.entry(held_key(url, reason)).or_default() |= is_read(method);
    }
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
        forget_held();
        clear_lab_hosts();
        clear_owned_hosts();
        crate::scope::clear_scope();
    }

    #[test]
    fn what_the_strict_fence_held_counts_as_held_until_it_is_forgotten() {
        let _clean = isolated(reset);
        let order = "https://x.test/api/orders/7/cancel";
        acquire_strict_fence();
        record_fence_block("POST", order, FenceReason::Mutation);
        record_fence_block(
            "GET",
            "https://x.test/items/delete?id=1",
            FenceReason::DestructivePath,
        );
        release_strict_fence();
        for (method, url, held) in [
            ("POST", order, true),
            // Another id, another write, another spelling.
            ("DELETE", "https://x.test/api/orders/8/cancel/?a=1", true),
            ("POST", "https://X.test:443/api//Orders/9/c%61ncel", true),
            // A read of the same address, another host, another path.
            ("GET", order, false),
            ("POST", "https://y.test/api/orders/7/cancel", false),
            ("POST", "https://x.test/api/orders/7", false),
            // A read that was held itself stays held.
            ("GET", "https://x.test/items/delete?id=2", true),
        ] {
            assert_eq!(held_before(method, url), held, "{method} {url}");
        }
        forget_held();
        assert!(!held_before("POST", order));
    }

    #[test]
    fn a_parameter_that_was_held_leaves_the_rest_of_its_path_free() {
        let _clean = isolated(reset);
        acquire_strict_fence();
        for (url, reason) in [
            (
                "https://x.test/index.php?page=list&action=delete&id=3",
                FenceReason::DestructivePath,
            ),
            (
                "https://x.test/admin.php?do=logout",
                FenceReason::AuthInvalidation,
            ),
        ] {
            record_fence_block("GET", url, reason);
        }
        release_strict_fence();
        for (method, url, held) in [
            ("GET", "https://x.test/index.php?action=delete&id=9", true),
            ("POST", "https://x.test/index.php?ACTION=Delete", true),
            ("GET", "https://x.test/index.php?page=list", false),
            ("POST", "https://x.test/index.php?action=save&id=3", false),
            ("GET", "https://x.test/index.php", false),
            ("GET", "https://x.test/admin.php?do=logout", true),
            ("GET", "https://x.test/admin.php?do=users", false),
        ] {
            assert_eq!(held_before(method, url), held, "{method} {url}");
        }
        forget_held();
    }

    #[test]
    fn the_plain_fence_and_a_new_strict_one_leave_nothing_held_before() {
        let _clean = isolated(reset);
        let order = "https://x.test/api/orders";
        acquire_fence();
        record_fence_block("POST", order, FenceReason::Mutation);
        release_fence();
        assert!(!held_before("POST", order));
        acquire_strict_fence();
        record_fence_block("POST", order, FenceReason::Mutation);
        release_strict_fence();
        acquire_strict_fence();
        release_strict_fence();
        assert!(!held_before("POST", order));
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
    fn trust_tier_names_the_set_a_host_is_in() {
        let _clean = isolated(reset);
        assert_eq!(trust_tier("http://localhost:3000/"), TrustTier::Loopback);
        assert_eq!(trust_tier("http://127.0.0.1:8099/"), TrustTier::Loopback);
        // External until marked or verified.
        assert_eq!(
            trust_tier("https://staging.example.com/"),
            TrustTier::External
        );
        // A session lab mark reads as Lab; a verified host reads as VerifiedOwned
        // and wins over a session mark of the same host.
        set_lab_hosts(&["staging.example.com"]);
        assert_eq!(trust_tier("https://staging.example.com/"), TrustTier::Lab);
        set_owned_hosts(&["staging.example.com"]);
        assert_eq!(
            trust_tier("https://staging.example.com/"),
            TrustTier::VerifiedOwned
        );
        // Loopback always wins.
        assert_eq!(trust_tier("http://localhost/"), TrustTier::Loopback);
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

    /// A page request a scan tab sent.
    const SCAN_PAGE: Sender = Sender {
        scan: true,
        page_request: true,
        websocket: false,
    };

    #[test]
    fn the_strict_fence_holds_a_destructive_path_at_any_method() {
        let _clean = isolated(reset);
        acquire_strict_fence();
        for url in [
            "https://shop.example.com/subscription/cancel?id=3",
            "https://shop.example.com/api/deleteItem",
            "https://shop.example.com/cart/REMOVE/9",
            "https://shop.example.com/newsletter/unsubscribe",
            "https://shop.example.com/account/deactivate",
            "https://shop.example.com/points/withdraw",
            "https://shop.example.com/cache/purge",
            "https://shop.example.com/session/destroy",
        ] {
            assert_eq!(
                strict_hold_reason(url, SCAN_PAGE),
                Some(FenceReason::DestructivePath),
                "{url}"
            );
        }
    }

    #[test]
    fn a_destructive_path_passes_without_the_strict_fence() {
        let _clean = isolated(reset);
        crate::scope::set_scope(&["shop.example.com"]);
        acquire_fence();
        assert_eq!(
            strict_hold_reason("https://shop.example.com/subscription/cancel", SCAN_PAGE),
            None
        );
    }

    #[test]
    fn a_destructive_path_on_loopback_or_lab_passes_the_strict_fence() {
        let _clean = isolated(reset);
        set_lab_hosts(&["lab.example.com"]);
        acquire_strict_fence();
        assert_eq!(
            strict_hold_reason("http://127.0.0.1:8099/x/cancel", SCAN_PAGE),
            None
        );
        assert_eq!(
            strict_hold_reason("https://lab.example.com/x/delete", SCAN_PAGE),
            None
        );
    }

    #[test]
    fn the_strict_fence_lets_a_plain_read_through() {
        let _clean = isolated(reset);
        acquire_strict_fence();
        let url = "https://shop.example.com/products/list?q=shoes";
        assert_eq!(hold_reason("GET", url), None);
        assert_eq!(strict_hold_reason(url, SCAN_PAGE), None);
    }

    #[test]
    fn the_strict_fence_holds_a_websocket_handshake_off_loopback_and_lab() {
        let _clean = isolated(reset);
        set_lab_hosts(&["lab.example.com"]);
        acquire_strict_fence();
        let socket = Sender {
            websocket: true,
            ..SCAN_PAGE
        };
        assert_eq!(
            strict_hold_reason("https://chat.shop.test/socket", socket),
            Some(FenceReason::WebSocket)
        );
        assert_eq!(strict_hold_reason("http://127.0.0.1:8099/ws", socket), None);
        assert_eq!(
            strict_hold_reason("https://lab.example.com/ws", socket),
            None
        );
    }

    #[test]
    fn a_websocket_handshake_passes_without_the_strict_fence() {
        let _clean = isolated(reset);
        crate::scope::set_scope(&["chat.example.com"]);
        acquire_fence();
        let socket = Sender {
            websocket: true,
            ..SCAN_PAGE
        };
        assert_eq!(
            strict_hold_reason("https://chat.example.com/socket", socket),
            None
        );
    }

    #[test]
    fn the_strict_fence_counts_every_method_but_a_read_as_a_write() {
        let _clean = isolated(reset);
        acquire_strict_fence();
        for method in ["MERGE", "PROPPATCH", "PURGE", "report"] {
            assert_eq!(
                hold_reason(method, "https://shop.example.com/api/items"),
                Some(FenceReason::Mutation),
                "{method}"
            );
        }
        assert_eq!(
            hold_reason("OPTIONS", "https://shop.example.com/api/items"),
            None
        );
        assert_eq!(hold_reason("MERGE", "http://127.0.0.1:8099/api"), None);
    }

    #[test]
    fn a_destructive_query_or_an_encoded_path_is_held() {
        let _clean = isolated(reset);
        acquire_strict_fence();
        for url in [
            "https://shop.example.com/email?action=unsubscribe",
            "https://shop.example.com/api?op=delete",
            "https://shop.example.com/%64elete/3",
        ] {
            assert_eq!(
                strict_hold_reason(url, SCAN_PAGE),
                Some(FenceReason::DestructivePath),
                "{url}"
            );
        }
        assert_eq!(
            hold_reason("GET", "https://shop.example.com/account?action=logout"),
            Some(FenceReason::AuthInvalidation)
        );
        assert_eq!(
            hold_reason("GET", "https://shop.example.com/%6cogout"),
            Some(FenceReason::AuthInvalidation)
        );
    }

    #[test]
    fn the_strict_rules_spare_the_owner_tabs() {
        let _clean = isolated(reset);
        acquire_strict_fence();
        let owner = Sender {
            scan: false,
            ..SCAN_PAGE
        };
        assert_eq!(
            strict_hold_reason("https://shop.example.com/order/cancel", owner),
            None
        );
        let owner_socket = Sender {
            websocket: true,
            ..owner
        };
        assert_eq!(
            strict_hold_reason("https://chat.example.com/socket", owner_socket),
            None
        );
    }

    #[test]
    fn a_destructive_path_holds_page_requests_and_not_scripts_or_images() {
        let _clean = isolated(reset);
        acquire_strict_fence();
        let asset = Sender {
            page_request: false,
            ..SCAN_PAGE
        };
        assert_eq!(
            strict_hold_reason(
                "https://shop.example.com/static/DeleteAccountModal.chunk.js",
                asset
            ),
            None
        );
    }

    #[test]
    fn a_scan_tab_counts_only_while_the_strict_fence_is_held() {
        let _clean = isolated(reset);
        add_scan_tab(7);
        assert!(!is_scan_tab(7));
        acquire_strict_fence();
        add_scan_tab(7);
        assert!(is_scan_tab(7));
        release_strict_fence();
        assert!(!is_scan_tab(7));
    }

    #[test]
    fn nothing_is_held_without_a_fence() {
        let _clean = isolated(reset);
        crate::scope::set_scope(&["shop.test"]);
        assert_eq!(hold_reason("POST", "https://shop.test/cart"), None);
    }
}
