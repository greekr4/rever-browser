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

use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;
use rever_cli_spec::cli_spec::{
    del_in_path, operation_takes_a_thing_away, order_in_query, taken_in, takes_a_thing_away,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::lock;
use crate::owned::owned_key;
use crate::scope::{
    against, get_scope, holds_writes, is_loopback_ipv4, rule_block, scan_target,
    scope_block_for_url, scope_key,
};
use crate::scope_rules::Against;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FenceReason {
    Mutation,
    AuthInvalidation,
    /// The host the scope admitted resolves only to addresses no outbound
    /// request may reach (private ranges, cloud metadata, ...).
    ForbiddenIp,
    /// A path that reads like it deletes or cancels something, held at any method
    /// while the strict fence is held ([`names_a_deletion`]) and in the tabs of a scan that
    /// only watches ([`takes_away`]).
    DestructivePath,
    /// A WebSocket handshake while the strict fence is held: frames never pass the
    /// request hook, so the socket is not opened at all.
    WebSocket,
    /// An address a rule of the Scope editor keeps from agents ([`rule_hold_reason`]).
    OutOfScope,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FenceBlock {
    pub method: String,
    pub url: String,
    /// Epoch milliseconds.
    pub ts: u64,
    pub reason: FenceReason,
    /// The request key of the tab that sent it. `None` for a tool and a beacon.
    #[serde(skip)]
    pub tab: Option<u64>,
}

const BLOCKS_CAP: usize = 1000;

/// A tab an agent acts in.
struct AgentTab {
    /// Its request key.
    key: u64,
    /// The origin of the page it shows.
    page: Option<String>,
    /// The id of the agent. `None` for one that has none.
    by: Option<String>,
}

struct State {
    holders: usize,
    /// Holders of the strict fence. It holds writes to any host and not only to the
    /// scope. An API scan takes it while model workers click through pages.
    strict: usize,
    /// The request keys of the tabs a scan opened, while the strict fence is held:
    /// its rules of [`strict_hold_reason`] apply to them and not to the owner's tabs.
    scan_tabs: Vec<u64>,
    /// The origins of the pages those tabs showed, which tell whose a request without a tab
    /// is ([`is_the_scans`]).
    scan_origins: Vec<String>,
    /// The tab each session of a Red Team scan acted in last ([`add_worker_tab`]).
    worker_tabs: Vec<(String, u64)>,
    /// The windows those tabs opened, each with its opener ([`add_scan_window`]).
    scan_windows: Vec<(u64, u64)>,
    /// Where the page the user started an exploring scan at went on to by itself, for when it
    /// loads anew ([`strict_hold_reason`]).
    start_leads: Vec<String>,
    /// The tabs an agent acted in last and not the user ([`agent_acts`]).
    agent_tabs: Vec<AgentTab>,
    blocks: VecDeque<FenceBlock>,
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
    /// What the running scan may do on the verified-owned hosts. `None` without one.
    own_site: Option<OwnSiteScan>,
    /// The writes that scan sent to verified-owned hosts and the app has not taken.
    own_writes: Vec<OwnWrite>,
    /// Whether that rule is for the tools of the app's own agent too ([`judge_tools`]).
    own_tools: bool,
    /// The writes those tools sent past the request hook, until the scan ends.
    tool_writes: Vec<ToolWrite>,
    /// How many more there were than the list keeps.
    tool_writes_more: usize,
    /// The id of the newest [`ToolWrite`]. It goes on from scan to scan, so that a late
    /// answer never lands on a write of the next one.
    last_tool_write: u64,
}

static STATE: Mutex<State> = Mutex::new(State {
    holders: 0,
    strict: 0,
    scan_tabs: Vec::new(),
    scan_origins: Vec::new(),
    worker_tabs: Vec::new(),
    scan_windows: Vec::new(),
    start_leads: Vec::new(),
    agent_tabs: Vec::new(),
    blocks: VecDeque::new(),
    lab_hosts: Vec::new(),
    owned_hosts: Vec::new(),
    own_site: None,
    own_writes: Vec::new(),
    own_tools: false,
    tool_writes: Vec::new(),
    tool_writes_more: 0,
    last_tool_write: 0,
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
    let Some(key) = owned_key(url) else {
        return false;
    };
    let bare = key.split(':').next().unwrap_or("");
    state.owned_hosts.contains(&key) || (bare != key && state.owned_hosts.iter().any(|h| h == bare))
}

/// What a scan may do on the verified-owned hosts. It is about the requests of the scan's
/// tabs, and in a Red Team scan of its tools ([`judge_tools`]): the owner goes on using the
/// site in their own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnSiteScan {
    /// Nothing that changes them, as on a foreign host: the user gave no yes.
    Held,
    /// Send forms to the host of this address, which the user said yes to, but none of what
    /// [`beyond_a_yes`] names. The other hosts they proved are held.
    Forms(String),
}

impl OwnSiteScan {
    /// Whether the user's yes covers the host of `url`, its port included: `http://host` can
    /// be another service than `https://host`. A yes about the `http` address covers both,
    /// for a site leads its visitors from there to `https`.
    pub fn sends_to(&self, url: &str) -> bool {
        let place = |url: &str| {
            let url = Url::parse(url).ok()?;
            let host = url.host_str()?.trim_end_matches('.').to_owned();
            Some((host, url.port_or_known_default()?))
        };
        let Self::Forms(asked) = self else {
            return false;
        };
        let (Some((host, port)), Some((to, at))) = (place(asked), place(url)) else {
            return false;
        };
        host == to && (port == at || (port, at) == (80, 443))
    }
}

/// A write of a scan that went out to a verified-owned host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnWrite {
    pub method: String,
    pub url: String,
    /// Epoch milliseconds.
    pub ts: u64,
}

const OWN_WRITES_CAP: usize = 2000;

/// The most writes of one method to one address a list keeps. A page that reports to its
/// own site every few seconds, or a check, would fill it otherwise.
pub const WRITES_PER_ADDRESS: usize = 20;

/// A write a tool of the scan sent to a verified-owned host past the request hook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolWrite {
    pub write: OwnWrite,
    /// `None` until the answer comes.
    pub status: Option<u16>,
    id: u64,
}

/// Start (`Some`) or end (`None`) the rule of a scan. The lists of its writes start empty,
/// and the rule is for its tabs only until [`judge_tools`].
pub fn set_own_site_scan(scan: Option<OwnSiteScan>) {
    let mut state = lock(&STATE);
    if scan.is_none() && state.strict == 0 {
        state.scan_tabs.clear();
        state.scan_origins.clear();
        state.worker_tabs.clear();
        state.scan_windows.clear();
    }
    state.own_site = scan;
    state.own_writes.clear();
    state.own_tools = false;
    state.tool_writes.clear();
    state.tool_writes_more = 0;
}

/// Hold what the tools of the app's own agent send to the rule of [`set_own_site_scan`] as
/// well, until that ends: a Red Team scan sends with them.
pub fn judge_tools() {
    lock(&STATE).own_tools = true;
}

/// Whether the tools are held to a scan's rule now ([`crate::own_send`]).
pub fn judges_tools() -> bool {
    let state = lock(&STATE);
    state.own_tools && state.own_site.is_some()
}

pub fn own_site_scan() -> Option<OwnSiteScan> {
    lock(&STATE).own_site.clone()
}

/// Whether a request that goes out is a write to the host the user said yes about. Such a
/// one is judged by its body too.
pub fn writes_to_own_site(method: &str, url: &str) -> bool {
    !is_read(method)
        && own_site_scan().is_some_and(|scan| scan.sends_to(url))
        && !is_loopback_host(url)
        && is_verified_owned_host(url)
}

/// Keep a request the hook lets go when it is a write of the scan that may send forms.
pub fn note_own_write(method: &str, url: &str, sender: Sender) {
    if !sender.scan || !writes_to_own_site(method, url) {
        return;
    }
    let mut state = lock(&STATE);
    if state.own_writes.len() < OWN_WRITES_CAP {
        state.own_writes.push(OwnWrite {
            method: method.to_owned(),
            url: url.to_owned(),
            ts: now_ms(),
        });
    }
}

/// The writes kept since the last call.
pub fn take_own_writes() -> Vec<OwnWrite> {
    std::mem::take(&mut lock(&STATE).own_writes)
}

/// Keep a request a tool is about to send when it is a write as in [`note_own_write`]. The
/// id is for [`tool_write_answered`].
pub(crate) fn note_tool_write(method: &str, url: &str) -> Option<u64> {
    if !judges_tools() || !writes_to_own_site(method, url) {
        return None;
    }
    fn address(url: &str) -> Option<&str> {
        url.split(['?', '#']).next()
    }
    let mut state = lock(&STATE);
    let same = state
        .tool_writes
        .iter()
        .filter(|sent| sent.write.method == method && address(&sent.write.url) == address(url))
        .count();
    if same >= WRITES_PER_ADDRESS || state.tool_writes.len() >= OWN_WRITES_CAP {
        state.tool_writes_more += 1;
        return None;
    }
    state.last_tool_write += 1;
    let id = state.last_tool_write;
    state.tool_writes.push(ToolWrite {
        write: OwnWrite {
            method: method.to_owned(),
            url: url.to_owned(),
            ts: now_ms(),
        },
        status: None,
        id,
    });
    Some(id)
}

pub(crate) fn tool_write_answered(id: u64, status: u16) {
    let mut state = lock(&STATE);
    if let Some(sent) = state.tool_writes.iter_mut().find(|sent| sent.id == id) {
        sent.status = Some(status);
    }
}

/// The writes the scan's tools sent so far, and how many more there were than this list
/// keeps.
pub fn tool_writes() -> (Vec<ToolWrite>, usize) {
    let state = lock(&STATE);
    (state.tool_writes.clone(), state.tool_writes_more)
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

// Paths, queries and names of operations that read like they cost money or reach people. A
// scan the user said yes to writes to their own site and still sends none of these. A
// substring in any case: one matched by mistake only loses that form.
static PAYS_OR_REACHES_PEOPLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i-u)pay|checkout|order|purchase|buy|charge|billing|booking|reserv|refund|transfer|subscri|invit|messag|mail|sms|notif|contact|send",
    )
    .expect("built-in pattern compiles")
});

// The name of an operation that ends the session (`userLogout`, `revokeSessions`).
static SIGNS_OUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)log[-_]?o(?:ut|ff)|sign[-_]?o(?:ut|ff)|revoke")
        .expect("built-in pattern compiles")
});

// The same in an address whose inner words `INNER_WORD` split. It is held at any method, so
// it has to end where a word ends: `catalogoutlet`, `blog-offers` and `revoked` are pages.
static SIGN_OUT_ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:(?:log|sign)(?:out|off)(?:all)?|(?:^|[^a-z])(?:(?:log|sign)[-_+ ](?:out|off)|revoke))(?:[^a-z]|$)",
    )
    .expect("built-in pattern compiles")
});

// Where a word begins inside of a name: `userLogout`.
static INNER_WORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("([a-z])([A-Z])").expect("built-in pattern compiles"));

// An address that takes many operations (GraphQL, JSON-RPC): it says nothing about what a
// request to it does.
static MANY_OPERATIONS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)/(?:graphql|gql|(?:json-?)?rpc)/?$").expect("built-in pattern compiles")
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
    if state.strict == 0 {
        state.start_leads.clear();
        state.scan_tabs.clear();
        state.scan_origins.clear();
        state.worker_tabs.clear();
        state.scan_windows.clear();
    }
}

/// Count the tab whose requests carry `key` as a scan's own until the strict fence is
/// released. Without the strict fence or a scan's rule there is nothing to count it for.
pub fn add_scan_tab(key: u64) {
    let mut state = lock(&STATE);
    let counts = state.strict > 0 || state.own_site.is_some();
    if counts && !state.scan_tabs.contains(&key) {
        state.scan_tabs.push(key);
    }
}

/// [`add_scan_tab`] for the window `key` that the tab `opener` opens, when that is one. What
/// the hook holds in it is told to the session that acts in the opener. The window of a tab
/// an agent acts in is the agent's work too.
pub fn add_scan_window(key: u64, opener: u64) {
    let by = {
        let state = lock(&STATE);
        let mut tabs = state.agent_tabs.iter();
        tabs.find(|tab| tab.key == opener).map(|tab| tab.by.clone())
    };
    if let Some(by) = by {
        agent_acts(key, None, by.as_deref());
    }
    if is_scan_tab(opener) {
        add_scan_tab(key);
        lock(&STATE).scan_windows.push((key, opener));
    }
}

/// Whether requests carrying `key` come from a tab a scan opened ([`add_scan_tab`]).
pub fn is_scan_tab(key: u64) -> bool {
    lock(&STATE).scan_tabs.contains(&key)
}

/// The session `worker` acts in the tab whose requests carry `key`: what the hook holds
/// there meanwhile is told to it.
pub fn add_worker_tab(worker: &str, key: u64) {
    let mut state = lock(&STATE);
    if state.scan_tabs.contains(&key) {
        state.worker_tabs.retain(|(known, _)| known != worker);
        state.worker_tabs.push((worker.to_owned(), key));
    }
}

/// The origin of `url`. `None` where it says nothing (`about:blank`, `data:`).
fn web_origin(url: &str) -> Option<String> {
    let origin = Url::parse(url).ok()?.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

/// Remember that a tab of the scan ([`add_scan_tab`]) shows the page `url`.
pub fn add_scan_page(url: &str) {
    let Some(origin) = web_origin(url) else {
        return;
    };
    let mut state = lock(&STATE);
    if !state.scan_tabs.is_empty() && !state.scan_origins.contains(&origin) {
        state.scan_origins.push(origin);
    }
}

/// Whether a request is the scan's: one of its tabs sent it. A beacon names no tab. While
/// an API scan explores each one counts as the scan's. A Red Team scan runs next to the
/// tabs of the user, so there one counts that a page of an origin its tabs were on sent,
/// or that says nothing about its `page`.
pub fn is_the_scans(tab: Option<u64>, page: Option<&str>) -> bool {
    match tab {
        Some(key) => is_scan_tab(key),
        None if judges_tools() => {
            let state = lock(&STATE);
            let from = page.and_then(web_origin);
            !state.scan_tabs.is_empty()
                && from.is_none_or(|from| state.scan_origins.contains(&from))
        }
        None => true,
    }
}

/// The agent `by` clicks, types or goes to an address in the tab whose requests carry `key`
/// and which shows `page`. What the tab sends is the agent's work until the user acts there:
/// a script can wait before it sends.
pub fn agent_acts(key: u64, page: Option<&str>, by: Option<&str>) {
    let mut state = lock(&STATE);
    state.agent_tabs.retain(|tab| tab.key != key);
    state.agent_tabs.push(AgentTab {
        key,
        page: page.and_then(web_origin),
        by: by.map(str::to_owned),
    });
}

/// The user acts in that tab, or it is gone: what it sends from now on is theirs.
pub fn user_acts(key: u64) {
    lock(&STATE).agent_tabs.retain(|tab| tab.key != key);
}

/// The tab goes to the page `url`, when it is one an agent acts in.
pub fn agent_page(key: u64, url: &str) {
    let mut state = lock(&STATE);
    if let Some(tab) = state.agent_tabs.iter_mut().find(|tab| tab.key == key) {
        tab.page = web_origin(url);
    }
}

/// Whether a request is an agent's: a tab it acts in sent it, or a beacon, which names no
/// tab, comes from the origin of such a page.
fn is_an_agents(tab: Option<u64>, page: Option<&str>) -> bool {
    let from = page.and_then(web_origin);
    lock(&STATE).agent_tabs.iter().any(|open| match tab {
        Some(key) => open.key == key,
        None => from.is_some() && open.page == from,
    })
}

/// Why the request hook holds a request that an agent or a scan makes a page send: a rule of
/// the Scope editor keeps the address out. `tab` sent it, or `page` when that is a beacon. An
/// exclude rule holds for everything. An include rule holds for where a page goes (`leaves`)
/// and for its calls on the host the rule is about. The other hosts such a page calls, and
/// the scripts and pictures it loads, are what it is made of.
pub fn rule_hold_reason(
    tab: Option<u64>,
    page: Option<&str>,
    url: &str,
    sender: Sender,
    leaves: bool,
) -> Option<FenceReason> {
    let scans = sender.scan && own_site_scan().is_some();
    if !scans && !is_an_agents(tab, page) {
        return None;
    }
    match against(url)? {
        Against::NotIncluded if !leaves => None,
        Against::PathNotIncluded if !sender.page_request && !sender.websocket => None,
        _ => Some(FenceReason::OutOfScope),
    }
}

/// What the pages the agent `by` acts in did not send since `since` (epoch milliseconds)
/// because of a rule of the Scope editor, for the answer of the call that led to it. The
/// query can carry a login.
pub fn ruled_out_since(since: u64, by: Option<&str>) -> Vec<String> {
    let state = lock(&STATE);
    let new = state.blocks.iter().rev();
    let new = new.take_while(|block| block.ts >= since);
    let mut lines: Vec<String> = new
        .filter(|block| {
            let mut tabs = state.agent_tabs.iter();
            block.reason == FenceReason::OutOfScope
                && tabs.any(|tab| Some(tab.key) == block.tab && tab.by.as_deref() == by)
        })
        .map(|block| {
            let address = block.url.split(['?', '#']).next().unwrap_or_default();
            format!(
                "[held] {} {}: not sent, the scope rules of the user keep this address out. Only the user can change them.",
                block.method,
                address.chars().take(200).collect::<String>()
            )
        })
        .collect();
    lines.dedup();
    lines.truncate(3);
    lines
}

pub fn is_strict_fence_active() -> bool {
    lock(&STATE).strict > 0
}

/// Why the request hook answers this request with a 204 instead of sending it.
/// The plain fence holds writes inside an active scope. The strict fence holds
/// them anywhere, and there every method but GET, HEAD and OPTIONS is a write.
/// Loopback and lab hosts pass either way ([`fence_reason`]).
pub fn hold_reason(method: &str, url: &str) -> Option<FenceReason> {
    let scoped = is_fence_active() && holds_writes(url);
    let strict = is_strict_fence_active();
    if !scoped && !strict {
        return None;
    }
    fence_reason(method, url).or_else(|| {
        let read = READ_METHODS.contains(&method.to_ascii_uppercase().as_str());
        (strict && !read && !is_loopback_host(url) && !is_lab_host(url))
            .then_some(FenceReason::Mutation)
    })
}

/// Who sent a request, for the strict fence's rules of [`strict_hold_reason`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Sender {
    /// The scan sent it ([`is_the_scans`]).
    pub scan: bool,
    /// A document, XHR, fetch or other request, and not a script, style or image.
    pub page_request: bool,
    /// A WebSocket opening handshake.
    pub websocket: bool,
}

/// Why the request hook answers a scan's request with a 204 while the strict fence
/// is held: a WebSocket handshake, whose frames would never pass the hook, or a
/// page request to a destructive path ([`names_a_deletion`]) at any method. The
/// owner's own tabs, loopback and lab hosts pass.
///
/// A request that signs out is held on every host: without its session an exploring scan sees
/// nothing of the site any more, also on a site that is there to be changed.
///
/// The page the user started the scan at loads ([`is_of_start`]). While an agent acts in `tab`, the
/// page that went on is no way to pass, since a press on it goes on from there too: only where it
/// went by itself before is.
pub fn strict_hold_reason(
    tab: Option<u64>,
    url: &str,
    led_from: [Option<&str>; 2],
    sender: Sender,
) -> Option<FenceReason> {
    if !sender.scan || !is_strict_fence_active() {
        return None;
    }
    if sender.page_request && leaves_the_site(url) {
        return Some(FenceReason::AuthInvalidation);
    }
    if is_loopback_host(url) || is_lab_host(url) {
        return None;
    }
    if sender.websocket {
        return Some(FenceReason::WebSocket);
    }
    if !sender.page_request || !names_a_deletion(url) {
        return None;
    }
    let [redirected, page] = led_from;
    let by_itself = page.filter(|_| !is_an_agents(tab, None));
    if !is_of_start(url, [redirected, by_itself], names_a_deletion) {
        return Some(FenceReason::DestructivePath);
    }
    let mut state = lock(&STATE);
    if !state.start_leads.iter().any(|led| led == url) {
        state.start_leads.push(url.to_owned());
    }
    None
}

/// Whether `url`, an address that a hold keeps back by `rule`, is the page the user started the scan
/// at, or its site leads on there from that page: `/remove-background` can be a tool. `led_from` is
/// where the redirects began and the page that went on by itself. Where an exploring scan saw it go
/// on counts at each load (`start_leads`).
fn is_of_start(url: &str, led_from: [Option<&str>; 2], rule: fn(&str) -> bool) -> bool {
    let Some(target) = scan_target().filter(|target| rule(target)) else {
        return false;
    };
    let mut ways = [Some(url)].into_iter().chain(led_from).flatten();
    ways.any(|from| is_same_page(from, &target))
        || (lock(&STATE).start_leads.iter()).any(|led| is_same_page(led, url))
}

/// Why the request hook answers a request of a scan that only watches with a 204: `tab` is one
/// of its own, and the address reads like it takes something away. So neither a redirect nor a
/// script of a page sends it. A WebSocket opens, and loopback and lab hosts pass.
///
/// It holds next to the write fence: a scan of the local network holds neither, and one of the
/// user's own site has [`own_site_hold_reason`]. The page the user started the scan at loads
/// ([`is_of_start`]).
pub fn watch_hold_reason(
    tab: Option<u64>,
    url: &str,
    led_from: [Option<&str>; 2],
    sender: Sender,
) -> Option<FenceReason> {
    let page_of_scan = sender.page_request && !sender.websocket && tab.is_some_and(is_scan_tab);
    if !page_of_scan || !is_fence_active() || judges_tools() {
        return None;
    }
    let target = scan_target()?;
    let held = takes_away(url)
        && !is_loopback_host(url)
        && !is_lab_host(url)
        && !is_verified_owned_host(&target)
        && !is_of_start(url, led_from, takes_away);
    held.then_some(FenceReason::DestructivePath)
}

/// Whether two addresses are one but for what follows a `#`, and for a `?` with nothing behind it.
fn is_same_page(one: &str, other: &str) -> bool {
    let page = |url: &str| {
        let mut url = Url::parse(url).ok()?;
        url.set_fragment(None);
        if url.query() == Some("") {
            url.set_query(None);
        }
        Some(url)
    };
    page(one).is_some_and(|one| page(other) == Some(one))
}

/// Why the request hook answers a scan's request to a verified-owned host with a 204,
/// by what the scan may do there ([`OwnSiteScan`]). [`hold_reason`] and
/// [`strict_hold_reason`] let every request to such a host pass. `operation` is the name a
/// header gives the operation, and no body is known.
pub fn own_site_hold_reason(
    method: &str,
    url: &str,
    operation: Option<&str>,
    sender: Sender,
) -> Option<FenceReason> {
    held_on_own_site(method, url, sender, || hides_its_operation(url, operation))
}

/// [`own_site_hold_reason`] for a sender that tells by itself whether a write `hides` an
/// operation a yes does not cover.
pub(crate) fn held_on_own_site(
    method: &str,
    url: &str,
    sender: Sender,
    hides: impl FnOnce() -> bool,
) -> Option<FenceReason> {
    let scan = own_site_scan()?;
    if !sender.scan || is_loopback_host(url) || !is_verified_owned_host(url) {
        return None;
    }
    let write = !is_read(method);
    if !scan.sends_to(url) {
        if sender.websocket {
            return Some(FenceReason::WebSocket);
        }
        if write {
            return Some(FenceReason::Mutation);
        }
    }
    // A script or a picture with such a name does nothing.
    if !write && !sender.page_request {
        return None;
    }
    beyond_a_yes(method, url).or_else(|| (write && hides()).then_some(FenceReason::Mutation))
}

/// Why the user's yes to a scan of their own site does not cover a request: it ends the
/// session, deletes, or writes to an address that costs money or reaches people. The
/// request hook holds it and no check repeats it.
pub fn beyond_a_yes(method: &str, url: &str) -> Option<FenceReason> {
    if signs_out(url) {
        return Some(FenceReason::AuthInvalidation);
    }
    if deletes(method, url) {
        return Some(FenceReason::DestructivePath);
    }
    (!is_read(method) && pays_or_reaches_people(url)).then_some(FenceReason::Mutation)
}

/// [`beyond_a_yes`] for the name of an operation at an address that takes many.
pub fn operation_beyond_a_yes(name: &str) -> bool {
    operation_takes_a_thing_away(name)
        || [&SIGNS_OUT, &DESTRUCTIVE_PATH, &PAYS_OR_REACHES_PEOPLE]
            .iter()
            .any(|pattern| pattern.is_match(name))
}

/// Whether the address of `url` takes many operations, so that only the request says which
/// one it is.
pub fn takes_many_operations(url: &str) -> bool {
    Url::parse(url).is_ok_and(|url| MANY_OPERATIONS.is_match(url.path()))
}

/// The name a header (`operation`) or the address gives the operation of a request.
pub(crate) fn named_operation(url: &str, operation: Option<&str>) -> Option<String> {
    let named = operation.map(str::to_owned).or_else(|| {
        let url = Url::parse(url).ok()?;
        let (_, name) = url
            .query_pairs()
            .find(|(field, _)| field == "operationName")?;
        Some(name.into_owned())
    });
    named.filter(|name| !name.is_empty())
}

/// Whether a write may be an operation a yes does not cover: its name
/// ([`named_operation`]) is one, or the address takes many and nothing names it.
fn hides_its_operation(url: &str, operation: Option<&str>) -> bool {
    match named_operation(url, operation) {
        Some(name) => operation_beyond_a_yes(&name),
        None => takes_many_operations(url),
    }
}

/// Whether an address reads like a write to it costs money or reaches people, by its path,
/// its query or its subdomain. The name of the site says nothing about that.
pub(crate) fn pays_or_reaches_people(url: &str) -> bool {
    let subdomain = || {
        let site = scope_key(url)?;
        let parsed = Url::parse(url).ok()?;
        let host = parsed.host_str()?.trim_end_matches('.');
        Some(host.strip_suffix(site.as_str())?.to_owned())
    };
    PAYS_OR_REACHES_PEOPLE.is_match(&path_and_query(url))
        || subdomain().is_some_and(|name| PAYS_OR_REACHES_PEOPLE.is_match(&name))
}

pub fn is_read(method: &str) -> bool {
    READ_METHODS.contains(&method.to_ascii_uppercase().as_str())
}

/// Whether `url` reads like it ends the session.
pub fn ends_session(url: &str) -> bool {
    AUTH_INVALIDATION.is_match(&path_and_query(url))
}

/// Whether a request to `url` signs its sender out. To revoke a token is not that.
fn leaves_the_site(url: &str) -> bool {
    static LEAVES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:^|[^a-z])(?:log|sign)[-_+]?(?:out|off)(?:all)?(?:[^a-z]|$)")
            .expect("built-in pattern compiles")
    });
    LEAVES.is_match(&INNER_WORD.replace_all(&path_and_query(url), "$1-$2"))
}

/// [`ends_session`], also where the address joins its words: `/userLogout`, `/log-off-all`.
pub fn signs_out(url: &str) -> bool {
    sign_out_in(&path_and_query(url)).is_some()
}

/// What signs out in `text`, of an address without percent encoding.
fn sign_out_in(text: &str) -> Option<String> {
    let split = INNER_WORD.replace_all(text, "$1-$2");
    let word = AUTH_INVALIDATION.find(text);
    let word = word.or_else(|| SIGN_OUT_ADDRESS.find(&split))?.as_str();
    let word = word.trim_matches(|c: char| !c.is_ascii_alphabetic());
    Some(word.to_lowercase())
}

/// [`taken_by`] for what signs out: `do=logout`.
pub fn signed_out_by(url: &Url) -> Option<(&str, String)> {
    let query = url.query().filter(|_| !signs_out(url.path()))?;
    let mut pairs = query.split('&');
    pairs.find_map(|pair| {
        let text = percent_encoding::percent_decode_str(pair).decode_utf8_lossy();
        Some((pair, sign_out_in(&text)?))
    })
}

/// Whether the text of a link or a button says that it ends the session, in the languages
/// that most sites are written in.
pub fn says_sign_out(text: &str) -> bool {
    // German, French, Spanish, Italian, Portuguese, Dutch, Swedish, Danish, Norwegian, Polish,
    // Turkish, Russian, Japanese, Chinese and Korean.
    const SAYS: [&str; 24] = [
        "abmelden",
        "ausloggen",
        "se d\u{e9}connecter",
        "d\u{e9}connexion",
        "cerrar sesi\u{f3}n",
        "esci",
        "disconnetti",
        "terminar sess\u{e3}o",
        "sair",
        "uitloggen",
        "afmelden",
        "logga ut",
        "log ud",
        "logg ut",
        "wyloguj",
        "wyloguj si\u{119}",
        "\u{e7}\u{131}k\u{131}\u{15f}",
        "\u{432}\u{44b}\u{439}\u{442}\u{438}",
        "\u{30ed}\u{30b0}\u{30a2}\u{30a6}\u{30c8}",
        "\u{30b5}\u{30a4}\u{30f3}\u{30a2}\u{30a6}\u{30c8}",
        "\u{9000}\u{51fa}\u{767b}\u{5f55}",
        "\u{9000}\u{51fa}",
        "\u{767b}\u{51fa}",
        "\u{b85c}\u{adf8}\u{c544}\u{c6c3}",
    ];
    static ENGLISH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:log|sign)[ -]?(?:out|off)(?: (?:now|of|from|all|everywhere)\b.*)?$")
            .expect("built-in pattern compiles")
    });
    let text = text
        .trim_matches(|c: char| !c.is_alphanumeric())
        .to_lowercase();
    text.chars().count() <= 40 && (SAYS.contains(&&*text) || ENGLISH.is_match(&text))
}

/// Whether the request reads like it deletes or cancels something, by its method or its
/// address. On loopback and a lab host `/cart/clear` and `?mode=del` do not: the checks try them
/// there. An agent that marks the user's own site a lab target opens nothing.
///
/// A read is judged by what it orders ([`takes_away`]) and not by a word that its query only has:
/// `?deleted=0` and `?status=cancelled` are filters of a list. The name of an operation is an order.
pub fn deletes(method: &str, url: &str) -> bool {
    let operation = || {
        let name = named_operation(url, None);
        name.is_some_and(|name| DESTRUCTIVE_PATH.is_match(&name))
    };
    if is_read(method) && !takes_away(url) && !operation() {
        return false;
    }
    let address = path_and_query(url);
    method.eq_ignore_ascii_case("DELETE")
        || DESTRUCTIVE_PATH.is_match(&address)
        || (!is_disposable(url) && (takes_a_thing_away(&address) || query_takes_away(url)))
}

/// Whether the host of `url` is there to be changed: loopback or a lab host, and never the
/// user's own site.
pub fn is_disposable(url: &str) -> bool {
    is_loopback_host(url) || (is_session_lab_host(url) && !is_verified_owned_host(url))
}

/// Whether the address of `url` takes something away: its path reads like it deletes or cancels
/// something, or clears, empties or erases a thing (`/cart/clear`), or its query orders it. `clear`
/// alone says nothing (`/weather/clear`). A scan that only watches goes by this, and so do the
/// links of a Red Team scan. A filter (`?status=cancelled`) takes nothing away.
pub fn takes_away(url: &str) -> bool {
    path_takes_away(url) || query_takes_away(url)
}

/// [`takes_away`], or the query only names it: `?status=cancelled`. The strict fence goes by this,
/// where a read held by mistake only loses its response shape.
pub fn names_a_deletion(url: &str) -> bool {
    reads_like_a_deletion(&path_and_query(url)) || query_takes_away(url)
}

/// The page that `link` names for an app that runs in the browser, as an address of its own:
/// `https://a.test/cart/clear` for `https://a.test/#!/cart/clear`. Opening it can act, and no
/// request says it. `None` for an anchor of a page: `#delete-account`.
pub fn route_of(link: &str) -> Option<Url> {
    let mut page = Url::parse(link).ok()?;
    let route = page.fragment()?;
    let route = route.strip_prefix('!').unwrap_or(route).to_owned();
    if !route.starts_with('/') {
        return None;
    }
    let (path, query) = match route.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (&*route, None),
    };
    page.set_fragment(None);
    page.set_path(path);
    page.set_query(query);
    Some(page)
}

/// Whether the query of `url` orders to delete something or to clear a thing: a page of an older
/// site does that at once, `list.php?mode=del&id=7`, `ajax.php?do=clear_cart`.
pub fn query_takes_away(url: &str) -> bool {
    let orders = |query: &str| query.split('&').any(|pair| order_in_query(pair).is_some());
    Url::parse(url).is_ok_and(|url| url.query().is_some_and(orders))
}

/// The pair of the query of `url` that says that it takes something away, with the word that does:
/// one that orders it before one that only names it. `None` when the path says it already.
pub fn taken_by(url: &Url) -> Option<(&str, String)> {
    let query = url.query().filter(|_| !path_takes_away(url.as_str()))?;
    let mut pairs = query.split('&');
    let order = pairs.find_map(|pair| Some((pair, order_in_query(pair)?.to_owned())));
    order.or_else(|| {
        let mut pairs = query.split('&');
        pairs.find_map(|pair| Some((pair, named_in(pair)?)))
    })
}

/// The word by which `pair` of a query names a deletion, also when it orders none.
fn named_in(pair: &str) -> Option<String> {
    let pair = percent_encoding::percent_decode_str(pair).decode_utf8_lossy();
    let word = DESTRUCTIVE_PATH.find(&pair).map(|word| word.as_str());
    word.or_else(|| taken_in(&pair)).map(str::to_lowercase)
}

/// The page of a `url` that only names a deletion ([`names_a_deletion`]) and takes nothing away
/// ([`takes_away`]): the address without the pairs of its query that name it, `/orders` for
/// `/orders?status=cancelled`. `None` for any other address.
pub fn page_without_names(url: &str) -> Option<String> {
    if takes_away(url) || !names_a_deletion(url) {
        return None;
    }
    let mut page = Url::parse(url).ok()?;
    let pairs = page.query()?.split('&');
    let left: Vec<&str> = pairs.filter(|pair| named_in(pair).is_none()).collect();
    let left = left.join("&");
    page.set_query(Some(&*left).filter(|left| !left.is_empty()));
    Some(page.into())
}

/// Whether the path of `url` alone reads like it takes something away. Of the query only an id
/// beside `del` counts: `/article/del?id=7`.
fn path_takes_away(url: &str) -> bool {
    let address = url.split('#').next().unwrap_or(url);
    let (page, query) = address.split_once('?').unwrap_or((address, ""));
    let path = path_and_query(page);
    reads_like_a_deletion(&path) || del_in_path(&path, query).is_some()
}

/// Whether `address`, a path that can have a query, reads like it deletes or cancels something, or
/// clears a thing.
fn reads_like_a_deletion(address: &str) -> bool {
    DESTRUCTIVE_PATH.is_match(address) || takes_a_thing_away(address)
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
    if is_loopback_host(url) || is_lab_host(url) {
        return rule_block(url);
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

/// Epoch milliseconds.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub fn record_fence_block(method: &str, url: &str, reason: FenceReason) {
    record_page_block(None, method, url, reason);
}

/// [`record_fence_block`] for a request of the page in `tab`.
pub fn record_page_block(tab: Option<u64>, method: &str, url: &str, reason: FenceReason) {
    let ts = now_ms();
    let mut state = lock(&STATE);
    state.blocks.push_back(FenceBlock {
        method: method.to_string(),
        url: url.to_string(),
        ts,
        reason,
        tab,
    });
    while state.blocks.len() > BLOCKS_CAP {
        state.blocks.pop_front();
    }
}

pub fn get_fence_blocks() -> Vec<FenceBlock> {
    lock(&STATE).blocks.iter().cloned().collect()
}

/// The blocks since `since` (epoch milliseconds) in the tab `worker` acted in last and in the
/// windows that came of it, the newest first.
pub(crate) fn worker_blocks_since(since: u64, worker: &str) -> Vec<FenceBlock> {
    let state = lock(&STATE);
    let Some((_, tab)) = state.worker_tabs.iter().find(|(known, _)| known == worker) else {
        return Vec::new();
    };
    let mut tabs = vec![*tab];
    // They stand in the order they opened, so that of a window comes after it.
    for (window, opener) in &state.scan_windows {
        if tabs.contains(opener) {
            tabs.push(*window);
        }
    }
    let new = state.blocks.iter().rev();
    new.take_while(|block| block.ts >= since)
        .filter(|block| block.tab.is_some_and(|tab| tabs.contains(&tab)))
        .cloned()
        .collect()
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
        clear_owned_hosts();
        crate::scope::clear_scope();
        crate::scope::set_scan_target(None);
        crate::scope_rules::clear_rules();
        set_own_site_scan(None);
    }

    const OWN: &str = "https://own.example.com/notes";

    /// The rule of a scan whose question about the host of [`OWN`] got a yes.
    fn yes() -> OwnSiteScan {
        OwnSiteScan::Forms("https://own.example.com/".to_owned())
    }

    /// [`super::strict_hold_reason`] of a request that no other page led to.
    fn strict_hold_reason(url: &str, sender: Sender) -> Option<FenceReason> {
        super::strict_hold_reason(Some(7), url, [None; 2], sender)
    }

    /// The hosts the rules for the user's own site leave alone.
    const OTHERS: [&str; 3] = [
        "https://lab.example.org/x",
        "http://127.0.0.1:8099/x",
        "https://shop.example.net/x",
    ];

    #[test]
    fn a_link_that_signs_out_is_known_by_its_address_and_by_its_text() {
        for url in [
            "https://a.test/logout",
            "https://a.test/account/SignOut.aspx",
            "https://a.test/?do=log-off",
            "https://a.test/userLogout",
        ] {
            assert!(signs_out(url), "{url}");
        }
        for url in ["https://a.test/blog-offers", "https://a.test/login"] {
            assert!(!signs_out(url), "{url}");
        }
        for text in [
            "Sign out",
            " Log off ",
            "LOGOUT",
            "Sign out of all devices",
            "Abmelden",
            "[\u{b85c}\u{adf8}\u{c544}\u{c6c3}]",
        ] {
            assert!(says_sign_out(text), "{text}");
        }
        for text in [
            "Log",
            "How to sign out",
            "Sign in",
            "",
            "Logout page design",
        ] {
            assert!(!says_sign_out(text), "{text}");
        }
    }

    #[test]
    fn a_scan_without_a_yes_changes_nothing_on_an_own_host() {
        let _clean = isolated(reset);
        set_owned_hosts(&["own.example.com"]);
        // An agent that marks the host a lab target opens nothing.
        set_lab_hosts(&["own.example.com", "lab.example.org"]);
        let held = |method, url| own_site_hold_reason(method, url, None, SCAN_PAGE);
        assert_eq!(held("POST", OWN), None);
        set_own_site_scan(Some(OwnSiteScan::Held));
        for method in ["POST", "PUT", "PATCH", "DELETE", "MERGE"] {
            assert_eq!(held(method, OWN), Some(FenceReason::Mutation), "{method}");
        }
        assert_eq!(held("GET", OWN), None);
        assert_eq!(
            held("GET", "https://own.example.com/notes/delete"),
            Some(FenceReason::DestructivePath)
        );
        let socket = Sender {
            websocket: true,
            ..SCAN_PAGE
        };
        assert_eq!(
            own_site_hold_reason("GET", OWN, None, socket),
            Some(FenceReason::WebSocket)
        );
        for other in OTHERS {
            assert_eq!(held("POST", other), None, "{other}");
        }
        set_own_site_scan(None);
        assert_eq!(held("POST", OWN), None);
    }

    #[test]
    fn a_scan_that_may_send_forms_deletes_nothing_and_stays_signed_in() {
        let _clean = isolated(reset);
        set_owned_hosts(&["own.example.com"]);
        set_lab_hosts(&["lab.example.org"]);
        let held = |method, url| own_site_hold_reason(method, url, None, SCAN_PAGE);
        // Without such a scan the rules are not there, whatever else runs.
        acquire_strict_fence();
        assert_eq!(held("DELETE", OWN), None);
        set_own_site_scan(Some(yes()));
        assert_eq!(held("POST", OWN), None);
        assert_eq!(held("DELETE", OWN), Some(FenceReason::DestructivePath));
        assert_eq!(
            held("POST", "https://own.example.com/api/deleteNote"),
            Some(FenceReason::DestructivePath)
        );
        assert_eq!(
            held("GET", "https://own.example.com/logout"),
            Some(FenceReason::AuthInvalidation)
        );
        for other in OTHERS {
            assert_eq!(held("DELETE", other), None, "{other}");
        }
    }

    #[test]
    fn a_yes_signs_out_at_no_spelling_of_the_address() {
        let _clean = isolated(reset);
        set_owned_hosts(&["own.example.com"]);
        set_own_site_scan(Some(yes()));
        let held = |method: &str, path: &str| {
            let url = format!("https://own.example.com/{path}");
            own_site_hold_reason(method, &url, None, SCAN_PAGE)
        };
        for path in [
            "users/sign_out",
            "auth/log-out",
            "account/log_off",
            "api/userLogout",
            "api/logoutAll",
            "rpc/userLogout",
            "UserSignOut.do",
            "api/userlogout",
            "auth/logoutall",
            "auth/logOut",
            "api/revokeSessions",
            "session?do=log%5Fout",
            "session?submit=Log+Out",
        ] {
            for method in ["GET", "POST"] {
                let reason = held(method, path);
                assert_eq!(
                    reason,
                    Some(FenceReason::AuthInvalidation),
                    "{method} {path}"
                );
            }
        }
        for path in [
            "blog-offers",
            "design-outline",
            "catalog-out-of-stock",
            "catalog/office",
            "login",
            "catalogoutlet",
            "blogoffers",
            "dialogoutput",
            "api/designOutlines",
            "api/catalogOffers",
            "api/catalogOutOfStock",
            "tokens/revoked",
            "search?q=designoutlet",
        ] {
            assert_eq!(held("GET", path), None, "{path}");
        }
    }

    #[test]
    fn a_yes_orders_nothing_and_reaches_no_people() {
        let _clean = isolated(reset);
        set_owned_hosts(&["own.example.com", "pay.example.com"]);
        let held =
            |method: &str, url: &str, at: Sender| own_site_hold_reason(method, url, None, at);
        set_own_site_scan(Some(yes()));
        // A write without a page behind it (a beacon) is one too.
        let beacon = Sender {
            page_request: false,
            ..SCAN_PAGE
        };
        for path in [
            "api/orders",
            "contact",
            "api/invites",
            "api/team/inviteMember",
            "checkout/confirm",
            "api/%73end",
            "api/bookings",
            "api?action=subscribe",
        ] {
            let url = format!("https://own.example.com/{path}");
            for sender in [SCAN_PAGE, beacon] {
                let reason = held("POST", &url, sender);
                assert_eq!(reason, Some(FenceReason::Mutation), "{path}");
            }
            // The pages about them only read.
            assert_eq!(held("GET", &url, SCAN_PAGE), None, "{path}");
        }
        for path in ["api/notes", "api/projects/7", "settings/profile"] {
            let url = format!("https://own.example.com/{path}");
            assert_eq!(held("POST", &url, SCAN_PAGE), None, "{path}");
        }
        // The subdomain says what a host is for, the name of the site does not.
        set_owned_hosts(&["pay.example.com", "app.paperorder.test"]);
        for (host, reason) in [
            ("pay.example.com", Some(FenceReason::Mutation)),
            ("app.paperorder.test", None),
        ] {
            let url = format!("https://{host}/api/notes");
            set_own_site_scan(Some(OwnSiteScan::Forms(url.clone())));
            assert_eq!(held("POST", &url, SCAN_PAGE), reason, "{host}");
        }
    }

    #[test]
    fn a_yes_counts_for_the_host_and_port_that_was_asked_about() {
        let _clean = isolated(reset);
        // Stored without a port, a host is proven at all of them.
        set_owned_hosts(&["own.example.com", "api.example.com"]);
        let others = [
            "https://api.example.com/notes",
            "https://own.example.com:8443/notes",
            "http://own.example.com/notes",
        ];
        let held = |method: &str, url: &str| own_site_hold_reason(method, url, None, SCAN_PAGE);
        set_own_site_scan(Some(yes()));
        assert_eq!(held("POST", OWN), None);
        for other in others {
            assert_eq!(held("POST", other), Some(FenceReason::Mutation), "{other}");
            assert_eq!(held("GET", other), None, "{other}");
            note_own_write("POST", other, SCAN_PAGE);
        }
        assert_eq!(take_own_writes(), []);
        set_own_site_scan(Some(OwnSiteScan::Forms(others[1].to_owned())));
        assert_eq!(held("POST", others[1]), None);
        assert_eq!(held("POST", OWN), Some(FenceReason::Mutation));
        // A site asked about at `http` leads its visitors to `https`.
        set_own_site_scan(Some(OwnSiteScan::Forms(others[2].to_owned())));
        assert_eq!(held("POST", others[2]), None);
        assert_eq!(held("POST", OWN), None);
        assert_eq!(held("POST", others[1]), Some(FenceReason::Mutation));
    }

    #[test]
    fn an_address_of_many_operations_is_judged_by_the_name() {
        let _clean = isolated(reset);
        set_owned_hosts(&["own.example.com"]);
        set_own_site_scan(Some(yes()));
        let held = |path: &str, operation: Option<&str>| {
            let url = format!("https://own.example.com/{path}");
            own_site_hold_reason("POST", &url, operation, SCAN_PAGE).is_some()
        };
        assert!(!held("graphql", Some("CreateNote")));
        assert!(!held("graphql?operationName=CreateNote", None));
        for name in ["placeOrder", "SendInvite", "deleteNote", "userLogout"] {
            assert!(held("graphql", Some(name)), "{name}");
            assert!(
                held(&format!("graphql?operationName={name}"), None),
                "{name}"
            );
        }
        // Nothing names the operation.
        for path in [
            "graphql",
            "api/gql/",
            "rpc",
            "v1/json-rpc",
            "graphql?operationName=",
        ] {
            assert!(held(path, None), "{path}");
        }
        // These name it in the path.
        for path in ["api/trpc/notes.create", "rpc/createNote"] {
            assert!(!held(path, None), "{path}");
        }
        assert!(held("rpc/placeOrder", None));
    }

    #[test]
    fn a_beacon_is_the_scans_when_its_tabs_were_on_the_page_that_sent_it() {
        let _clean = isolated(reset);
        let page = "https://own.example.com/notes?x=1";
        let user = "https://news.example/";
        // An API scan explores: nobody tells its beacons from the user's.
        acquire_strict_fence();
        assert!(is_the_scans(None, Some(user)));
        release_strict_fence();
        set_own_site_scan(Some(OwnSiteScan::Held));
        judge_tools();
        // No tab works for the scan yet.
        add_scan_page(page);
        assert!(!is_the_scans(None, Some(page)) && !is_the_scans(None, None));
        add_scan_tab(7);
        add_scan_page(page);
        assert!(is_the_scans(Some(7), Some(user)) && !is_the_scans(Some(8), Some(page)));
        assert!(is_the_scans(None, Some("https://own.example.com/other")));
        for unknown in [None, Some("about:blank")] {
            assert!(is_the_scans(None, unknown), "{unknown:?}");
        }
        for other in [
            user,
            "https://own.example.com:8443/",
            "http://own.example.com/",
        ] {
            assert!(!is_the_scans(None, Some(other)), "{other}");
        }
        // The next scan starts without them.
        set_own_site_scan(None);
        set_own_site_scan(Some(OwnSiteScan::Held));
        judge_tools();
        add_scan_tab(9);
        assert!(!is_the_scans(None, Some(page)));
    }

    #[test]
    fn the_owners_own_tab_is_not_held_by_a_scan_of_their_site() {
        let _clean = isolated(reset);
        set_owned_hosts(&["own.example.com"]);
        let owner = Sender {
            scan: false,
            ..SCAN_PAGE
        };
        for scan in [OwnSiteScan::Held, yes()] {
            set_own_site_scan(Some(scan));
            assert_eq!(own_site_hold_reason("DELETE", OWN, None, owner), None);
        }
    }

    #[test]
    fn only_the_writes_of_a_scan_with_a_yes_to_an_own_host_are_kept() {
        let _clean = isolated(reset);
        set_owned_hosts(&["own.example.com"]);
        let owner = Sender {
            scan: false,
            ..SCAN_PAGE
        };
        note_own_write("POST", OWN, SCAN_PAGE);
        set_own_site_scan(Some(yes()));
        note_own_write("GET", OWN, SCAN_PAGE);
        note_own_write("POST", OWN, owner);
        for other in OTHERS {
            note_own_write("POST", other, SCAN_PAGE);
        }
        assert_eq!(take_own_writes(), []);
        note_own_write("POST", OWN, SCAN_PAGE);
        assert_eq!(take_own_writes().len(), 1);
        note_own_write("POST", OWN, SCAN_PAGE);
        set_own_site_scan(None);
        assert_eq!(take_own_writes(), []);
    }

    #[test]
    fn a_scan_of_an_own_site_counts_its_tabs_without_the_strict_fence() {
        let _clean = isolated(reset);
        add_scan_tab(7);
        assert!(!is_scan_tab(7));
        set_own_site_scan(Some(OwnSiteScan::Held));
        add_scan_tab(7);
        assert!(is_scan_tab(7));
        set_own_site_scan(None);
        assert!(!is_scan_tab(7));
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

    fn user_sets(include: &[&str], exclude: &[&str]) {
        let list = |rules: &[&str]| rules.iter().map(|rule| rule.to_string()).collect();
        crate::scope_rules::set_rules(crate::scope_rules::ScopeRules {
            include: list(include),
            exclude: list(exclude),
        });
    }

    #[test]
    fn a_mass_send_keeps_to_the_rules_of_the_user_on_this_computer_too() {
        let _clean = isolated(reset);
        user_sets(&[], &["localhost:3000/logout*", "staging.test/pay*"]);
        set_lab_hosts(&["staging.test"]);
        for (url, kept) in [
            ("http://localhost:3000/x", false),
            ("http://127.0.0.1:3000/logout", true),
            ("https://staging.test/x", false),
            ("https://staging.test/pay", true),
        ] {
            assert_eq!(active_send_block(url).is_some(), kept, "{url}");
        }
    }

    /// The fence holds the writes on the whole site. An address the user ruled out is on it.
    #[test]
    fn the_fence_holds_writes_to_an_excluded_address_as_before() {
        let _clean = isolated(reset);
        user_sets(&["shop.test"], &["shop.test/pay*"]);
        crate::scope::set_scope(&["shop.test"]);
        acquire_fence();
        for url in ["https://shop.test/pay", "https://shop.test/cart"] {
            assert_eq!(
                hold_reason("POST", url),
                Some(FenceReason::Mutation),
                "{url}"
            );
        }
        // An agent lifted its own scope, and the rules of the user still make one.
        crate::scope::clear_scope();
        assert_eq!(
            hold_reason("POST", "https://shop.test/pay"),
            Some(FenceReason::Mutation)
        );
    }

    #[test]
    fn a_page_an_agent_acts_in_keeps_to_the_rules_of_the_user() {
        let _clean = isolated(reset);
        user_sets(&["shop.test/a/*"], &["*/logout*", "pay.test"]);
        let [call, asset] = [true, false].map(|page_request| Sender {
            page_request,
            ..Sender::default()
        });
        let held = |tab: Option<u64>, page: Option<&str>, url: &str, sender: Sender, leaves| {
            rule_hold_reason(tab, page, url, sender, leaves).is_some()
        };
        let page = Some("https://shop.test/a/");
        agent_acts(7, page, None);
        for (url, sender, leaves, kept) in [
            ("https://shop.test/a/logout", call, true, true),
            ("https://shop.test/a/logout", asset, false, true),
            ("https://pay.test/charge", call, false, true),
            ("https://shop.test/a/cart", call, true, false),
            // The rule is about the paths of this host: it holds for a call, and the page
            // still gets its scripts.
            ("https://shop.test/admin", call, false, true),
            ("https://shop.test/static/a.js", asset, false, false),
            // The page goes to another host, and it only calls one.
            ("https://evil.test/", call, true, true),
            ("https://cdn.test/api", call, false, false),
        ] {
            assert_eq!(held(Some(7), page, url, sender, leaves), kept, "{url}");
            // A beacon names its page alone.
            assert_eq!(held(None, page, url, sender, leaves), kept, "{url}");
            // Another tab is the user's, and so is a page of another site.
            assert!(!held(Some(8), page, url, sender, leaves));
            assert!(!held(None, Some("https://mine.test/"), url, sender, leaves));
            assert!(!held(None, None, url, sender, leaves));
        }
        let logout = "https://shop.test/logout";
        // The page went on, and the tab it opened is the agent's as well.
        agent_page(7, "https://next.test/");
        add_scan_window(9, 7);
        assert!(held(None, Some("https://next.test/x"), logout, call, false));
        assert!(held(Some(9), None, logout, call, false));
        user_acts(7);
        user_acts(9);
        assert!(!held(Some(7), page, logout, call, true));
        assert!(!held(None, page, logout, call, false));
    }

    #[test]
    fn the_pages_of_a_scan_keep_to_the_rules_of_the_user() {
        let _clean = isolated(reset);
        user_sets(&[], &["shop.test/logout*"]);
        let logout = "https://shop.test/logout";
        let held = || rule_hold_reason(None, None, logout, SCAN_PAGE, true);
        assert_eq!(held(), None);
        set_own_site_scan(Some(OwnSiteScan::Held));
        assert_eq!(held(), Some(FenceReason::OutOfScope));
        agent_acts(7, None, Some("one"));
        let address = format!("{logout}?token=t");
        // The scan opened the page in the second one by itself: no call led to it.
        for tab in [7, 8] {
            record_page_block(Some(tab), "GET", &address, FenceReason::OutOfScope);
        }
        record_page_block(
            Some(7),
            "POST",
            "https://shop.test/x",
            FenceReason::Mutation,
        );
        // Another agent did not lead there.
        assert!(ruled_out_since(0, None).is_empty());
        let said = ruled_out_since(0, Some("one"));
        assert_eq!(said.len(), 1);
        assert!(
            said[0].contains(logout) && !said[0].contains("token"),
            "{said:?}"
        );
        assert!(ruled_out_since(u64::MAX, Some("one")).is_empty());
        user_acts(7);
    }

    /// Two sites of one project often stand side by side on shared hosting. They are two
    /// sites now, and the fence still holds the writes of the page to the other one.
    #[test]
    fn the_fence_holds_writes_to_a_neighbour_on_shared_hosting() {
        let _clean = isolated(reset);
        crate::scope::set_scope(&["shop.vercel.app", "shop.co.kr"]);
        acquire_fence();
        for (url, held) in [
            ("https://shop.vercel.app/x", true),
            ("https://shop-api.vercel.app/orders", true),
            ("https://shop.netlify.app/x", false),
            ("https://bank.co.kr/x", false),
        ] {
            assert_eq!(hold_reason("POST", url).is_some(), held, "{url}");
        }
    }

    /// A rule for every host names none, so it opens nothing to a flood.
    #[test]
    fn a_mass_send_needs_a_host_in_the_scope() {
        let _clean = isolated(reset);
        user_sets(&["*/api/*"], &[]);
        assert!(active_send_block("https://any.test/api/x").is_some());
        assert!(active_send_block("http://localhost:3000/api/x").is_none());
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

    /// Addresses that clear, empty, erase or `del` a thing.
    const TAKES_A_THING_AWAY: [&str; 27] = [
        "/clear-cart",
        "/clearCart",
        "/clear_cart",
        "/clearcart.php",
        "/cart-clear",
        "/cart/clear",
        "/cart/7/clear",
        "/cart/clear/7",
        "/cart/clear.json",
        "/cart/clear.js",
        "/clear/cart",
        "/%63art/clear",
        "/trash/empty",
        "/mail/emptyTrash",
        "/account/erase",
        "/erase-account",
        "/history/clear",
        "/ajax.php?action=clear_cart",
        "/devices/7/wipe",
        "/board/del.php?id=7",
        "/bbs/del_ok.asp",
        "/comment_del.php",
        "/item/del/7",
        "/user/7/del",
        "/article/del?id=7",
        "/api/delComment",
        "/delUser.do",
    ];

    #[test]
    fn the_strict_fence_holds_an_address_that_takes_a_thing_away() {
        let _clean = isolated(reset);
        set_lab_hosts(&["lab.example.org"]);
        acquire_strict_fence();
        let held = |url: &str| strict_hold_reason(url, SCAN_PAGE);
        for path in TAKES_A_THING_AWAY {
            let there = held(&format!("https://shop.example.com{path}"));
            assert_eq!(there, Some(FenceReason::DestructivePath), "{path}");
            for open in ["http://127.0.0.1:8099", "https://lab.example.org"] {
                assert_eq!(held(&format!("{open}{path}")), None, "{open}{path}");
            }
        }
    }

    #[test]
    fn the_strict_fence_lets_a_page_with_a_form_or_a_usual_name_through() {
        let _clean = isolated(reset);
        acquire_strict_fence();
        for path in [
            "/account/reset",
            "/password/reset",
            "/reset-password",
            "/password/change",
            "/cart/add",
            "/items/create",
            "/posts/7/edit",
            "/drafts/save",
            "/profile/update",
            "/users/7/unblock",
            "/clear",
            "/empty",
            "/clearance",
            "/weather/clear",
            "/catalog/clear",
            // Goods of a shop, and a text.
            "/clear-bags",
            "/bags/clear",
            "/collections/clear/products",
            "/clear-cart-policy",
            // A piece of a script that the scan reads.
            "/static/js/EmptyCart.1a2b3c4d.chunk.js",
            "/_next/static/chunks/app/cart/empty/page-1a2b.js",
            "/cart?clear=1",
            "/cart?sort=clear",
            // An airport and words of Spanish.
            "/flights/DEL",
            "/costa-del-sol",
            "/noticias/del/dia",
            "/model",
            "/del-monte",
        ] {
            let url = format!("https://shop.example.com{path}");
            assert_eq!(strict_hold_reason(&url, SCAN_PAGE), None, "{path}");
        }
    }

    #[test]
    fn a_yes_does_not_cover_an_address_or_an_operation_that_takes_a_thing_away() {
        let _clean = isolated(reset);
        set_owned_hosts(&["own.example.com"]);
        // An agent that marks the own host a lab target opens nothing.
        set_lab_hosts(&["own.example.com", "lab.example.org"]);
        let by_query = ["/list.php?mode=del&id=7", "/?act=comment_del_ok"];
        for path in TAKES_A_THING_AWAY.iter().chain(&by_query) {
            let held = |site: &str| beyond_a_yes("GET", &format!("{site}{path}"));
            let own = held("https://own.example.com");
            assert_eq!(own, Some(FenceReason::DestructivePath), "{path}");
            for lab in ["http://127.0.0.1:8099", "https://lab.example.org"] {
                assert_eq!(held(lab), None, "{lab}{path}");
            }
        }
        // The filter of a list, a place and a field order nothing.
        for query in [
            "mode=view&tab=del",
            "page=1&del_flag=0",
            "delFlag=0",
            "del_yn=Y",
            "deleted=0",
            "deleteYn=N",
            "status=cancelled",
            "page=ofertas_del_dia",
            "from=bom&to=del",
            "operationName=GetItems&deleted=0",
        ] {
            let list = format!("https://own.example.com/list.php?{query}");
            assert_eq!(beyond_a_yes("GET", &list), None, "{query}");
        }
        // To write such a state deletes too, and so does an operation with that name.
        let destructive = Some(FenceReason::DestructivePath);
        let item = "https://own.example.com/items/7?deleted=1";
        assert_eq!(beyond_a_yes("PUT", item), destructive);
        let operation = "https://own.example.com/graphql?operationName=DeleteItem";
        assert_eq!(beyond_a_yes("GET", operation), destructive);
        for name in ["ClearCart", "emptyTrash", "delComment", "cart.clear"] {
            assert!(operation_beyond_a_yes(name), "{name}");
        }
        for name in ["ClearWeather", "ResetFilters", "CartItems", "isCartEmpty"] {
            assert!(!operation_beyond_a_yes(name), "{name}");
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

    /// A scan that only watches the site at `target` runs, and the tab 7 is its own.
    fn watches(target: &str) {
        crate::scope::set_scan_target(Some(target));
        set_own_site_scan(Some(OwnSiteScan::Held));
        acquire_fence();
        add_scan_tab(7);
    }

    #[test]
    fn a_scan_that_only_watches_holds_what_takes_a_thing_away_in_its_own_tabs() {
        let _clean = isolated(reset);
        set_lab_hosts(&["lab.example.org"]);
        set_owned_hosts(&["own.example.com"]);
        let held = |tab, url: &str, sender| watch_hold_reason(tab, url, [None; 2], sender);
        let link = "https://shop.example.com/account/delete";
        watches("https://shop.example.com/");
        let destructive = Some(FenceReason::DestructivePath);
        for path in TAKES_A_THING_AWAY
            .iter()
            .chain(&["/list.php?mode=del&id=7"])
        {
            let there = |host: &str| held(Some(7), &format!("{host}{path}"), SCAN_PAGE);
            assert_eq!(there("https://shop.example.com"), destructive, "{path}");
            for open in ["http://127.0.0.1:8099", "https://lab.example.org"] {
                assert_eq!(there(open), None, "{open}{path}");
            }
        }
        assert_eq!(held(Some(7), link, SCAN_PAGE), destructive);
        let page = "https://shop.example.com/cart";
        assert_eq!(held(Some(7), page, SCAN_PAGE), None);
        // The user's tab, and a request that no tab sent.
        assert_eq!(held(Some(8), link, SCAN_PAGE), None);
        assert_eq!(held(None, link, SCAN_PAGE), None);
        let part = Sender {
            page_request: false,
            ..SCAN_PAGE
        };
        let socket = Sender {
            websocket: true,
            ..SCAN_PAGE
        };
        assert_eq!(held(Some(7), link, part), None);
        assert_eq!(held(Some(7), link, socket), None);
        // The user's own site has a rule of its own, and so has a Red Team scan.
        crate::scope::set_scan_target(Some(OWN));
        assert_eq!(held(Some(7), link, SCAN_PAGE), None);
        crate::scope::set_scan_target(Some("https://shop.example.com/"));
        judge_tools();
        assert_eq!(held(Some(7), link, SCAN_PAGE), None);
        // The write fence of a crawl is no scan.
        reset();
        acquire_fence();
        assert_eq!(held(Some(7), link, SCAN_PAGE), None);
    }

    /// The user named the page, and `/remove-background` can be a tool.
    #[test]
    fn a_scan_that_only_watches_loads_the_page_it_was_started_at() {
        let _clean = isolated(reset);
        watches("shop.example.com/remove-background");
        let start = "https://shop.example.com/remove-background";
        let there = "https://www.shop.example.com/en/remove-background?ref=x";
        let held = |url, from| watch_hold_reason(Some(7), url, from, SCAN_PAGE).is_some();
        let cart = "https://shop.example.com/cart";
        // Its site leads on from there, also by a script to an address that redirects once more.
        for from in [[None, None], [None, Some(cart)], [Some(cart), None]] {
            assert!(!held(start, from), "{from:?}");
        }
        for from in [
            [Some(start), None],
            [None, Some(start)],
            [Some(there), Some(start)],
        ] {
            assert!(!held(there, from), "{from:?}");
        }
        // Another way to the same page is a link like any other.
        assert!(held(there, [None; 2]) && held(there, [Some(there), Some(cart)]));
        // A start page that says nothing of it does not lead to a deletion.
        crate::scope::set_scan_target(Some("shop.example.com/leave"));
        assert!(held(there, [Some("https://shop.example.com/leave"), None]));
    }

    #[test]
    fn the_strict_fence_lets_the_start_page_load_and_no_press_on_it_go_on() {
        let _clean = isolated(reset);
        crate::scope::set_scan_target(Some("shop.example.com/remove-background"));
        acquire_strict_fence();
        // Both holds of an exploring scan, one after the other as in the hook.
        acquire_fence();
        add_scan_tab(7);
        let held = |url: &str, from| {
            super::strict_hold_reason(Some(7), url, from, SCAN_PAGE)
                .or_else(|| watch_hold_reason(Some(7), url, from, SCAN_PAGE))
        };
        let start = "https://shop.example.com/remove-background";
        let there = "https://www.shop.example.com/en/remove-background?ref=x";
        let cart = "https://shop.example.com/cart";
        let destructive = Some(FenceReason::DestructivePath);
        assert_eq!(held(start, [None, Some(cart)]), None);
        let by_itself = [None, Some(start)];
        assert_eq!(held(there, [Some(there), Some(cart)]), destructive);
        for from in [[Some(start), None], by_itself, [Some(there), Some(start)]] {
            assert_eq!(held(there, from), None, "{from:?}");
        }
        // A press on the start page goes on from there too, but the page itself still loads, and
        // so does the one it leads to.
        agent_acts(7, Some(start), None);
        let pressed = "https://shop.example.com/uploads/7/delete";
        assert_eq!(held(pressed, by_itself), destructive);
        assert_eq!(held(start, [None; 2]), None);
        assert_eq!(held(&format!("{start}?"), [None; 2]), None);
        assert_eq!(held(there, by_itself), None);
        assert_eq!(held(there, [None; 2]), None);
        user_acts(7);
        // The next scan starts anew.
        release_strict_fence();
        acquire_strict_fence();
        assert_eq!(held(there, [None; 2]), destructive);
        // It still ends no session, and a socket opens nowhere.
        let out = "https://shop.example.com/logout";
        assert_eq!(held(out, by_itself), Some(FenceReason::AuthInvalidation));
        let socket = Sender {
            websocket: true,
            ..SCAN_PAGE
        };
        let socket = super::strict_hold_reason(Some(7), start, [None; 2], socket);
        assert_eq!(socket, Some(FenceReason::WebSocket));
        // A list by a state is a page to start at too. Any other start page leads to no deletion.
        let list = "https://shop.example.com/orders?status=cancelled";
        crate::scope::set_scan_target(Some(list));
        assert_eq!(held(list, [None; 2]), None);
        crate::scope::set_scan_target(Some(cart));
        assert_eq!(held(there, [Some(cart), None]), destructive);
    }

    #[test]
    fn a_route_behind_a_hash_is_an_address_of_its_own() {
        let route = |link: &str| route_of(link).map(String::from);
        for (link, page) in [
            ("https://a.test/#/cart/clear", "https://a.test/cart/clear"),
            ("https://a.test/app?x=1#!/a?b=2", "https://a.test/a?b=2"),
            ("https://a.test/#//b.test/x", "https://a.test//b.test/x"),
        ] {
            assert_eq!(route(link).as_deref(), Some(page), "{link}");
        }
        for link in [
            "https://a.test/x",
            "https://a.test/#del",
            "https://a.test/#!x",
        ] {
            assert_eq!(route(link), None, "{link}");
        }
    }

    /// Addresses whose query orders to take something away. Their paths say nothing.
    const ORDERS: [&str; 19] = [
        "list.php?action=delete&id=7",
        "list.php?mode=del&id=7",
        "board.php?act=comment_del_ok&no=7",
        "board.php?mode=board_del_proc&id=7",
        "cart.php?act=cart_del_item&id=7",
        "cart.php?act=delCart&id=7",
        "ajax.php?do=item_del_7",
        "ajax.php?do=clear_cart",
        "index.php?route=checkout/cart/remove&key=7",
        "index.php?r=item/delete&id=7",
        "api.php?method=cart.remove",
        "item.php?type=del&id=7",
        "item.php?w=del&id=7",
        "cart?remove_item=7",
        "item.php?delete=7",
        "cart.php?del=7",
        "cart/?empty-cart",
        "api.php?action=drop_item&id=7",
        "graphql?query=mutation{deleteItem(id:7){id}}",
    ];

    /// Addresses whose query has such a word as a state, a field, a place or a search. The strict
    /// fence holds the first ones.
    const NO_ORDERS: [&str; 24] = [
        "orders?status=cancelled",
        "items?deleted=false",
        "rest/v1/products?select=*&deleted_at=is.null",
        "api/orders?isDeleted=false",
        "api/items?includeRemoved=false",
        "api/items?delete_yn=N",
        "search?q=cancel",
        "search?keyword=how+to+delete",
        "list.php?cate=stain-remover",
        "list.php?cate=noise-cancelling",
        "graphql?query={orders{id cancelledAt}}",
        "graphql?variables={\"includeRemoved\":false}",
        "api/items?del_yn=N",
        "api/items?delYn=N",
        "api/list?filter={\"del\":0}",
        "search?q=drop+shipping",
        "api/search?q=del",
        "stores?city=Del+Mar",
        "list?city=costa-del-sol",
        "flights?from=DEL&to=BOM",
        "products?filter=price-drop",
        "api/products?sort=price_drop",
        "api/locations?type=drop-off",
        "api/orders?operationName=GetCancelReasons",
    ];

    #[test]
    fn a_query_takes_away_when_it_orders_it_and_not_when_it_names_it() {
        let host = "https://shop.example.com/";
        let says = |rule: fn(&str) -> bool, path: &&&str| rule(&format!("{host}{path}"));
        let not_seen: Vec<&&str> = ORDERS.iter().filter(|it| !says(takes_away, it)).collect();
        assert_eq!(not_seen, [&""; 0]);
        let not_held = ORDERS.iter().filter(|it| !says(names_a_deletion, it));
        assert_eq!(not_held.count(), 0);
        let taken: Vec<&&str> = NO_ORDERS.iter().filter(|it| says(takes_away, it)).collect();
        assert_eq!(taken, [&""; 0]);
        let held = NO_ORDERS.iter().filter(|it| says(names_a_deletion, it));
        let held: Vec<&str> = held.copied().collect();
        let mut named = NO_ORDERS[..12].to_vec();
        named.push(NO_ORDERS[23]);
        assert_eq!(held, named);
    }

    #[test]
    fn a_route_and_a_bare_name_order_it_and_a_state_and_a_field_do_not() {
        let says = |path: &&str| takes_away(&format!("https://shop.example.com/{path}"));
        let orders = [
            "index.php?s=/cart/delete/id/7",
            "?q=node/7/delete",
            "index.php?page=item/del&id=7",
            "address?id_address=1&delete",
            "index.php?id_product=7&deleteproduct",
            "item.php?post_delete=7",
            "cart.php?remove=0",
            "cart.php?del=0",
            "item.php?flag=del&id=7",
            "index.php?page=user_del&id=7",
            "index.php?page=del_post&id=7",
            "index.php?page=board_del_save",
            "index.php?to=item/del&id=7",
        ];
        let not_seen: Vec<&str> = orders.into_iter().filter(|it| !says(it)).collect();
        assert_eq!(not_seen, [""; 0]);
        let no_orders = [
            "orders?status=cancel",
            "orders?tab=cancel",
            "login?cancel_url=/home",
            "api/items?is_delete=1",
            "api/items?del_yn=",
            "api/items?del_yn=Y",
            "api/items?delete_yn=Y",
            "api/items?delyn=Y",
            "api/items?del_flag=0",
            "api/items?delFlag=0",
            "api/items?del_flg=0",
            "api/items?deleted=0",
            "api/items?sort=is_del",
            "api/items?sort=del_yn",
            "index.php?page=ofertas_del_dia",
            "api/fares?from=del&to=bom",
            "api/fares?from=bom&to=del",
            "api/fares?origin=bom&destination=del",
        ];
        let taken: Vec<&str> = no_orders.into_iter().filter(says).collect();
        assert_eq!(taken, [""; 0]);
    }

    #[test]
    fn an_address_that_only_names_a_deletion_has_a_page_without_it() {
        let host = "https://shop.example.com/";
        let page = |path: &str| page_without_names(&format!("{host}{path}"));
        for (path, left) in [
            ("orders?status=cancelled", "orders"),
            (
                "index.php?page=orders&status=cancelled",
                "index.php?page=orders",
            ),
            ("search?q=cancel", "search"),
            (
                "list?a=1&deleted=false&b=%2F&q=clear-cart",
                "list?a=1&b=%2F",
            ),
            ("app?tab=canc%65l#/orders", "app#/orders"),
        ] {
            assert_eq!(page(path), Some(format!("{host}{left}")), "{path}");
        }
        // One that takes something away has none, and one that says nothing needs none.
        let others = [
            "cart/clear?tab=cancel",
            "list.php?mode=del&status=cancelled",
            "orders",
        ];
        for path in ORDERS.iter().chain(&others) {
            assert_eq!(page(path), None, "{path}");
        }
        // The wide rule closes none of these pages.
        let pages: Vec<String> = NO_ORDERS.iter().filter_map(|path| page(path)).collect();
        assert_eq!(pages.len(), 13);
        let closed: Vec<&String> = pages.iter().filter(|page| names_a_deletion(page)).collect();
        assert_eq!(closed, [&""; 0]);
    }

    /// What the report shows of such an address: the pair that says it, and its word.
    #[test]
    fn the_pair_that_orders_it_says_it_before_one_that_names_it() {
        let by = |path: &str| {
            let url = Url::parse(&format!("https://shop.example.com/{path}")).unwrap();
            taken_by(&url).map(|(pair, word)| format!("{pair} by {word}"))
        };
        let said = [
            ("list?deleted=false&mode=del&id=7", "mode=del by del"),
            ("list?status=Cancelled&id=7", "status=Cancelled by cancel"),
            ("cart?lang=en&empty-cart", "empty-cart by empty"),
            ("search?q=clear-cart", "q=clear-cart by clear"),
        ];
        for (path, pair) in said {
            assert_eq!(by(path).as_deref(), Some(pair), "{path}");
        }
        assert_eq!(by("cart/clear?mode=del"), None);
        assert_eq!(by("cart?id=7"), None);
    }

    #[test]
    fn an_exploring_scan_never_signs_itself_out() {
        let _clean = isolated(reset);
        let held = Some(FenceReason::AuthInvalidation);
        let url = "http://127.0.0.1:8099/account/logOff.aspx";
        assert_eq!(strict_hold_reason(url, SCAN_PAGE), None);
        acquire_strict_fence();
        assert_eq!(strict_hold_reason(url, SCAN_PAGE), held);
        let api = "http://127.0.0.1:8099/api/session/logout";
        assert_eq!(strict_hold_reason(api, SCAN_PAGE), held);
        // The user signs out in a tab of their own, and a token is no session.
        let owner = Sender {
            scan: false,
            ..SCAN_PAGE
        };
        assert_eq!(strict_hold_reason(url, owner), None);
        let token = "http://127.0.0.1:8099/api/tokens/7/revoke";
        assert_eq!(strict_hold_reason(token, SCAN_PAGE), None);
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
