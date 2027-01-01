//! The Red Team scan orchestrator — port of `src/renderer/src/stores/scan.ts`.
//!
//! Phases: auth bootstrap → discovery (same-site links) → per-tab worker pool
//! → endpoint collection → per-endpoint probe pool (probe+ intensity) → the
//! merged report. Workers are their own Claude CLI
//! sessions (MAX_PARALLEL at a time), pumped from the app's wake loop; the
//! scan never blocks the interface. The scope follow-up and the report are not
//! sessions: the scan works out the hosts and the app holds the findings, so it
//! asks for them with a [`ScanAction`] and the app does it.

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use rever_agent::claude_cli_protocol::Usage;
use rever_analysis::source_scan::SourceEndpoint;
use rever_chat_core::acp_permission::{RequestPermissionOutcome, RequestPermissionResponse};
use rever_chat_core::format_error::{TurnTrouble, turn_trouble};
use rever_chat_core::provider_notice::Refusal;
use rever_core::call_kind::call_kind;
use rever_core::traffic::{SCAN_ENTRIES, StoredRequest, TrafficStore};
use rever_scope::fence::is_loopback_host;
use rever_scope::scope::{open_to_scan, port_key, scope_key};
use rever_scope::site_pause::{self, SitePause};
use rever_tool_profile::risky_tools::own_cli_calls;
use rever_tools_api::caller::AgentId;
use rever_tools_api::tool::{TabRef, ToolDef};
use rever_tools_browser::explore_ledger::{
    ExploreLedger, PAGE_CAP, PageClaim, PageState, Unpressed, page_key as shape_of,
};
use rever_tools_browser::explore_share::ExploreShare;
use rever_tools_browser::languages::without_language;
use rever_tools_redteam::findings::{Finding, MachineFinding, merge_reported, reported};
use rever_tools_redteam::kept::{KeptRequest, NeedsScan};
use rever_ui_kit::i18n::Lang;
use serde_json::{Value, json};

use crate::agent::{AgentEvent, AgentSession};
use crate::scan_analysts::{Answers, add_calls, add_suspicions};
use crate::scan_report::{md_text, scrub, seen_in, sent_calls, takes_row};

mod activity;
mod again;
mod book;
mod checks;
mod endpoints;
pub(crate) mod fields;
/// Measures the machine probes against the loopback vuln lab.
#[cfg(test)]
mod lab;
mod leads;
mod log;
pub(crate) mod named;
mod novelty;
pub(crate) mod originals;
mod own_site;
mod press;
mod probes;
mod prompts;
mod proofs;
mod roles;
#[cfg(test)]
mod row_tests;
mod run_log;
mod seats;
#[cfg(test)]
mod second_round_tests;
mod seen_links;
mod start_page;
mod test_file;

pub(crate) use activity::endpoint as activity_endpoint;
pub use activity::{Activity, ActivityLog, Tag as ActivityTag, clean as clean_line};
pub(crate) use again::check_again;
pub(crate) use endpoints::{CapturedRequest, GoneCalls, parse_links, ws_candidates};
pub(crate) use leads::NamedCall;
pub use own_site::{asks_for_checks, explore_confirmed, is_own_site, is_real_site};
#[cfg(test)]
pub(crate) use run_log::Scratch;

use book::{Foreign, Held, LOADS, LetIn, names_note};
use checks::{MACHINE_CHECKS, checklist_for, checklist_keeping};
use endpoints::{
    KINDS_OF_ROWS, api_endpoints, calls_of, capture_note, captures_of, connected_hosts,
    ends_session, is_signed_in, merge_query_endpoints, page_key, page_of_link, page_templates,
    parse_ends, parse_takes, parse_varied_links, path_of, template_masks,
};
use leads::{Lead, SecondRound, Walked};
use log::{
    check_name, failed_checks, finding_saved, finding_title, machine_finding, shell_summary,
    short_tag, tool_action,
};
pub(crate) use press::{PressJob, Presser};
use probes::{
    BODY_FIELD_CAP, Checks, Early, Probe, ProbePlan, ProbeRun, body_fields, by_token_kind,
    found_at, is_silent, probe_confirmed, probe_fired, probe_plan, refused_paths, says,
};
use prompts::{
    PRESSED_LATER, PROBE_PROMPT, PROOF_RULE, SAVE_PROMPT, alt_tenant_prompt, auth_prompt,
    discovery_prompt, explore_prompt, lead_prompt, path_probe_prompt, throwaway_pass,
    throwaway_user, worker_prompt,
};
use proofs::Task;
pub(crate) use roles::Role;
pub(crate) use seats::Seats;

/// What stands beside the sign of a machine check that a session tried by itself.
const HELD: &str = "Against it: a session tried this here and says that the site refused it.";
/// What stands beside one when a session tried the like at that call.
const HELD_NEAR: &str = "A session tried something like this at the same call and says that the site refused it. It did not name this check with this parameter.";
/// What stands beside the sign of a check for foreign things when nobody can tell whether the
/// thing is one ([`LetIn`]).
const UNJUDGED: &str = "Not judged: before this check a session gave somebody a right to something of the first user, and the calls of the site do not say whether the second user has one to this. It is a weakness only when they have none.";

/// Why the site did not answer, a sentence for each of [`rever_tools_http::SILENCE`].
const SILENT: [&str; rever_tools_http::SILENCE.len()] = [
    "scan.silent.noHost",
    "scan.silent.refused",
    "scan.silent.timedOut",
    "scan.silent.failed",
    "scan.silent.busy",
    "scan.silent.redirects",
    "scan.silent.blocked",
];
/// How many of the checks that it did not answer the report names.
const SILENT_NAMED: usize = 10;

/// Endpoints with the same unproven sign of one check that get a session.
const SAME_SIGN: usize = 3;

/// How many workers start at once. The TypeScript pool capped at 8, but eight sessions
/// at once hit the model API's rate limits in the 2026-11-25 measurement and again on
/// 2026-11-30 (180 retries in one scan, 11 probe sessions that never got a turn), so it
/// starts at 4 and gets narrower while that happens, down to [`MIN_PARALLEL`].
/// `REVER_SCAN_PARALLEL` sets the starting size, to measure one against another.
const MAX_PARALLEL: usize = 4;
/// The pool size `REVER_SCAN_PARALLEL` sets, when it does.
static PARALLEL_SET: LazyLock<Option<usize>> = LazyLock::new(|| {
    std::env::var("REVER_SCAN_PARALLEL")
        .ok()
        .and_then(|size| size.parse().ok())
        .filter(|size| (MIN_PARALLEL..=64).contains(size))
});
const MIN_PARALLEL: usize = 2;
/// The most page tabs a Red Team scan holds at once, however many pages its list has.
const RED_TEAM_TABS: usize = 8;
/// How long the tab of a done page stays open at least, counted from when it opened: a
/// worker that ends at once still leaves the page the time to load and to call its API,
/// which the machine checks start from.
const PAGE_STAYS: Duration = Duration::from_secs(10);

/// The page tabs a Red Team scan holds while `sessions` workers run at once: one each,
/// and one each that loads meanwhile, so no worker waits for its page.
fn red_team_tabs(sessions: usize) -> usize {
    (2 * sessions).min(RED_TEAM_TABS)
}
/// How long the pool waits before starting the next worker after the model's API
/// refused one for its rate limit.
const API_BACKOFF: Duration = Duration::from_secs(20);
/// Workers a page or an endpoint gets when the model's API cuts one off.
const WORKER_TRIES: u8 = 2;
/// Pages in a row whose workers failed with their tries spent or ended without a
/// tool call, with none done in between, after which an exploring scan stops: the
/// model's usage limit or a lost sign in fails every worker, and without a page or
/// time limit nothing else would end the scan.
const FAILED_IN_A_ROW: u8 = 3;
const LOG_CAP: usize = 500;
/// Characters of the model's text one `text` event keeps.
const TEXT_CHARS: usize = 400;
/// How long a tab worker may run before the scan stops it. The Electron app
/// capped these at 6 minutes; the 2026-11-11 measurement (see
/// docs/redteam-scan-perf-design.md) cut the tail without losing findings at 6
/// minutes and halved them at 5, so do not lower it.
const WORKER_DEADLINE: Duration = Duration::from_secs(6 * 60);
/// The same cap for one endpoint probe, which the Electron app put at 4 minutes.
const PROBE_DEADLINE: Duration = Duration::from_secs(4 * 60);
/// How long the escalation phase may take to prove an impact. It used to have no
/// cap, and on 2026-11-30 it was still running when the measurement gave up.
const ESCALATE_DEADLINE: Duration = Duration::from_secs(4 * 60);
/// The end of [`ESCALATE_DEADLINE`] that is kept for storing what it proved.
const SAVE_TIME: Duration = Duration::from_secs(60);
/// Endpoints that get a model session of their own at most: each takes up to
/// [`PROBE_DEADLINE`].
const PROBE_CAP: usize = 30;
/// Endpoints the machine probes at most. A probe is a few requests and no model: 30
/// endpoints of the lab took 5 seconds on 2026-12-23.
const MACHINE_PROBE_CAP: usize = 100;
/// How many reads with a login are asked for a foreign origin when no answer allowed one.
/// shortcut: a grant that only a later read gives is missed, raise it when that happens.
const CORS_READS: usize = 5;
/// How long the phases before the workers may take. They run one after another and
/// hold everything up: on 2026-11-30 the alternate tenant took 6.6 minutes and the
/// discovery 9.7 minutes on one fixture, before a single page was looked at.
const AUTH_DEADLINE: Duration = Duration::from_secs(3 * 60);
const ALT_TENANT_DEADLINE: Duration = Duration::from_secs(3 * 60);
const DISCOVERY_DEADLINE: Duration = Duration::from_secs(5 * 60);
/// An API scan's tabs are watched at least this long after the last one opened.
const QUIET_MIN: Duration = Duration::from_secs(3);
/// How long the call count has to stay the same before the tabs count as quiet.
const QUIET_STILL: Duration = Duration::from_secs(2);
/// The longest an API scan watches its tabs after the last one opened.
const QUIET_CAP: Duration = Duration::from_secs(30);
/// How long a page gets after a worker's last call before its links are read.
const LINKS_SETTLE: Duration = Duration::from_millis(2500);
/// Pages that a scan has in another language and only looks at, at most.
const GLANCES: usize = 10;
/// Pages a scan opens at most that only the scripts of the site name.
const NAMED_PAGES: usize = 20;
/// Pages that are opened because only somebody without a session gets a link to them.
const VISITOR_PAGES: usize = 6;
/// Agents that work at once after the pressers walked through the pages.
const AGENTS_AFTER_WALK: usize = 3;
/// How long the page of a presser gets after its last press ([`Turn::settles_from`]).
const PRESS_SETTLE: Duration = Duration::from_millis(700);

/// Pages a Red Team scan asks its discovery session for at most, before the Pages value
/// thins them, and the most it opens when that value is `all`.
const FRONTIER_LINKS: usize = 200;
/// Links read from one page at most. A page can list them without end, and a limit has to
/// know how many it leaves out, so this one is far above any other.
const LINKS_READ: usize = 5_000;
/// How long an explore worker may go without a page action (a stuck model call or
/// page) before it is stopped.
const EXPLORE_IDLE: Duration = Duration::from_secs(3 * 60);
/// Explore workers at once, one per agent tab. Each one paints its tab (about 120MB
/// of GPU memory) and runs a CLI child next to it. Five is the owner's choice of
/// 2026-12-14.
///
/// It is what a scan starts with when the user did not say how many run at once
/// ([`ScanRun::set_agents`]). Their number has no upper bound.
const EXPLORE_PARALLEL: usize = 5;
/// What the empty field for the number of agents shows: [`EXPLORE_PARALLEL`].
pub(crate) const AGENTS_PLACEHOLDER: &str = "5";
/// Page actions in a row that found no new endpoint for the page
/// ([`novelty::novelty_key`]) before its explore worker ends.
pub const FRUITLESS_ACTIONS: u8 = 6;
/// Tool calls in a row without a new endpoint or a new field before a worker ends in a scan whose
/// pages a presser walked through: what is left there is known, and each costs all before it.
const IDLE_TURNS: u8 = 8;
/// Page actions in a row that found no new endpoint before an explore worker ends,
/// even while it fills one new form field after another: a long form and some more.
const FORM_ACTIONS: u8 = 40;
/// The most page actions one explore worker takes, for a page that finds a new
/// endpoint on every action. The page then counts as left unfinished.
const EXPLORE_ACTION_BACKSTOP: u8 = 100;
/// Pages of one template an exploring scan starts at most. The rest of the
/// template's pages leave the queue: the product pages of a shop have the same
/// controls.
const PAGES_PER_TEMPLATE: usize = 2;
/// Pages under one parent path ([`parent_shape`]) an exploring scan queues at most.
/// Without a page limit this is what keeps a blog's thousand posts from getting a
/// worker each: `/article/how-to` and `/article/why` are names, not ids, so the
/// page key keeps them apart.
const PAGES_PER_PARENT: usize = 8;
/// Pages of one shape ([`parent_shape`]) in a row that found no new endpoint, after
/// the shape's first explored page, before the rest of the shape is left out. A
/// page that finds one starts the count again.
const SHAPE_REPEATS: u8 = 2;
/// [`SHAPE_REPEATS`] for sibling pages whose last segment is a plain word
/// (`/tag/react`, `/tag/vite`). Pages right under `/` are no such group.
const WORD_REPEATS: u8 = 4;
/// Pages in a row of a host other than the target's that found no new endpoint
/// before the rest of the host is left out. The target's host never closes.
const HOST_REPEATS: u8 = 5;

/// Pages in a row that show one address with other names in the query and found no new endpoint
/// before the rest of them is left out: `/list?a=1` and `/list?b=2` are one list.
const FILTER_REPEATS: u8 = 2;

/// A kind of page group that is sampled, not walked ([`ScanRun::repeat_groups`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Group {
    /// Pages of one shape: `/article/*`.
    Items,
    /// Plain word siblings under one parent: `/tag/`.
    Words,
    /// One page with another query: `/list?`.
    Filters,
    /// Pages of one host other than the target's.
    Host,
}

impl Group {
    /// Pages in a row that found no new endpoint before the group closes.
    fn repeats(self) -> u8 {
        match self {
            Group::Items => SHAPE_REPEATS,
            Group::Words => WORD_REPEATS,
            Group::Filters => FILTER_REPEATS,
            Group::Host => HOST_REPEATS,
        }
    }
}

/// How the pages of one group went.
#[derive(Debug, Default)]
struct ShapeRun {
    /// The group had its [`Group::repeats`]: its other pages are left out.
    closed: bool,
    /// The explored pages in the order their agents began: the number of the agent, whether
    /// the page found a new endpoint, and its shape.
    pages: Vec<(u32, bool, String)>,
}
/// The page budget a Red Team scan starts with when the dialog's field is empty. It opens
/// a page without a model.
const RED_TEAM_PAGES: u32 = 24;
/// The pages an API Scan without model workers watches when no limit was given. It
/// opens a tab for each of them at once.
const WATCH_PAGES: u32 = 16;

/// The page budget of a `purpose` scan when the user gives none. An API Scan has
/// none: it explores until its queue is empty.
pub fn default_pages(purpose: ScanPurpose) -> Option<u32> {
    match purpose {
        ScanPurpose::RedTeam => Some(RED_TEAM_PAGES),
        ScanPurpose::ApiScan => None,
    }
}

/// What the empty page field of a `purpose` scan shows: its page budget, or `all`.
pub fn pages_placeholder(purpose: ScanPurpose) -> String {
    default_pages(purpose).map_or_else(|| "all".to_owned(), |pages| pages.to_string())
}

/// The page budget the text of the page field stands for: a number up to
/// [`FRONTIER_LINKS`], `None` for `all` in either language, and [`default_pages`] for an
/// empty field and for what is neither.
pub fn typed_pages(purpose: ScanPurpose, text: &str) -> Option<u32> {
    let text = text.trim();
    // The empty field of an API Scan shows this word.
    let is_all = |lang: Lang| text.eq_ignore_ascii_case(lang.t("scan.bar.allPages"));
    if is_all(Lang::En) || is_all(Lang::Ko) {
        return None;
    }
    text.parse()
        .ok()
        .map(|pages: u32| pages.clamp(1, FRONTIER_LINKS as u32))
        .or_else(|| default_pages(purpose))
}

/// The page budget a Red Team scan of `target` starts with when the field is empty:
/// the same for every host.
pub fn redteam_default_pages(_target: &str) -> Option<u32> {
    default_pages(ScanPurpose::RedTeam)
}

/// The empty-field page placeholder for a Red Team scan of `target`: the page budget
/// it starts with.
pub fn redteam_pages_placeholder(target: &str) -> String {
    redteam_default_pages(target).map_or_else(|| "all".to_owned(), |pages| pages.to_string())
}

/// The Pages stat: `12 of 57`, or the first number alone when nothing says of how many.
fn pages_label(seen: u32, limit: Option<u32>) -> String {
    match limit {
        Some(limit) => format!("{seen} of {limit}"),
        None => seen.to_string(),
    }
}

/// Whether a path segment names an item rather than a screen: it has a hyphen, an
/// underscore or a digit, is long, is a code of capital letters or a folded id.
/// `/admin/users` is a screen, `/article/how-to` and `/coin/EUR` are items.
fn names_an_item(segment: &str) -> bool {
    if rever_core::endpoint_path::names_a_program(segment) {
        return false;
    }
    segment.starts_with(':')
        || segment.len() > 20
        || segment.contains(['-', '_'])
        || segment.contains(|c: char| c.is_ascii_digit())
        || rever_cli_spec::cli_spec::is_code(segment)
}

/// Whether the address `link` is that of a page for somebody without a session: one that makes an
/// account or finds a password again.
fn is_for_visitors(link: &str) -> bool {
    const NAMES: [&str; 15] = [
        "createaccount",
        "findid",
        "findpassword",
        "findpw",
        "forgot",
        "forgotpassword",
        "join",
        "lostpassword",
        "newaccount",
        "passwordforgot",
        "passwordreset",
        "register",
        "registration",
        "resetpassword",
        "signup",
    ];
    let Ok(url) = url::Url::parse(link) else {
        return false;
    };
    let route = url.fragment().filter(|route| route.starts_with('/'));
    let path = route.unwrap_or(url.path());
    let last = path.split('?').next().unwrap_or(path);
    let last = last
        .rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or_default();
    // `signup.php` too.
    let name = last.split('.').next().unwrap_or(last).to_lowercase();
    let name: String = name.chars().filter(|c| c.is_alphanumeric()).collect();
    NAMES.contains(&name.as_str())
}

/// The shape of a page without the names of its query, but for what names its screen. `None` when
/// that is the same.
fn unfiltered(shape: &str) -> Option<String> {
    let bare = |part: &str| {
        let (path, query) = part.split_once('?').unwrap_or((part, ""));
        let screen: Vec<&str> = query.split('&').filter(|name| name.contains('=')).collect();
        match screen.is_empty() {
            true => path.to_owned(),
            false => format!("{path}?{}", screen.join("&")),
        }
    };
    let page = match shape.split_once('#') {
        Some((page, route)) => format!("{}#{}", bare(page), bare(route)),
        None => bare(shape),
    };
    (page != shape).then_some(page)
}

/// The parent of a page's shape ([`shape_of`]) that [`PAGES_PER_PARENT`] counts
/// under: its path, or its hash route when it has one, without the last segment
/// (`/article/*` for `/article/how-to`). `None` for a top level page and for a last
/// segment that names a screen ([`names_an_item`]): those always queue.
/// [`parent_group`] gives the parent of a screen as `/my/`.
fn parent_group(url: &str) -> Option<String> {
    let key = shape_of(url)?;
    let rest = key.split_once("://")?.1;
    let page = &rest[rest.find('/')?..];
    let (path, route) = page.split_once('#').unwrap_or((page, ""));
    let path = path.split('?').next().unwrap_or(path);
    let (head, tail) = if route.is_empty() {
        (String::new(), path)
    } else {
        let mark = if route.starts_with('!') { "#!" } else { "#" };
        let route = route.trim_start_matches('!');
        (
            format!("{path}{mark}"),
            route.split('?').next().unwrap_or(route),
        )
    };
    let (parent, last) = tail.rsplit_once('/')?;
    (!parent.is_empty()).then(|| {
        if names_an_item(last) {
            format!("{head}{parent}/*")
        } else {
            format!("{head}{parent}/")
        }
    })
}

/// The shape of a page whose last segment names an item, under its parent:
/// `/article/*`. `None` for a top level page and for a screen.
fn parent_shape(url: &str) -> Option<String> {
    parent_group(url).filter(|parent| parent.ends_with("/*"))
}
/// The longest an API scan reads the target's links before it starts, counted from
/// when the target's tab opened; also how long the app waits for one read's answer.
pub(crate) const SCAN_LINKS_WAIT: Duration = Duration::from_secs(10);
/// Same-site pages besides the target that end the start reads once the target had its
/// [`LINKS_SETTLE`], and at once when there is one for each agent.
const START_PAGES: usize = 2;
/// The start reads end when the page's links stayed the same this long.
const START_SETTLE: Duration = Duration::from_secs(3);
/// The wait between two start reads.
const START_READ_AGAIN: Duration = Duration::from_millis(500);
/// The only tools an explore worker may call ([`crate::agent::SCAN_TOOL_ALLOW`]).
pub const EXPLORE_TOOLS: &[&str] = &[
    "browser_snapshot",
    "browser_click",
    "browser_type",
    "browser_select_option",
    "browser_navigate",
    "list_requests",
    "list_endpoints",
];
/// [`EXPLORE_TOOLS`] of a public target: without `list_requests`, which returns the
/// URLs of every site in the capture and so of the user's other tabs.
pub const EXPLORE_TOOLS_PUBLIC: &[&str] = &[
    "browser_snapshot",
    "browser_click",
    "browser_type",
    "browser_select_option",
    "browser_navigate",
    "list_endpoints",
];
/// The tools of [`EXPLORE_TOOLS`] that act on the page and count toward the cap.
const EXPLORE_ACTIONS: &[&str] = &[
    "browser_click",
    "browser_type",
    "browser_select_option",
    "browser_navigate",
];

/// Whether an API scan of `target` explores its pages with model workers without
/// asking: a loopback host, lab or not.
pub fn can_explore(target: &str) -> bool {
    is_loopback_host(&rever_core::address::normalize_address(target))
}

/// Whether exploring `target` needs the user's yes first: a public host
/// ([`holds_write_fence`]), or a lab host off loopback, which may be a real site.
pub fn explore_asks(target: &str) -> bool {
    holds_write_fence(target)
        || (!can_explore(target)
            && rever_scope::fence::is_lab_host(&rever_core::address::normalize_address(target)))
}

/// Whether an API scan of `target` may explore: [`can_explore`], or a target that
/// [`explore_asks`] the user said yes to for this scan (`confirmed`). A private
/// address or a local name that is not lab stays closed either way.
pub fn may_explore(target: &str, confirmed: bool) -> bool {
    can_explore(target) || (confirmed && explore_asks(target))
}

/// Marks `hosts` as lab targets for one test, one such test at a time (the lab list is
/// process wide), and clears them when dropped.
#[cfg(test)]
pub(crate) fn lab_hosts_for_test(hosts: &[&str]) -> LabHostsForTest {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    rever_scope::fence::set_lab_hosts(hosts);
    LabHostsForTest { _serial: serial }
}

#[cfg(test)]
pub(crate) struct LabHostsForTest {
    _serial: std::sync::MutexGuard<'static, ()>,
}

/// [`lab_hosts_for_test`] with `hosts` as the ones the user proved.
#[cfg(test)]
pub(crate) fn own_hosts_for_test(hosts: &[&str]) -> LabHostsForTest {
    let guard = lab_hosts_for_test(&[]);
    rever_scope::fence::set_owned_hosts(hosts);
    guard
}

#[cfg(test)]
impl Drop for LabHostsForTest {
    fn drop(&mut self) {
        rever_scope::fence::clear_lab_hosts();
        rever_scope::fence::clear_owned_hosts();
    }
}

/// An exploring API scan that waits for two of its tabs: `load` is to load `page` and
/// `read` is to give the links of its page.
#[cfg(test)]
pub(crate) fn waiting_for_tabs_for_test(load: usize, page: &str, read: usize) -> ScanRun {
    let mut scan = ScanRun::api_scan(page, 5);
    scan.set_explore(true, false);
    scan.phase = Phase::Workers;
    scan.slots = vec![load, read];
    scan.loading.insert(load, page.to_owned());
    scan.collecting.insert(read);
    scan
}

/// A lab host off loopback for tests: a site no other test of this crate names.
#[cfg(test)]
pub(crate) const LAB_OFF_LOOPBACK: &str = "https://shop.lab-asks-first.test/";

/// A test hook: the agent and model a scan's sessions run on when `value` names
/// them, as `REVER_TEST_SCAN_MODEL` does for a test instance that a harness starts
/// and no one clicks (`scan-bench api`). A `glm` model is GLM through the Claude CLI.
/// A `gpt-` or `codex` model is Codex, for which the bench supplies a Codex adapter
/// as the CLI. Other names stay with the Claude CLI. Nothing named leaves the app's
/// default.
pub fn test_scan_model_named(
    value: Option<&str>,
) -> Option<(rever_ui_state::constants::AcpAgentId, String)> {
    use rever_ui_state::constants::AcpAgentId;
    let model = value?.trim();
    if model.is_empty() {
        return None;
    }
    if model.starts_with("gpt-") || model.starts_with("codex") {
        return Some((AcpAgentId::Codex, model.to_owned()));
    }
    // `glm` alone is GLM at its own default, which the picker calls `default`.
    let glm = model.starts_with("glm");
    Some((
        if glm {
            AcpAgentId::Glm
        } else {
            AcpAgentId::ClaudeCode
        },
        match (glm, model) {
            (true, "glm") => "default".to_owned(),
            _ => model.to_owned(),
        },
    ))
}

/// Whether this build reads test hooks: a debug build, or one built with
/// `--features test-hooks` for a harness. A release build a user runs acts on none.
pub(crate) const TEST_HOOKS: bool = cfg!(any(debug_assertions, feature = "test-hooks"));

/// What `read` finds when the build reads test hooks (`hooks`). Else it is not called.
fn test_value(hooks: bool, read: impl FnOnce() -> Option<String>) -> Option<String> {
    hooks.then(read).flatten()
}

/// The test hook [`test_scan_model_named`] for this process's environment
/// (`REVER_TEST_SCAN_MODEL`), read only by a build with test hooks ([`TEST_HOOKS`]).
/// It names the default agent and model of the scan dialog and nothing else: no
/// fence and no cap reads it.
pub fn test_scan_model_from_env() -> Option<(rever_ui_state::constants::AcpAgentId, String)> {
    let asked = test_value(TEST_HOOKS, || std::env::var("REVER_TEST_SCAN_MODEL").ok());
    let selected = test_scan_model_named(asked.as_deref());
    if std::env::var_os("REVER_CLAUDE_CLI").is_some()
        && let Some(line) = test_hook_line(selected.as_ref(), asked.as_deref())
    {
        eprintln!("{line}");
    }
    selected
}

/// The line a harness waits for on stderr before it starts a scan: the hook is on,
/// and the scan's workers run the model `asked` on GLM, Codex or Claude. `None` for
/// another model name or no hook, so a harness that sees no line starts no scan.
fn test_hook_line(
    selected: Option<&(rever_ui_state::constants::AcpAgentId, String)>,
    asked: Option<&str>,
) -> Option<String> {
    use rever_ui_state::constants::AcpAgentId;
    let agent = match selected? {
        (AcpAgentId::Glm, _) => "Glm",
        (AcpAgentId::Codex, _) => "Codex",
        // Only a full Claude name: any other name lands on this agent too.
        (AcpAgentId::ClaudeCode, model) if model.starts_with("claude-") => "Claude",
        _ => return None,
    };
    Some(format!("[scan-bench] {agent} {}", asked?.trim()))
}

/// What a scan is for. Both share the dialog, the phase machine and the tabs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScanPurpose {
    /// Find vulnerabilities: model workers per page, probes, escalation.
    #[default]
    RedTeam,
    /// Map the API the pages call. No model session: the pages open as tabs and the
    /// scan ends when their traffic goes quiet.
    ApiScan,
}

/// Whether an API scan of `target` holds writes back while it runs. A public host
/// does. A loopback or lab host does not, and neither does a private address: the
/// IP guard under the same fence would answer every request to it with a 204.
/// shortcut: only an IP literal, a name with no dot and the local suffixes count as
/// private. A public-looking name that resolves to a private address still gets the
/// fence; resolve the name first if LAN targets with real names show up.
pub fn holds_write_fence(target: &str) -> bool {
    let address = rever_core::address::normalize_address(target);
    if is_loopback_host(&address) || rever_scope::fence::is_lab_host(&address) {
        return false;
    }
    let Ok(url) = url::Url::parse(&address) else {
        return false;
    };
    match url.host() {
        Some(url::Host::Ipv4(ip)) => !rever_scope::ip_guard::is_forbidden_ip(ip.into()),
        Some(url::Host::Ipv6(ip)) => !rever_scope::ip_guard::is_forbidden_ip(ip.into()),
        Some(url::Host::Domain(name)) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            let local = [".local", ".lan", ".internal", ".home.arpa", ".localhost"]
                .iter()
                .any(|suffix| name.ends_with(suffix));
            name.contains('.') && !local
        }
        None => false,
    }
}

/// When an API scan's tabs are done: the traffic they make has gone quiet.
#[derive(Clone, Copy, Debug)]
struct Quiet {
    /// When the last tab opened.
    since: Instant,
    /// The call count seen last, and when it last changed.
    calls: usize,
    changed: Instant,
}

impl Quiet {
    fn new(at: Instant) -> Self {
        Self {
            since: at,
            calls: 0,
            changed: at,
        }
    }

    /// Another tab opened: the watch starts again from it.
    fn restart(&mut self, at: Instant) {
        self.since = at;
        self.changed = at;
    }

    /// A page was last used at `at`: what that set off gets its quiet seconds from then on.
    fn used(&mut self, at: Instant) {
        self.since = self.since.max(at);
        self.changed = self.changed.max(at);
    }

    /// Whether the call count, `calls` at `now`, stood still for [`QUIET_STILL`].
    fn still(&mut self, now: Instant, calls: usize) -> bool {
        if calls != self.calls {
            self.calls = calls;
            self.changed = now;
        }
        now.saturating_duration_since(self.changed) >= QUIET_STILL
    }

    /// Whether the tabs are done at `now`, with `calls` API calls counted so far.
    /// `waiting` is true while a tab has not opened yet. Done when every tab is open,
    /// the last one opened [`QUIET_MIN`] ago and the count stood still for
    /// [`QUIET_STILL`]. Or when the last tab opened [`QUIET_CAP`] ago, whatever else.
    fn settled(&mut self, now: Instant, calls: usize, waiting: bool) -> bool {
        let still = self.still(now, calls);
        let open_for = now.saturating_duration_since(self.since);
        open_for >= QUIET_CAP || !waiting && open_for >= QUIET_MIN && still
    }
}

// ── Orchestrator ─────────────────────────────────────────────────────────────

/// One line of the scan log, as the dialog renders it.
#[derive(Clone, Debug, PartialEq)]
pub struct ScanLine {
    pub kind: LineKind,
    pub text: String,
    /// Seconds into the scan when the line was pushed, shown as `MM:SS`.
    pub at: u32,
    /// The tab (or worker) the line came from, shown as `[N]`.
    pub tab: Option<String>,
    /// The agent whose worker wrote the line ([`ScanAgent::number`]).
    pub agent: Option<u32>,
}

/// What the scan keeps of one agent's tab between its workers.
#[derive(Debug)]
struct AgentTab {
    number: u32,
    tab: usize,
    page: String,
    actions: u8,
    /// New endpoints its page found ([`Pace::found`]).
    endpoints: u32,
    /// [`Pace::fruitless`] of its worker.
    fruitless: u8,
    action: Option<String>,
    /// When the tab was given its page.
    since: Instant,
    /// The scan gave the tab back ([`ScanAction::CloseTab`]): the next tab it opens is this
    /// agent's.
    free: bool,
}

/// One scan tab an agent works in, as the scan view shows it.
#[derive(Clone, Debug, PartialEq)]
pub struct ScanAgent {
    /// A1, A2 and on: given when its first tab joined the scan and never given again.
    pub number: u32,
    /// The tab's number, of the tab it has now.
    pub tab: usize,
    /// The page the tab was given last.
    pub page: String,
    /// A worker runs in the tab now.
    pub working: bool,
    /// Page actions the tab's worker took.
    pub actions: u8,
    /// New endpoints the tab's page found: exploring scans only.
    pub endpoints: Option<u32>,
    /// Page actions in a row that found none and filled no new form field, of
    /// [`FRUITLESS_ACTIONS`].
    pub fruitless: u8,
    /// The last thing a worker did in the tab, as the log says it.
    pub action: Option<String>,
}

/// The agent the scan view shows: the one the user picked while the scan has it, else
/// the first one at work, else the first one.
pub fn shown_agent(agents: &[ScanAgent], picked: Option<u32>) -> Option<&ScanAgent> {
    agents
        .iter()
        .find(|agent| Some(agent.number) == picked)
        .or_else(|| agents.iter().find(|agent| agent.working))
        .or_else(|| agents.first())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Phase,
    Tool,
    Finding,
    Error,
}

/// One tile of the scan's tab grid: the page a tab was opened for, what its
/// worker is doing there, and what it found (the ego-Lite "one space per
/// task" view, ported from the store's `scanTabs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabStatus {
    Opening,
    Inspecting,
    Done,
    Failed,
    /// Left out without a worker: a page of a template whose first two pages were
    /// started. Not done.
    Skipped,
}

#[derive(Clone, Debug)]
pub struct ScanTab {
    pub url: String,
    pub status: TabStatus,
    pub findings: u32,
}

/// A page or an endpoint waiting for its worker, with the number of workers that
/// were cut off on it before.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Job {
    url: String,
    attempts: u8,
    /// Tokens explore workers spent on this page, its retries included.
    tokens: u64,
    /// The one thing the worker is there for, in an API scan's second round.
    lead: Option<Lead>,
    /// What the session does with findings of the scan and nothing else.
    task: Option<Task>,
    /// Its row in a list differs from those of the other pages of its kind
    /// ([`parse_varied_links`]), so it is explored beside them.
    of_other_kind: bool,
    /// The scan has the page in another language: it is only looked at, for what it calls while
    /// it loads.
    glance: bool,
    /// A presser had the page before. The next one leaves out the gestures: nobody knows which of
    /// them it made, and one can send something.
    pressed: bool,
}

impl Job {
    fn new(url: String) -> Self {
        Self {
            url,
            attempts: 0,
            tokens: 0,
            lead: None,
            task: None,
            of_other_kind: false,
            glance: false,
            pressed: false,
        }
    }

    /// Whether its worker explores the page, which then is taken for the others.
    fn takes_its_page(&self) -> bool {
        self.lead.is_none() && !self.of_other_kind
    }
}

/// The requests of elements for one address.
#[derive(Clone, Debug, Default)]
pub(crate) struct Loads {
    pub(crate) requests: std::collections::HashSet<String>,
    pub(crate) statuses: BTreeSet<u16>,
}

/// Whether the answered call `request`, which `does` that at its address, changed something on
/// the site. A query is sent with POST too, and by each page that loads.
fn changes_something(request: &StoredRequest, does: &str) -> bool {
    const READS: [&str; 14] = [
        "count", "describe", "fetch", "find", "get", "list", "load", "lookup", "query", "read",
        "search", "show", "suggest", "view",
    ];
    let body = request.request_text().unwrap_or_default();
    let words = leads::words_of(does);
    let reads = |word: Option<&String>| word.is_some_and(|word| READS.contains(&word.as_str()));
    matches!(request.status, Some(200..=399))
        && !rever_scope::fence::is_read(&request.method)
        && !rever_scope::own_send::is_graphql_query(&body)
        && !reads(words.first())
        && !reads(words.last())
}

/// Whether a presser goes through the whole page of a job with `lead`: nobody was there, or
/// it is there once more ([`leads`]).
fn walks_through(lead: &Option<Lead>) -> bool {
    match lead {
        Some(Lead::Presses { labels, .. }) => labels.is_empty(),
        lead => lead.is_none(),
    }
}

/// A worker's name in the scan's log.
fn worker_name(id: u32) -> String {
    format!("w{id}")
}

/// The count an explore worker ends with (`DONE 4`), when it said one.
fn done_count(text: &str) -> Option<u32> {
    let rest = &text[text.find("DONE ")? + 5..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// `n` with a comma every three digits, as the log writes token counts.
pub(crate) fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Whether the model's API refused a worker for its rate limit (429) or was too busy
/// (529): what the CLI gives up with once its own retries are spent.
fn is_rate_limited(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    error.contains("429")
        || error.contains("529")
        || error.contains("rate limit")
        || error.contains("overloaded")
}

/// The tools a scan's sessions call, in the order the phases need them.
const SCAN_TOOLS: &[&str] = &[
    "list_requests",
    "get_request",
    "get_request_initiator",
    "finding_list",
    "finding_add",
    "finding_update",
    "scope_set",
    "scope_add",
    "browser_navigate",
    "browser_snapshot",
    "browser_type",
    "browser_click",
    "cookie_list",
    "cookie_set",
    "redteam_alt_session_set",
    "browser_tabs",
    "list_endpoints",
    "browser_evaluate",
    "browser_screenshot",
    "security_inspect",
    "scan_secrets",
    "grep_scripts",
    "extract_context",
    "noauth_probe",
    "idor_probe",
    "race_probe",
    "replay_request",
    "ssti_probe",
    "cmd_probe",
    "sqli_probe",
    "nosqli_probe",
    "path_write_probe",
    "payload_probe",
    "crlf_test",
    "lfi_probe",
    "path_probe",
    "raw_http",
    "shown_where",
    "script_runs",
    "ws_send",
    "get_ws_frames",
    "grpc_call",
];

/// [`SCAN_TOOLS`] with their arguments on one line each. The sessions reach the tools
/// through `revb`, so no schema is in their context, and in the 2026-11-30 baseline
/// looking them up was a third of all calls and the first five turns of every worker.
/// A tool the registry does not have is left out.
pub fn tool_cards(defs: &[ToolDef]) -> String {
    cards_of(SCAN_TOOLS, defs)
}

/// [`tool_cards`] for an explore worker: its `tools` only ([`ScanRun::explore_tools`]).
pub fn explore_tool_cards(tools: &[&str], defs: &[ToolDef]) -> String {
    cards_of(tools, defs)
}

fn cards_of(names: &[&str], defs: &[ToolDef]) -> String {
    let lines: Vec<String> = names
        .iter()
        .filter_map(|name| defs.iter().find(|def| def.name == *name))
        .map(|def| format!("- {}", def.signature()))
        .collect();
    format!(
        "도구 인자 형태 (아래 도구는 `revb describe` 로 조회하지 않고 이대로 호출한다):\n{}",
        lines.join("\n")
    )
}

/// A phase's turn outcome, distilled.
#[derive(Default)]
struct TurnOutcome {
    final_text: String,
    finding_adds: u32,
    /// Title of a `finding_add` whose command fired but whose result has not come
    /// back yet. It is tallied into `finding_adds` only once its result shows the
    /// store saved it, so a worker cut off at its deadline (no result at all) or
    /// one refused by the dedup/noise gate ("not saved") never inflates the count
    /// past what the report persists to `findings.json`.
    pending_finding: Option<String>,
    /// The last tool call was a `revb` call whose result has not come back yet.
    pending_cli: bool,
    /// Tool calls that have no answer yet, and since when one of them saves a finding.
    in_flight: usize,
    saves: Option<Instant>,
}

/// The shell could not start the browser CLI.
fn tools_unreachable(result: &str) -> bool {
    result.contains("Exit code 127")
        || result.contains("revb: not found")
        || result.contains("command not found: revb")
        || result.contains("revb: command not found")
}

struct Turn {
    /// `None` once the scan stopped the turn; dropping a session kills its CLI.
    session: Option<AgentSession>,
    /// The presser that does the job in place of a session.
    presser: Option<Presser>,
    /// How many [`ScanRun::changes`] there were when it began.
    changes: usize,
    /// How many [`ScanRun::news`] there were when it began.
    news_before: usize,
    label: Option<String>,
    /// The page URL this worker owns a tab for (page workers only).
    url: Option<String>,
    /// What the worker is on, so a second one can take over when the first is cut off.
    job: Option<Job>,
    outcome: TurnOutcome,
    failed: Option<String>,
    done: bool,
    /// The scan ended this turn itself (its time cap, or the user's stop). That is not
    /// the model's API failing, so it is neither a warning nor worth another worker.
    stopped: bool,
    started: Instant,
    /// Only the pooled workers are capped; the sequential phases are not. The time
    /// counts from the start, or for an explore worker from its last page action.
    limit: Option<Duration>,
    /// How an explore worker's page actions went.
    pace: Pace,
    /// Page actions an explore worker took ([`EXPLORE_ACTIONS`]).
    actions: u8,
    /// Tool calls the worker made.
    calls: u8,
    /// The worker's number in the scan's log (`w1`, `w2` and on).
    id: u32,
    /// Tokens the worker spent, for the log.
    tokens: u64,
    /// `tool_call` events waiting for their result's `url:` line.
    pending_calls: Vec<Value>,
    /// How much of the model's text the activity log has.
    text_seen: usize,
}

/// A sessionless worker for the watch preview and scan tests.
fn live_turn(url: &str) -> Turn {
    Turn {
        session: None,
        presser: None,
        changes: 0,
        news_before: 0,
        label: Some(short_tag(url)),
        url: Some(url.to_owned()),
        job: Some(Job::new(url.to_owned())),
        outcome: TurnOutcome::default(),
        failed: None,
        done: false,
        stopped: false,
        started: Instant::now(),
        limit: Some(EXPLORE_IDLE),
        actions: 0,
        calls: 0,
        id: 1,
        tokens: 0,
        pending_calls: Vec::new(),
        text_seen: 0,
        pace: Pace::default(),
    }
}

impl Turn {
    /// Spawn, send the prompt, and add the turn to the pool.
    #[allow(clippy::too_many_arguments)]
    fn spawn_into(
        pool: &mut Vec<Turn>,
        spawn: &mut Spawner,
        prompt: &str,
        label: Option<String>,
        url: Option<String>,
        job: Option<Job>,
        limit: Option<Duration>,
        id: u32,
    ) -> Result<(), String> {
        let mut session = spawn(prompt)?;
        let _ = session.send(prompt);
        pool.push(Turn {
            session: Some(session),
            presser: None,
            changes: 0,
            news_before: 0,
            label,
            url,
            job,
            outcome: TurnOutcome::default(),
            failed: None,
            done: false,
            stopped: false,
            started: Instant::now(),
            limit,
            actions: 0,
            calls: 0,
            id,
            tokens: 0,
            pending_calls: Vec::new(),
            text_seen: 0,
            pace: Pace::default(),
        });
        Ok(())
    }

    /// The turn of a presser that works on `job`.
    fn pressing(presser: Presser, job: Job, id: u32) -> Self {
        Self {
            session: None,
            presser: Some(presser),
            changes: 0,
            news_before: 0,
            label: Some(short_tag(&job.url)),
            url: Some(job.url.clone()),
            job: Some(job),
            outcome: TurnOutcome::default(),
            failed: None,
            done: false,
            stopped: false,
            started: Instant::now(),
            limit: Some(Role::Presser.limit()),
            actions: 0,
            calls: 0,
            id,
            tokens: 0,
            pending_calls: Vec::new(),
            text_seen: 0,
            pace: Pace::default(),
        }
    }

    /// From when on the page of the turn, last `used` then, has [`LINKS_SETTLE`] to show its
    /// links. A presser looks at its page again and again, so what the page loads after it
    /// opened is there by its end: only the last press still needs a moment.
    fn settles_from(&self, used: Instant) -> Instant {
        if self.presser.is_none() {
            return used;
        }
        let lead = self.job.as_ref().and_then(|job| job.lead.as_ref());
        // One that comes back has seen the page load before.
        let known = lead.map_or(Duration::ZERO, |_| LINKS_SETTLE - PRESS_SETTLE);
        let early = |at: Instant, by: Duration| at.checked_sub(by).unwrap_or(at);
        early(self.started, known).max(early(used, LINKS_SETTLE - PRESS_SETTLE))
    }

    /// End the turn because the scan says so. Dropping the session kills the CLI.
    fn cut(&mut self) {
        (self.session, self.presser) = (None, None);
        self.stopped = true;
        self.done = true;
    }

    fn over_deadline(&self) -> bool {
        let since = self.pace.acted.unwrap_or(self.started);
        !self.done && self.limit.is_some_and(|limit| since.elapsed() >= limit)
    }

    /// Stop the turn at its cap. Dropping the session kills the CLI child; what
    /// the worker already said stays in `outcome`, so the phase still moves on
    /// and the report keeps the findings it had.
    fn enforce_deadline(&mut self) -> Option<u64> {
        if !self.over_deadline() {
            return None;
        }
        let secs = self.limit.map_or(0, |limit| limit.as_secs());
        (self.session, self.presser) = (None, None);
        self.failed = Some(format!("The worker was stopped at its {secs}s time cap"));
        self.stopped = true;
        self.done = true;
        Some(secs)
    }
}

/// The form field a page action filled, by its page, place and label: `typed into r5
/// (textbox "Name")`, an option picked, a box ticked. Questions share labels (`Yes`), so
/// the ref counts too. The second part is empty for a field without a label: refs start
/// again with every step of a form, so only two in a row tell the same field
/// ([`Pace::unlabelled`]). A text sent at once (`+ submit`) is a search and no field.
/// shortcut: one field per tool call, a command with several calls counts its first. Each
/// option of a list and each radio button is a field of its own. [`FORM_ACTIONS`] ends a
/// worker that ticks its way through a page.
fn filled_field(result: &str) -> Option<(String, String)> {
    static FILLED: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"^(?:typed into|selected .* in|clicked) (?<at>r\d+) \((?<role>\w+)(?: "(?<name>.*)")?\)$"#,
        )
        .expect("constant pattern")
    });
    let mut lines = result.lines();
    let filled = lines.by_ref().find_map(|line| FILLED.captures(line))?;
    let role = &filled["role"];
    let pressed = filled[0].starts_with("clicked");
    if pressed && !matches!(role, "checkbox" | "radio" | "switch" | "option") {
        return None;
    }
    let page = lines.find_map(|line| line.strip_prefix("url: "));
    let page = page.unwrap_or_default().split(['?', '#']).next();
    let name = filled.name("name").map_or("", |name| name.as_str());
    Some((
        format!("{} {} {role}", page.unwrap_or_default(), &filled["at"]),
        name.to_owned(),
    ))
}

/// How an explore worker's page actions went.
#[derive(Debug, Default)]
struct Pace {
    /// When it took its last page action.
    acted: Option<Instant>,
    /// When its last tool call was made or answered. The model talks on after it.
    called: Option<Instant>,
    /// Page actions since its page last found a new endpoint or it filled a form field
    /// for the first time.
    fruitless: u8,
    /// Page actions since its page last found a new endpoint.
    dry: u8,
    /// All its tool calls since one of both.
    turns: u8,
    /// The form fields with a label it filled ([`filled_field`]).
    fields: std::collections::HashSet<(String, String)>,
    /// The page, place and role of the last field without a label it filled.
    unlabelled: String,
    /// New endpoints its page had found when it last looked.
    found: u32,
    /// The scan stopped it for going [`EXPLORE_IDLE`] without a page action.
    idle: bool,
}

#[derive(Debug, PartialEq)]
enum Phase {
    /// The API scan's first phase: open the target, then read its links.
    ApiDiscover,
    Auth,
    /// The attacker tenant for BOLA cross-checks (redteam only, authed).
    AltTenant,
    Discovery,
    Workers,
    /// The app is running the probes; the scan waits for their outcomes.
    Probing,
    ProbeWorkers,
    /// Prove impact by chaining confirmed vulns (redteam, disposable targets).
    Escalate,
    Report,
    Done,
    Failed(String),
}

/// What the app must do for the scan between pumps.
#[derive(Debug, PartialEq)]
pub enum ScanAction {
    /// Open a background tab for a discovered page.
    OpenTab(String),
    /// Put these hosts in scope: the app talked to them while loading the target.
    AddScopeHosts(Vec<String>),
    /// Write the report of what was found and hand it back with
    /// [`ScanRun::set_report`]; the app holds the findings.
    ExportReport,
    /// Run these probes as they are with [`ScanRun::run_probes`]; the app holds the tools.
    RunProbes(Vec<Probe>),
    /// Persist these deterministic machine-probe hits as candidate findings now
    /// (the app holds the store), so a model worker cut off at its deadline cannot
    /// lose a firing. Idempotent in the store, so re-emitting is safe.
    PersistFindings(Vec<MachineFinding>),
    /// The scan finished; close the tabs it opened for its pages.
    CloseScanTabs,
    /// Read the links of the page in the tab with this number and hand them back with
    /// [`ScanRun::links_collected`]. An API scan finds its pages this way.
    CollectLinks(usize),
    /// Read the site's scripts and hand the calls they name and no page made back with
    /// [`ScanRun::analysts_ended`].
    ReadSource,
    /// Ask the readers of the report about what the scan has so far
    /// ([`crate::scan_ahead`]), and hand back what the analysts answered.
    ReadResults,
    /// Load this page into the scan's tab with this number, which an explore worker left,
    /// and report it with [`ScanRun::tab_opened`]. An exploring scan reuses its tabs
    /// instead of opening one per page.
    LoadInTab(usize, String),
    /// The page in the scan's tab with this number is done and another page waits for a
    /// tab: close it. A tab the user took over and the windows the page opened stay.
    CloseTab(usize),
}

/// The API scan's reads of the target's links before any worker starts.
#[derive(Debug)]
struct StartReads {
    /// When the target's tab opened: [`SCAN_LINKS_WAIT`] counts from here.
    opened: Instant,
    /// When the app said the target page finished loading.
    loaded: Option<Instant>,
    /// Reads answered so far.
    count: u32,
    /// No read is asked for before this.
    next: Instant,
    /// The most pages one read gave.
    best: Vec<String>,
    /// The pages of the last read, and since when the reads gave them.
    last: Option<Vec<String>>,
    same_since: Instant,
}

impl StartReads {
    fn new(at: Instant) -> Self {
        Self {
            opened: at,
            loaded: None,
            count: 0,
            next: at,
            best: Vec::new(),
            last: None,
            same_since: at,
        }
    }
}

/// An API scan's report sections and the parameter tables of their endpoints.
pub(crate) type ApiTables = (
    crate::scan_report::ApiHosts,
    crate::scan_params::Tables,
    crate::scan_credentials::Credentials,
    Box<rever_scan_report::ReportInput>,
);

pub struct ScanRun {
    purpose: ScanPurpose,
    target: String,
    /// The most pages the scan takes. `None` is no limit.
    pages: Option<u32>,
    /// "readonly" | "probe" | "full" (full = the original "redteam").
    intensity: String,
    aggressive: bool,
    /// The user said yes to the question about their own site, for this scan only: the
    /// text that marks what it writes there ([`own_site`]).
    own_mark: Option<String>,
    /// Pages queued for the kind of their row alone ([`Self::queue_kind`]), by their shape.
    kinds: std::collections::HashMap<String, usize>,
    /// The kinds of rows that the target's own lists have.
    start_kinds: Vec<String>,
    /// The pages that were scrolled through ([`Self::scrolls_through`]).
    scrolled: std::collections::HashSet<String>,
    /// The controls nobody pressed when the report began.
    not_pressed: Vec<(String, String, Unpressed)>,
    /// Starts a presser ([`ScanRun::set_presser`]).
    presser: Option<Box<dyn Fn(PressJob) -> Presser>>,
    /// Each page goes to the presser in the first round too, and none to a model.
    walks: bool,
    /// The pages it walked through, and how often.
    walked: Vec<Walked>,
    /// How many pages it opened that only the scripts name.
    named_pages: usize,
    /// The language in which it had each page first, by the shape of the page without it.
    tongues: std::collections::HashMap<String, String>,
    /// How many pages it only looks at, since it has them in another language.
    glances: usize,
    walk_counts: std::collections::HashMap<String, (usize, usize)>,
    /// The calls that changed something on the site.
    changes: usize,
    /// The links that end the session, each with the page it stands on. No worker opens one.
    ends: std::collections::BTreeMap<String, String>,
    /// One link of each row of the report ([`takes_row`]) that reads like it takes something away
    /// ([`endpoints::takes_away`]), by its origin and that row, with the page it stands on. The scan
    /// opens none.
    takes: std::collections::BTreeMap<(String, String), (String, String)>,
    /// What the elements of the pages loaded from addresses that end like no file: their
    /// origin and path, with the requests and their answers.
    loads: std::collections::BTreeMap<(String, String), Loads>,
    /// [`ExploreShare::taken_forms`] at the end of the scan.
    taken_forms: Option<std::collections::HashSet<(String, String)>>,
    /// The links to files ([`seen_links`]).
    files: Vec<seen_links::FileLink>,
    /// The pieces of scripts that the scan fetched, and the scripts it looked for them in.
    pieces: std::collections::HashSet<String>,
    read_for_pieces: std::collections::HashSet<String>,
    /// Those past the limit, which nobody read.
    pieces_left: std::collections::HashSet<String>,
    /// The pages whose links a page showed at some time, not queued yet.
    seen_pages: Vec<String>,
    /// What this scan sent to the user's own site.
    sent: own_site::Sent,
    /// What the log said about the user's own hosts ([`Self::note_own_host`]).
    own_notes: BTreeSet<String>,
    phase: Phase,
    /// The sequential phase's turn (auth/discovery/scope/collector/report).
    turn: Option<Turn>,
    /// The parallel pool (workers / endpoint probes).
    pool: Vec<Turn>,
    queue: VecDeque<Job>,
    links: Vec<String>,
    opened: Vec<String>,
    pub findings: u32,
    /// Phases and workers that did not do what they were for, so a scan that
    /// quietly did nothing does not read as a clean one.
    pub warnings: u32,
    /// Probes that failed or were refused, and sessions that did not start or were stopped
    /// at their time cap.
    pub missed: usize,
    /// The checks that the site did not answer, and what they said. Not in `missed`.
    silent: Vec<(String, String)>,
    /// A worker's `revb` call could not start (exit 127): every model session is
    /// blind, so the report says the scan is incomplete instead of reading clean.
    tools_unavailable: bool,
    /// Workers running at once. Starts at [`MAX_PARALLEL`]; it is halved while the
    /// model's API refuses workers for rate limits.
    parallel: usize,
    /// No worker is started before this: a moment of quiet after the API said no.
    pause_until: Option<Instant>,
    /// The pause that the site of the target asks for. Everything that the scan itself sends there
    /// waits for its end.
    pub(crate) site_pause: Arc<SitePause>,
    /// The pauses that the log has, and whether it says that their time is used up.
    pauses_told: (u32, bool),
    /// The pages that wait for the end of the pause ([`Self::hold_pages`]).
    held_pages: Vec<ScanAction>,
    /// What the site said to the page the scan starts with.
    start: std::cell::RefCell<start_page::StartPage>,
    /// What a search for paths sent before this scan ([`Self::leave_out_searches`]), by the ids.
    pub(crate) searched_before: Arc<std::collections::HashSet<String>>,
    /// What sessions sent, those of the scans before this one too.
    pub(crate) session_calls: Arc<book::SessionCalls>,
    /// The requests that [`Self::without_tried`] leaves out, each with its key in the map.
    only_tried: std::collections::HashMap<String, String>,
    /// The one-line tool signatures the app adds to every prompt ([`tool_cards`]).
    tool_cards: String,
    /// The number of each page's tab, once the app opened it. A tab keeps its number
    /// (`t12` in `browser_tabs`) when one in front of it closes, and no other tab ever gets it.
    /// The tab can be closed by now: a page that was read is known by it, and a worker by the
    /// number of its tab. What a session is told comes from [`Self::open_tab`].
    tab_of: std::collections::HashMap<String, usize>,
    /// The tabs that closed: the scan gave them back, or somebody closed them.
    closed_tabs: std::collections::HashSet<usize>,
    /// The pages that got a second tab ([`Self::ask_for_new_tabs`]).
    reopened: std::collections::HashSet<String>,
    /// For each endpoint waiting for its probes: where its probes are in the list
    /// the app was given, and whether it has a check that needs a model whatever
    /// they say.
    probe_plan: Vec<ProbePlan>,
    /// What the machine-run probes found, per endpoint told to a model probe.
    probe_notes: std::collections::HashMap<String, String>,
    /// The check behind each probe the app was given, in the same order.
    probe_checks: Vec<&'static str>,
    /// The parameter each of them writes into, when it takes one.
    probe_params: Vec<Option<String>>,
    /// The tool of each of those probes and the captured request it starts from. The store
    /// may drop the row before the outcomes come.
    probe_sources: probes::Sources,
    /// The kinds of token a session was already told about ([`by_token_kind`]).
    token_kinds: std::collections::HashSet<String>,
    /// Per endpoint the machine probed: the checks that fired in it (empty when none
    /// did). A model probe of that endpoint is asked for the rest.
    probe_fired: std::collections::HashMap<String, Vec<&'static str>>,
    /// What a cap kept from being probed: its text key, how many and the cap.
    cuts: Vec<(&'static str, usize, usize)>,
    /// The messages Claude refused, in order.
    refusals: Vec<Refused>,
    /// The models that answered, in order, and whether one came only after a refusal.
    models: Vec<(String, bool)>,
    /// The escalation was told that its time is almost over ([`Self::ask_to_save`]).
    told_to_save: bool,
    /// The machine's probes: the thread that sends them and what it found.
    probe_run: ProbeRun,
    /// The checks that ran beside the sessions.
    early: Option<Early>,
    /// The outcomes that a check of the plan has already, by its place.
    known_outcomes: Vec<Option<Result<String, String>>>,
    /// The machine is running the probes and the hidden-path sweep still has to start.
    sweep_pending: bool,
    /// The session that looks for hidden paths was started or queued. One scan has one.
    swept: bool,
    /// The machine could not ask for the data of another user: the scan has one login.
    one_user: bool,
    /// The checks for things of somebody else were asked for with the second user.
    rights_asked: bool,
    /// The name that the second user signs up with.
    second_user: String,
    /// The endpoints whose check for foreign things ran after the second user was let into
    /// something, and nobody can tell whether the thing there is foreign to them.
    unjudged: std::collections::HashSet<String>,
    /// A test has a second user of its own: that of the app is one for all tests.
    #[cfg(test)]
    with_second_user: bool,
    /// The calls of the site and who looks at them ([`book`]).
    book: book::Book,
    /// The findings of the scan as they are stored, for the sessions ([`proofs`]).
    read_findings: Option<proofs::ReadFindings>,
    /// The findings that can be one weakness had their session, and those that nobody proved.
    pairs_queued: bool,
    proofs_queued: bool,
    /// Machine-probe hits built in [`ScanRun::set_probe_outcomes`], waiting for the
    /// next pump to hand them to the app for persistence.
    pending_machine_findings: Vec<MachineFinding>,
    pub report: String,
    /// Final report data for the HTML export.
    pub html_input: Option<Box<rever_scan_report::ReportInput>>,
    /// The one file of its HTML report.
    pub html_file: crate::shell::report::ReportFile,
    pub report_endpoints: Option<usize>,
    pub api_tables: Option<ApiTables>,
    /// The API endpoints the pages called while the scan ran. It outlives the
    /// capture's ring, so endpoints of the first pages stay in the HTML report.
    pub capture: Arc<std::sync::Mutex<crate::scan_params::ScanCapture>>,
    site_endpoint_count: usize,
    site_map_len: usize,
    /// What the pages of the target's site called, read while the scan ran: an API
    /// scan's report holds only these hosts, and never the user's other browsing.
    pub site_calls: crate::scan_report::SiteCalls,
    /// Epoch milliseconds the API scan started at: a page call recorded before it may
    /// be a Red Team sweep's (`scan_report::api_shelf`). 0 for a Red Team scan.
    pub since_ms: u64,
    /// What the Client shelf had before the scan, by the site, the method and the path.
    pub on_shelf: std::collections::HashSet<(String, String, String)>,
    /// Epoch milliseconds the scan started at, whatever its purpose: a finding of another
    /// site that was stored before it is not of this scan.
    pub started_ms: u64,
    pub log: Vec<ScanLine>,
    /// The scan view's activity log, written from the same events as the log file.
    pub activity: ActivityLog,
    /// One tile per opened tab: what its worker is doing (the tab grid).
    pub tabs: Vec<ScanTab>,
    started: std::time::Instant,
    /// When the scan ended, well or badly: its clock stands from then on.
    ended: Option<Instant>,
    /// Only the sessionless `--ui-shot` worker holds the watch clock still.
    pub(crate) ui_shot_time: Option<Instant>,
    stop: bool,
    /// The API scan asked the app for the target's links.
    links_asked: bool,
    /// The API scan has its pages: the next pump opens their tabs.
    links_set: bool,
    /// The reads of the target's links before the pages are known.
    start_reads: Option<StartReads>,
    /// The scan's tabs as agents, in the order they joined ([`ScanRun::agents`]).
    agent_tabs: Vec<AgentTab>,
    /// The number the last agent was given.
    last_agent: u32,
    /// When an exploring scan opened the tabs of its first workers: the pool waits
    /// for them, up to [`SCAN_LINKS_WAIT`].
    start_together: Option<Instant>,
    /// When the API scan's tabs count as done.
    quiet: Option<Quiet>,
    /// The API scan explores its first pages with model workers ([`can_explore`]).
    explore: bool,
    /// Tokens all explore workers spent so far.
    explore_tokens: u64,
    /// Pages queued under each parent path ([`parent_shape`]).
    parents: std::collections::HashMap<String, usize>,
    /// Page shapes left out of the queue, each counted once.
    left_out: std::collections::HashSet<String>,
    /// Pages left out under each parent that had its [`PAGES_PER_PARENT`].
    cut_parents: std::collections::BTreeMap<String, usize>,
    /// The sampling of each page group ([`Group`]).
    shapes: std::collections::HashMap<(Group, String), ShapeRun>,
    /// Pages left out of each shape that had its repeats.
    repeat_shapes: std::collections::BTreeMap<String, usize>,
    /// Pages left out of each host that had its [`HOST_REPEATS`].
    repeat_hosts: std::collections::BTreeMap<String, usize>,
    /// Pages whose worker took [`EXPLORE_ACTION_BACKSTOP`] actions.
    unfinished: usize,
    /// Where the target's tab landed after loading ([`Self::target_host`]).
    landed: Option<String>,
    /// The shapes a tab was given a page of: their next pages wait behind new shapes.
    visited_shapes: std::collections::HashSet<String>,
    /// Calls new to the scan ([`novelty::novelty_key`]) each page sent, by page URL.
    found: std::collections::HashMap<String, u32>,
    /// The novelty keys of the calls the scan saw, with the names of their fields.
    novel: std::collections::HashSet<String>,
    /// And without them ([`novelty::CallKey::call`]).
    called: std::collections::HashSet<String>,
    /// Those that were new, in their order, each with the page that sent it. Whether one more agent
    /// is worth its tokens goes by them.
    news: Vec<(String, String)>,
    /// What stood at each place of the addresses that were called.
    pub(crate) places: rever_analysis::item_places::ItemPlaces,
    /// The request ids [`Self::call_answered`] took.
    checked: std::collections::HashSet<String>,
    /// Pages whose worker ended, sampled at the next reap so a call that was
    /// answered after it still counts, and whether the page was explored.
    pending_samples: Vec<(u32, String, bool)>,
    /// The start page was read as somebody without a session sees it.
    read_as_visitor: bool,
    /// The page each scan tab was last given.
    on_tab: std::collections::HashMap<usize, String>,
    /// Pages left out because the ledger held [`PAGE_CAP`] pages.
    ledger_left_out: usize,
    /// The scan logged that its model gives no token count.
    uncounted_noted: bool,
    /// Pages in a row whose workers failed ([`FAILED_IN_A_ROW`]).
    failed_in_a_row: u8,
    /// Why the scan stopped itself. `None` is the user's stop.
    stop_why: Option<String>,
    /// The scan's JSONL log under `scan-logs/`, once the app opened it.
    run_log: Option<run_log::RunLog>,
    /// What each worker and phase turn was started for, by its number in the log.
    missions: Vec<&'static str>,
    /// Tokens every session of the scan spent, for the log.
    tokens_total: u64,
    /// Why the scan went to its report, for the log's `scan_end`.
    end_why: Option<String>,
    /// It went there because of a stop, so its checks can be missing.
    cut_short: bool,
    /// And none of them had begun.
    unchecked: bool,
    /// What the explore workers share: the app's own once it calls [`ScanRun::set_share`].
    share: Arc<ExploreShare>,
    /// How many agents run at once, as the user set it. `None` takes the number each
    /// phase starts with: [`EXPLORE_PARALLEL`] or [`MAX_PARALLEL`].
    agents: Option<usize>,
    /// The tabs an exploring or a Red Team scan holds for its pages, at most
    /// [`Self::row_size`]. A page waits for one of them to be free, or gets a new one while
    /// the scan holds fewer.
    slots: Vec<usize>,
    /// Scan tabs that went away (the user closed them). They still count toward the
    /// tabs a scan may hold, so a closed tab is not replaced.
    retired_slots: usize,
    /// The app failed to open a scan tab once: no more tabs are grown, so a scan that
    /// cannot open tabs does not drop its waiting pages one per pump.
    open_failed: bool,
    /// Slots the app is loading a page into, with the page.
    loading: std::collections::HashMap<usize, String>,
    /// Pages that were loaded once more since the site refused them. None is a third time.
    loaded_again: std::collections::HashSet<String>,
    /// Pages whose new tab the app is opening: no slot loads them meanwhile.
    awaiting_tab: std::collections::HashSet<String>,
    /// The template keys of the pages a tab was asked for or loaded. A page of a
    /// template nobody started on goes before the sibling of one somebody did.
    started_templates: std::collections::HashSet<String>,
    /// Pages started so far, per template key.
    started_count: std::collections::HashMap<String, usize>,
    /// Pages where an explore worker finished with at least one action.
    explored_details: std::collections::HashSet<String>,
    /// Slots whose links the app is reading. Such a slot keeps its page until then.
    collecting: std::collections::HashSet<usize>,
    /// When the last worker of a slot last used it.
    last_used: std::collections::HashMap<usize, Instant>,
    /// Pages an exploring scan queued so far. It stops at `pages`.
    explore_queued: usize,
    /// Pages the scan found and left out for the page limit, by their shape where it explores.
    past_limit: BTreeSet<String>,
    /// Pages skipped because a worker that pressed its way there held them. One
    /// that worker only passed through goes back in the queue when it ends.
    passed: Vec<String>,
    /// What the row of tabs asks of the app, handed over on the next pump.
    explore_actions: Vec<ScanAction>,
    /// What the explorers left open, handed out again.
    second: SecondRound,
    /// What the scan's analysts found by reading ([`crate::scan_analysts`]).
    pub(crate) analysis: rever_scan_report::Analysis,
    /// The pieces of scripts the source analyst answered.
    pub(crate) pieces_read: std::collections::HashSet<String>,
    /// How many of its sessions run, those of the analysts and the summaries included.
    pub(crate) seats: Arc<Seats>,
    /// The site's scripts as it reads them, until the scan writes its report.
    pub(crate) masked: Arc<rever_analysis::unread::Masked>,
}

/// How the orchestrator spawns sessions: (prompt, label) → a live session.
pub type Spawner<'a> = dyn FnMut(&str) -> Result<AgentSession, String> + 'a;

/// The dialog uses the UI vocabulary
/// "readonly" | "probe" | "redteam"; the orchestrator's full-power level is
/// "full". One mapping so the Red Team button can never arrive neutered.
pub fn orchestrator_intensity(level: &str) -> &'static str {
    match level {
        "probe" => "probe",
        "redteam" | "full" => "full",
        _ => "readonly",
    }
}

impl ScanRun {
    /// `pages` is the most pages the scan takes. Without a number it is [`FRONTIER_LINKS`]:
    /// each page gets a worker, and a model can answer with thousands of them.
    pub fn new(target: &str, pages: impl Into<Option<u32>>, intensity: &str) -> Self {
        let aggressive = is_loopback_host(target);
        let target = rever_core::address::normalize_address(target);
        Self {
            purpose: ScanPurpose::RedTeam,
            site_pause: Arc::new(SitePause::new(&target)),
            target,
            pages: pages.into().or(Some(FRONTIER_LINKS as u32)),
            intensity: intensity.to_owned(),
            aggressive,
            own_mark: None,
            presser: None,
            walks: false,
            walked: Vec::new(),
            named_pages: 0,
            tongues: std::collections::HashMap::new(),
            glances: 0,
            walk_counts: Default::default(),
            changes: 0,
            ends: Default::default(),
            takes: Default::default(),
            loads: Default::default(),
            taken_forms: None,
            files: Vec::new(),
            pieces: Default::default(),
            read_for_pieces: Default::default(),
            pieces_left: Default::default(),
            seen_pages: Vec::new(),
            not_pressed: Vec::new(),
            kinds: Default::default(),
            start_kinds: Vec::new(),
            scrolled: Default::default(),
            sent: Default::default(),
            own_notes: Default::default(),
            phase: Phase::Auth,
            turn: None,
            pool: Vec::new(),
            queue: VecDeque::new(),
            links: Vec::new(),
            opened: Vec::new(),
            findings: 0,
            warnings: 0,
            missed: 0,
            silent: Vec::new(),
            tools_unavailable: false,
            parallel: PARALLEL_SET.unwrap_or(MAX_PARALLEL),
            agents: *PARALLEL_SET,
            pause_until: None,
            pauses_told: (0, false),
            held_pages: Vec::new(),
            start: Default::default(),
            searched_before: Default::default(),
            session_calls: Default::default(),
            only_tried: Default::default(),
            tool_cards: String::new(),
            tab_of: Default::default(),
            closed_tabs: Default::default(),
            reopened: Default::default(),
            probe_plan: Vec::new(),
            probe_notes: Default::default(),
            probe_checks: Vec::new(),
            probe_params: Vec::new(),
            probe_sources: Vec::new(),
            token_kinds: Default::default(),
            probe_fired: Default::default(),
            cuts: Vec::new(),
            refusals: Vec::new(),
            models: Vec::new(),
            told_to_save: false,
            probe_run: ProbeRun::default(),
            early: None,
            known_outcomes: Vec::new(),
            sweep_pending: false,
            swept: false,
            one_user: false,
            rights_asked: false,
            second_user: throwaway_user(),
            unjudged: Default::default(),
            #[cfg(test)]
            with_second_user: false,
            book: book::Book::default(),
            read_findings: None,
            pairs_queued: false,
            proofs_queued: false,
            pending_machine_findings: Vec::new(),
            report: String::new(),
            html_input: None,
            html_file: Default::default(),
            report_endpoints: None,
            api_tables: None,
            // Every endpoint the scan saw stays until its report and export are written.
            capture: Default::default(),
            site_endpoint_count: 0,
            site_map_len: 0,
            site_calls: crate::scan_report::SiteCalls::default(),
            since_ms: 0,
            on_shelf: std::collections::HashSet::new(),
            started_ms: crate::app::now_ms(),
            log: Vec::new(),
            activity: ActivityLog::default(),
            tabs: Vec::new(),
            started: std::time::Instant::now(),
            ended: None,
            ui_shot_time: None,
            stop: false,
            links_asked: false,
            links_set: false,
            start_reads: None,
            agent_tabs: Vec::new(),
            last_agent: 0,
            start_together: None,
            quiet: None,
            explore: false,
            explore_tokens: 0,
            parents: Default::default(),
            left_out: Default::default(),
            cut_parents: Default::default(),
            shapes: Default::default(),
            repeat_shapes: Default::default(),
            repeat_hosts: Default::default(),
            unfinished: 0,
            landed: None,
            visited_shapes: Default::default(),
            found: Default::default(),
            novel: Default::default(),
            called: Default::default(),
            news: Vec::new(),
            places: Default::default(),
            checked: Default::default(),
            pending_samples: Vec::new(),
            read_as_visitor: false,
            on_tab: Default::default(),
            ledger_left_out: 0,
            uncounted_noted: false,
            failed_in_a_row: 0,
            stop_why: None,
            run_log: None,
            missions: Vec::new(),
            tokens_total: 0,
            end_why: None,
            cut_short: false,
            unchecked: false,
            share: Arc::default(),
            slots: Vec::new(),
            loading: std::collections::HashMap::new(),
            loaded_again: Default::default(),
            awaiting_tab: std::collections::HashSet::new(),
            retired_slots: 0,
            open_failed: false,
            started_templates: std::collections::HashSet::new(),
            started_count: std::collections::HashMap::new(),
            explored_details: Default::default(),
            collecting: std::collections::HashSet::new(),
            last_used: Default::default(),
            explore_queued: 0,
            past_limit: Default::default(),
            passed: Vec::new(),
            explore_actions: Vec::new(),
            second: SecondRound::default(),
            analysis: Default::default(),
            pieces_read: Default::default(),
            seats: Default::default(),
            masked: Default::default(),
        }
    }

    /// Share pages and presses through `share`: the browser tools' own, which the app
    /// starts for an exploring scan.
    /// What presses the controls that the explorers left. Without it a model does.
    pub(crate) fn set_presser(&mut self, start: impl Fn(PressJob) -> Presser + 'static) {
        self.presser = Some(Box::new(start));
    }

    /// The presser walks through every page first, and a model gets what is left: a form that
    /// was not sent, a control that did not show.
    pub(crate) fn walk_first(&mut self) {
        self.walks = true;
    }

    pub fn set_share(&mut self, share: Arc<ExploreShare>) {
        self.share = share;
    }

    /// An API scan: read only, no model session. It opens the target, reads its
    /// links, opens up to `pages` pages of the site as tabs and ends when their
    /// traffic goes quiet. Probes and escalation never open on the "readonly" level.
    /// An API Scan of `target`. `pages` is its page limit, `None` for no limit.
    pub fn api_scan(target: &str, pages: impl Into<Option<u32>>) -> Self {
        Self {
            purpose: ScanPurpose::ApiScan,
            phase: Phase::ApiDiscover,
            pages: pages.into(),
            ..Self::new(target, 0, "readonly")
        }
    }

    pub fn purpose(&self) -> ScanPurpose {
        self.purpose
    }

    /// Explore the pages with model workers. Only an API scan of a target that
    /// [`may_explore`] takes it, a public or lab one only when `confirmed`. Anything
    /// else stays without a model.
    pub fn set_explore(&mut self, on: bool, confirmed: bool) {
        self.explore =
            on && self.purpose == ScanPurpose::ApiScan && may_explore(&self.target, confirmed);
        // A rate limit halves it from here.
        self.parallel = self.pool_size();
        // A scan without workers opens all its pages at once, so it keeps a limit. It
        // sends no form, so a yes to that ends with it.
        if !self.explore && self.purpose == ScanPurpose::ApiScan {
            self.pages = self.pages.or(Some(WATCH_PAGES));
            self.own_mark = None;
        }
    }

    /// Run `agents` agents of an API scan at once. `None` leaves the number to each phase.
    /// `REVER_SCAN_PARALLEL` goes first, to measure one against another.
    pub fn set_agents(&mut self, agents: Option<usize>) {
        self.agents = PARALLEL_SET.or(agents).filter(|agents| *agents > 0);
        self.parallel = self.pool_size();
    }

    /// The size the pool of this phase starts with.
    fn pool_size(&self) -> usize {
        self.agents.unwrap_or(if self.explore {
            EXPLORE_PARALLEL
        } else {
            MAX_PARALLEL
        })
    }

    /// The tools an explore worker of this scan may call: six on a real site, whose pages
    /// steer a model that would read the addresses of the user's other sites with the
    /// seventh. Seven on a local one.
    pub fn explore_tools(&self) -> &'static [&'static str] {
        if is_real_site(&self.target) {
            EXPLORE_TOOLS_PUBLIC
        } else {
            EXPLORE_TOOLS
        }
    }

    /// Whether the scan explores its pages with model workers.
    pub fn explores(&self) -> bool {
        self.explore
    }

    /// Whether the request hook of this scan also holds a page whose query only names a deletion
    /// ([`rever_scope::fence::names_a_deletion`]): that of an exploring scan does, but not on the
    /// user's own site. A tab with a link to it would stay empty.
    fn holds_wide(&self) -> bool {
        self.explore && !is_own_site(&self.target)
    }

    /// Whether this scan holds writes back while it runs: an API scan of a public host, or
    /// of the user's own site without a yes to its question.
    pub fn holds_fence(&self) -> bool {
        self.purpose == ScanPurpose::ApiScan
            && (holds_write_fence(&self.target) || self.holds_own_site())
    }

    /// What an API scan reports of its map: what the pages called
    /// ([`crate::scan_report::scope_seen`]) without sweeps and framework files.
    pub fn api_seen(&self) -> Vec<rever_ui_apimap::api_map_panel::ApiEndpoint> {
        crate::scan_report::scope_seen(
            crate::scan_report::api_seen(self.capture.lock().unwrap().map.sorted(), self.since_ms),
            &self.site_calls,
            &self.target,
        )
    }

    /// The scan's map as [`Self::api_seen`] scopes it, framework files included.
    pub fn api_seen_all(&self) -> Vec<rever_ui_apimap::api_map_panel::ApiEndpoint> {
        crate::scan_report::scope_seen(
            self.capture.lock().unwrap().map.sorted(),
            &self.site_calls,
            &self.target,
        )
    }

    /// The API endpoints of the target's site the scan saw so far.
    pub fn site_endpoints(&self) -> usize {
        self.report_endpoints.unwrap_or(self.site_endpoint_count)
    }

    /// Refresh on traffic or scope changes, never on a cursor redraw.
    pub(crate) fn refresh_site_endpoints(&mut self, changed: bool) {
        let capture = self.capture.lock().unwrap();
        let entries = capture.map.entries();
        // A call may have been observed at eviction between two pumps.
        if !changed && entries.len() == self.site_map_len {
            return;
        }
        self.site_map_len = entries.len();
        let site = rever_analysis::endpoints::site_of(&rever_core::address::normalize_address(
            &self.target,
        ));
        self.site_endpoint_count = entries
            .iter()
            .filter(|ep| {
                site.is_some()
                    && rever_analysis::endpoints::site_of(&ep.origin) == site
                    && match self.purpose {
                        ScanPurpose::RedTeam => {
                            !crate::scan_report::hidden_endpoint(ep.kind, &ep.method, &ep.path)
                                && !rever_core::traffic::only_missing(&ep.statuses)
                                && !self.is_only_tried(ep)
                        }
                        ScanPurpose::ApiScan => {
                            crate::scan_report::api_endpoint(ep, self.since_ms)
                                && crate::scan_report::in_scope(ep, &self.site_calls, &self.target)
                        }
                    }
            })
            .count();
    }

    /// The API scan's pages, as the app read the target's links: a JSON array of URLs
    /// somewhere in `text`. The target comes first and keeps its tab. Pages of other
    /// sites and files are left out, and at most `pages` are kept. Text with no
    /// array leaves the target alone. Tests set the pages with it in one go; the app's
    /// reads go through [`ScanRun::links_collected`].
    #[cfg(test)]
    fn set_links(&mut self, text: &str) {
        if self.phase != Phase::ApiDiscover || self.links_set {
            return;
        }
        let pages = self.start_pages(text);
        self.take_start_pages(pages);
    }

    /// The same-site pages besides the target in one read of the target's links.
    fn start_pages(&self, text: &str) -> Vec<String> {
        let site = self.site();
        parse_links(text, &site, LINKS_READ, self.holds_wide())
            .into_iter()
            .filter(|link| page_key(link) != page_key(&self.target) && !self.is_file(link))
            .collect()
    }

    /// The scan's pages are the target and `pages`, [`PAGES_PER_PARENT`] under one
    /// parent at most, cut to the page limit.
    fn take_start_pages(&mut self, pages: Vec<String>) {
        let mut links = vec![self.target.clone()];
        links.extend(pages);
        // Only an exploring scan gives each page a worker. One without opens them all.
        if self.explore {
            let mut per_parent = std::collections::HashMap::<String, usize>::new();
            let mut cut = Vec::new();
            links.retain(|url| {
                let Some(parent) = parent_shape(url) else {
                    return true;
                };
                let count = per_parent.entry(parent.clone()).or_default();
                *count += 1;
                let keep = *count <= PAGES_PER_PARENT;
                if !keep {
                    cut.push((parent, url.clone()));
                }
                keep
            });
            for (parent, url) in cut {
                self.cut_page(parent, &url);
            }
        }
        self.limit_pages(&mut links);
        self.links = links;
        self.links_set = true;
    }

    /// Keep the first `links` up to the page limit, and note the others for
    /// [`Self::say_past_limit`].
    fn limit_pages(&mut self, links: &mut Vec<String>) {
        let Some(max) = self.pages else {
            return;
        };
        for link in links.split_off(links.len().min((max as usize).max(1))) {
            // An exploring scan knows its pages by their shape.
            let page = match self.explore {
                true => shape_of(&link),
                false => Some(link),
            };
            self.past_limit.extend(page);
        }
    }

    /// Say how many pages the page limit kept out, but for those that came in later or that
    /// another limit left out and counted.
    fn say_past_limit(&mut self) {
        let mut left = std::mem::take(&mut self.past_limit);
        // One that waits there gave its place to a better one.
        let taken = |state: Option<PageState>| !matches!(state, None | Some(PageState::Waiting));
        self.share
            .with(|ledger| left.retain(|page| !taken(ledger.page(page))));
        left.retain(|page| !self.left_out.contains(page));
        if let Some(max) = self.pages {
            let max = max as usize;
            self.cut("scan.cut.pages", max + left.len(), max);
        }
        self.past_limit = left;
    }

    /// One read of the target's links before any worker starts. A page that shows
    /// fewer than [`START_PAGES`] other pages is read again after a short wait, until
    /// its links stayed the same for [`START_SETTLE`] or [`SCAN_LINKS_WAIT`] passed
    /// since its tab opened. Then the read that gave the most pages is taken.
    fn start_read(&mut self, text: &str) {
        if self.links_set {
            return;
        }
        self.links_asked = false;
        // It was read before the page is loaded once more.
        if self.is_loading(&self.target) {
            return;
        }
        let (site, wide) = (self.site(), self.holds_wide());
        self.start_kinds = parse_varied_links(text, &site, FRONTIER_LINKS, wide).1;
        let pages = self.start_pages(text);
        let now = Instant::now();
        // A page can put more links in after it loaded. It has the time to, unless there is
        // a page for every agent already.
        let for_all = pages.len() + 1 >= self.agent_slots();
        let reads = self.start_reads.get_or_insert_with(|| StartReads::new(now));
        let settled = |at| now.saturating_duration_since(at) >= LINKS_SETTLE;
        reads.count += 1;
        if reads.last.as_ref() != Some(&pages) {
            reads.last = Some(pages.clone());
            reads.same_since = now;
        }
        if pages.len() > reads.best.len() {
            reads.best = pages.clone();
        }
        let waited = now.saturating_duration_since(reads.opened);
        let done = pages.len() >= START_PAGES && (for_all || reads.loaded.is_none_or(settled))
            || waited >= SCAN_LINKS_WAIT
            || now.saturating_duration_since(reads.same_since) >= START_SETTLE;
        reads.next = now + START_READ_AGAIN;
        let (count, loaded) = (reads.count, reads.loaded.is_some());
        let best = done.then(|| std::mem::take(&mut reads.best));
        self.record(
            "start_links",
            json!({
                "read": count,
                "links": pages.len(),
                "loaded": loaded,
                "secs": waited.as_secs_f64(),
                "done": done,
            }),
        );
        self.trace(format!("start read {count}: {} link(s)", pages.len()));
        if let Some(best) = best {
            self.take_start_pages(best);
        }
    }

    /// The app saw the target page finish loading: the start reads may begin.
    pub fn start_page_loaded(&mut self) {
        if let Some(reads) = self.start_reads.as_mut() {
            reads.loaded = Some(Instant::now());
        }
    }

    /// The target's tab while the scan waits for its page to load, so the app can
    /// tell it when the page did ([`ScanRun::start_page_loaded`]).
    pub fn start_tab_unloaded(&self) -> Option<usize> {
        if self.phase != Phase::ApiDiscover || self.links_set {
            return None;
        }
        self.start_reads
            .as_ref()
            .filter(|reads| reads.loaded.is_none())?;
        self.tab_of.get(&self.target).copied()
    }

    /// How many workers run at once: one per agent at most.
    pub fn agent_slots(&self) -> usize {
        self.parallel
    }

    /// Tell the readers how many seats the scan has and how many its pages take. Between two
    /// rounds the readers go first: the calls they name are jobs of the next one.
    fn count_seats(&self) {
        let (most, pages) = (self.agent_slots(), self.sessions_on_pages());
        self.seats.set(most, pages, self.round_ended());
    }

    /// How many of the workers on pages are a model's session. A presser takes no seat.
    fn sessions_on_pages(&self) -> usize {
        let pool = self.pool.iter();
        pool.filter(|turn| turn.presser.is_none()).count()
    }

    /// The pages found so far while the scan reads its target's links, the target
    /// first. `None` once it took its pages: its agents have them then.
    pub fn pages_found(&self) -> Option<Vec<String>> {
        if self.phase != Phase::ApiDiscover || self.links_set {
            return None;
        }
        let mut pages = vec![self.target.clone()];
        if let Some(reads) = &self.start_reads {
            pages.extend(reads.best.iter().cloned());
        }
        if let Some(max) = self.pages {
            pages.truncate((max as usize).max(1));
        }
        Some(pages)
    }

    /// The scan's agents in the order their tabs joined it.
    pub fn agents(&self) -> Vec<ScanAgent> {
        self.agent_tabs
            .iter()
            .map(|agent| ScanAgent {
                number: agent.number,
                tab: agent.tab,
                page: agent.page.clone(),
                working: self
                    .pool
                    .iter()
                    .any(|turn| !turn.done && self.tab_of_turn(turn) == Some(agent.tab)),
                actions: agent.actions,
                endpoints: self.explore.then_some(agent.endpoints),
                fruitless: agent.fruitless,
                action: agent.action.clone(),
            })
            .collect()
    }

    /// The most pages the scan takes. `None` is no limit, which only an API scan has.
    pub fn pages(&self) -> Option<u32> {
        self.pages
    }

    /// The tab that the page `url` is open in now.
    pub(crate) fn open_tab(&self, url: &str) -> Option<usize> {
        let tab = self.tab_of.get(url).copied();
        tab.filter(|tab| !self.closed_tabs.contains(tab) && !self.is_loading(url))
    }

    /// Loads the page `url` once more, in its tab, when the site had no time for it: what came in
    /// its place has nothing to press and no links. Says whether it does. The pause of the site
    /// holds the load back like any other ([`Self::hold_pages`]).
    fn load_again(&mut self, url: &str) -> bool {
        if self.stop || !self.site_pause.refused(&page_key(url)) {
            return false;
        }
        let Some(tab) = self.open_tab(url) else {
            return false;
        };
        if !self.loaded_again.insert(url.to_owned()) {
            return false;
        }
        self.loading.insert(tab, url.to_owned());
        self.mark_tile(url, TabStatus::Opening, 0);
        self.explore_actions
            .push(ScanAction::LoadInTab(tab, url.to_owned()));
        let line = Lang::En.t("scan.log.pageAgain");
        self.log(LineKind::Phase, line.replace("{page}", url), None);
        true
    }

    /// [`Self::load_again`] for the pages that no worker has begun yet.
    fn load_refused_pages(&mut self) {
        let queued = self.queue.iter().filter(|job| job.task.is_none());
        // A scan that only watches its pages has no queue.
        let watched = self.links.iter().filter(|_| self.row_size(1) == 0);
        let pages = queued.map(|job| &job.url).chain(watched);
        let refused = pages.filter(|url| self.site_pause.refused(&page_key(url)));
        for url in refused.cloned().collect::<Vec<_>>() {
            self.load_again(&url);
        }
    }

    /// The app closed the tab with this number. No session is told it from here on.
    pub fn tab_closed(&mut self, tab: usize) {
        if self.running() {
            self.closed_tabs.insert(tab);
        }
    }

    /// A page that waits in the queue for its worker, and whose tab somebody closed, waits for
    /// another tab, once: a page can close its tab by itself, as the last one of a sign-in does.
    /// What the worker that was cut off there had taken is free again: the next one has another
    /// number. The scan itself closes no tab with a page in the queue.
    fn ask_for_new_tabs(&mut self) {
        let pages = self.queue.iter().filter(|job| job.task.is_none());
        // One that is loaded once more is told of its tab by the load ([`Self::tab_lost`]).
        let lost =
            pages.filter(|job| self.open_tab(&job.url).is_none() && !self.is_loading(&job.url));
        for url in lost.map(|job| job.url.clone()).collect::<Vec<_>>() {
            let Some(tab) = self.tab_of.remove(&url) else {
                continue;
            };
            let waiting = self.share.with(|ledger| ledger.release_pages(tab));
            self.queue_passed(&waiting.unwrap_or_default());
            if !self.reopened.insert(url.clone()) {
                self.drop_job(&url);
                self.mark_tile(&url, TabStatus::Failed, 0);
                self.unanswered("open tab", Some(format!("{url}: its tab closed twice")));
                continue;
            }
            // Only who explores a page takes it. A second look goes to one that is done.
            let mut jobs = self.queue.iter();
            if jobs.any(|job| job.url == url && job.takes_its_page())
                && let Some(page) = shape_of(&url)
            {
                self.share.with(|ledger| ledger.reopen_page(&page, tab));
            }
        }
    }

    /// The tab `turn` works in, when it has one. It can be closed by now: its worker is known by
    /// it all the same.
    fn tab_of_turn(&self, turn: &Turn) -> Option<usize> {
        self.tab_of.get(turn.url.as_deref()?).copied()
    }

    /// The number of the scan's tab a call names, by its id or by its place now. For a
    /// window of a page it is the number of the page's tab.
    fn tab_number(&self, args: Option<&Value>) -> Option<usize> {
        match TabRef::parse(args?.get("tab")).ok()?? {
            TabRef::Number(number) => Some(self.share.worker_of(number as usize)),
            TabRef::Index(place) => self.share.owner_of(place),
        }
    }

    /// The agent of the tab `turn` works in.
    fn agent_of_turn(&mut self, turn: &Turn) -> Option<&mut AgentTab> {
        let tab = self.tab_of_turn(turn)?;
        self.agent_tabs.iter_mut().find(|agent| agent.tab == tab)
    }

    /// The tab `tab` was given `url`: a tab new to the scan becomes the next agent,
    /// and a tab that had a page before keeps its agent. A tab opened for one that was
    /// given back is that one's agent's.
    fn place_agent(&mut self, tab: usize, url: &str) {
        let known = self.agent_tabs.iter().position(|agent| agent.tab == tab);
        let known = known.or_else(|| self.agent_tabs.iter().position(|agent| agent.free));
        if let Some(agent) = known.map(|at| &mut self.agent_tabs[at]) {
            (agent.tab, agent.since, agent.free) = (tab, Instant::now(), false);
            agent.page = url.to_owned();
            (agent.actions, agent.endpoints, agent.fruitless) = (0, 0, 0);
            agent.action = None;
            return;
        }
        self.last_agent += 1;
        self.agent_tabs.push(AgentTab {
            number: self.last_agent,
            tab,
            page: url.to_owned(),
            actions: 0,
            endpoints: 0,
            fruitless: 0,
            action: None,
            since: Instant::now(),
            free: false,
        });
    }

    /// Whether the scan drives its tab at `slot` even with no worker on it: the
    /// target's tab while its links are read, and an exploring scan's tabs between two
    /// workers and while their links are read. The app paints them, so Servo does not
    /// throttle their timers. A Red Team scan's page tabs are not counted: it opens
    /// one per page.
    pub fn drives_slot(&self, slot: usize) -> bool {
        if !self.running() {
            return false;
        }
        if self.phase == Phase::ApiDiscover {
            return self.tab_of.get(&self.target) == Some(&slot);
        }
        self.explore && self.slots.contains(&slot)
    }

    /// Whether the page in the tab `tab` is to be scrolled through before its links are read:
    /// once for each page, after its first worker.
    pub(crate) fn scrolls_through(&mut self, tab: usize) -> bool {
        let page = self.on_tab.get(&tab).and_then(|page| shape_of(page));
        self.explore
            && self.phase == Phase::Workers
            && page.is_some_and(|page| self.scrolled.insert(page))
    }

    /// How long the page in the tab `tab` still needs before its links are read: what is
    /// left of [`LINKS_SETTLE`] since a worker used it. Before any worker starts the first
    /// read goes at once, and the next one when the target had its time since it loaded.
    pub fn links_wait(&self, tab: usize) -> Duration {
        // The page had its time before the scan asked.
        if self.by_calls() {
            return Duration::ZERO;
        }
        let used = if self.phase == Phase::ApiDiscover {
            let again = self.start_reads.as_ref().filter(|reads| reads.count > 0);
            let Some(loaded) = again.and_then(|reads| reads.loaded) else {
                return Duration::ZERO;
            };
            loaded.elapsed()
        } else {
            self.last_used
                .get(&tab)
                .map_or(Duration::ZERO, Instant::elapsed)
        };
        LINKS_SETTLE.saturating_sub(used)
    }

    /// The links the app read from the page in `tab` ([`ScanAction::CollectLinks`]).
    /// Before the pages are known they are the scan's pages ([`ScanRun::set_links`]).
    /// After a worker left a page of an exploring scan they grow its queue: each
    /// page shape once ([`shape_of`]), [`PAGES_PER_PARENT`] under one parent, up to
    /// `pages` in all when the scan has a limit. The tab is free then.
    pub fn links_collected(&mut self, tab: usize, text: &str) {
        let page = self.on_tab.get(&tab).unwrap_or(&self.target).clone();
        self.note_links(&page, text);
        let text = &*self.with_start_names(&page, text);
        for url in parse_ends(text, &self.site()) {
            self.ends.entry(url).or_insert_with(|| page.clone());
        }
        for url in parse_takes(text, &self.site(), self.holds_wide()) {
            self.note_takes(url, &page);
        }
        if self.phase == Phase::ApiDiscover {
            self.start_read(text);
            return;
        }
        if self.by_calls() {
            self.pages_of_links(tab, text);
            return;
        }
        if !self.collecting.remove(&tab) || self.stop {
            return;
        }
        // shortcut: the frontier keeps the typed target's site only, so a target that
        // lands on another registrable domain queues none of its pages. Add the landed
        // site here (and to check_explore's left-site test) when that case matters.
        let site = self.site();
        let (links, kinds) = parse_varied_links(text, &site, LINKS_READ, self.holds_wide());
        let found = links
            .into_iter()
            .filter(|link| self.queue_new_page(link))
            .count();
        for url in kinds {
            self.queue_kind(url);
        }
        let found = found + self.queue_seen_pages();
        if found > 0 {
            self.log(
                LineKind::Phase,
                format!("{found} new page(s) to explore"),
                None,
            );
        }
    }

    /// The page `url` stands for a kind of row of its list: it is explored whatever the other
    /// pages of the list have, also when its address differs from theirs in an id only.
    fn queue_kind(&mut self, url: String) {
        if let Some(job) = self.queue.iter_mut().find(|job| job.url == url) {
            job.of_other_kind = true;
            return;
        }
        let Some(shape) = shape_of(&url).filter(|_| self.pages.is_none()) else {
            return;
        };
        // One with a shape of its own was left out for a reason.
        let known = self.share.with(|ledger| ledger.page(&shape).is_some());
        let of_shape = self.kinds.entry(shape).or_default();
        if known != Some(true) || *of_shape + 1 >= KINDS_OF_ROWS || self.opened.contains(&url) {
            return;
        }
        *of_shape += 1;
        self.queue_page(url);
        if let Some(job) = self.queue.back_mut() {
            job.of_other_kind = true;
        }
    }

    /// Queue the page `link` when the scan does not know it and still takes pages, and no rule of
    /// the Scope editor keeps it out.
    fn queue_new_page(&mut self, link: &str) -> bool {
        self.queue_link(link, false)
    }

    /// [`Self::queue_new_page`]. A press `opened` it: the site made its address for that press, so
    /// it is no repeat of others that look like it, `/print?code=8f2a` beside `/print`. Of a link
    /// that only names a deletion the page is queued ([`page_of_link`]).
    fn queue_link(&mut self, link: &str, opened: bool) -> bool {
        let Some(page) = page_of_link(link, self.holds_wide()) else {
            return false;
        };
        let link = &*page;
        let full = |max: u32| self.explore_queued >= max as usize;
        let full = self.pages.is_some_and(full);
        let opens = !ends_session(link, None)
            && !rever_scope::fence::query_takes_away(link)
            && open_to_scan(link);
        let Some(shape) = shape_of(link).filter(|_| opens) else {
            return false;
        };
        let own = opened && link.contains('?');
        if !own && self.left_out.contains(&shape)
            || self.is_file(link)
            || self.share.with(|ledger| ledger.page(&shape).is_none()) != Some(true)
            || !own && (self.repeat_shape(link) || self.parent_full(link))
        {
            return false;
        }
        if full && !self.makes_room_for(link) {
            self.past_limit.insert(shape);
            return false;
        }
        let glance = self.walks && self.note_language(link);
        if glance && self.glances >= GLANCES {
            if self.left_out.insert(shape.clone()) {
                let parent = parent_shape(link).unwrap_or(shape);
                *self.cut_parents.entry(parent).or_default() += 1;
            }
            return false;
        }
        // The ledger did not know the page, so a refusal means it is full.
        if self.share.with(|ledger| ledger.add_page(&shape)) != Some(true) {
            self.ledger_full(shape);
            return false;
        }
        self.queue_page(link.to_owned());
        true
    }

    /// Keep in which language the scan has the page `link`, and whether it had it in another one
    /// before.
    fn note_language(&mut self, link: &str) -> bool {
        let (page, lang) = without_language(link).unwrap_or((link.to_owned(), String::new()));
        let Some(page) = shape_of(&page) else {
            return false;
        };
        *self.tongues.entry(page).or_insert_with(|| lang.clone()) != lang
    }

    /// Whether the parent of `url` ([`parent_shape`]) has its [`PAGES_PER_PARENT`]
    /// pages queued. The first page it leaves out is logged.
    fn parent_full(&mut self, url: &str) -> bool {
        let Some(parent) = parent_shape(url) else {
            return false;
        };
        if self.parents.get(&parent).copied().unwrap_or(0) < PAGES_PER_PARENT {
            return false;
        }
        self.cut_page(parent, url);
        true
    }

    /// Leave `url` out past the [`PAGES_PER_PARENT`] of its `parent`: counted once per
    /// page shape, the parent's first logged.
    fn cut_page(&mut self, parent: String, url: &str) {
        let Some(shape) = shape_of(url) else {
            return;
        };
        if !self.left_out.insert(shape) {
            return;
        }
        let cut = self.cut_parents.entry(parent.clone()).or_default();
        *cut += 1;
        if *cut == 1 {
            self.log(
                LineKind::Phase,
                format!(
                    "More pages under {parent} are left out: {PAGES_PER_PARENT} of them are queued"
                ),
                None,
            );
            self.record(
                "parent_full",
                json!({ "parent": parent, "pages": PAGES_PER_PARENT }),
            );
        }
    }

    /// The ledger refused the new page `shape`: it holds [`PAGE_CAP`] pages. The
    /// first page it leaves out is logged.
    fn ledger_full(&mut self, shape: String) {
        if !self.left_out.insert(shape) {
            return;
        }
        self.ledger_left_out += 1;
        if self.ledger_left_out == 1 {
            self.log(
                LineKind::Phase,
                format!("The page ledger holds {PAGE_CAP} pages. New pages are left out"),
                None,
            );
            self.record("ledger_full", json!({ "pages": PAGE_CAP }));
        }
    }

    /// A call the capture holds, sent by the scan tab `tab` when it is one. An
    /// answered API call of the target's site that is new to the scan
    /// ([`novelty::novelty_key`]) counts for the page of `tab`, else for the scan
    /// page its Referer names. A call no scan page sent counts for none. A stream and a
    /// socket stay open, so they count without an answer.
    pub fn call_answered(&mut self, tab: Option<usize>, request: &StoredRequest) {
        self.note_load(request);
        // A piece of a script that the scan fetched is no call of the page.
        if crate::scan_report::is_script_file(request) {
            return;
        }
        if !self.explore
            || request.started_at < self.since_ms
            || !call_kind(request)
                .is_some_and(|kind| request.completed_at.is_some() || kind.is_open_ended())
            || !self.checked.insert(request.request_id.clone())
        {
            return;
        }
        self.site_calls.operations.learn(request);
        if !rever_scope::fence::is_read(&request.method)
            && let Some(body) = request.response_body.as_deref()
        {
            self.share.with(|ledger| ledger.note_codes(body));
        }
        self.file_answered(request);
        // A bare origin Referer (a cross origin call) does not name the page.
        let referer = request
            .request_headers
            .iter()
            .flatten()
            .find(|(name, _)| name.eq_ignore_ascii_case("referer"))
            .map(|(_, value)| value.as_str())
            .filter(|referer| url::Url::parse(referer).is_ok_and(|url| url.path() != "/"))
            .and_then(shape_of);
        // The tab first: a route an SPA pushed is in the Referer but is not the page
        // the worker was given. The Referer serves calls without a scan tab.
        let page = tab
            .and_then(|tab| self.loading.get(&tab).or_else(|| self.on_tab.get(&tab)))
            .or_else(|| {
                let key = referer?;
                self.opened
                    .iter()
                    .find(|page| shape_of(page).as_ref() == Some(&key))
            })
            .cloned();
        let Some(page) = page else {
            return;
        };
        let targets: Vec<&str> = [Some(self.target.as_str()), self.landed.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        let does = self.site_calls.operations.of(request);
        let key_of = |url: &str| {
            novelty::novelty_key(
                &targets,
                Some(&page),
                &request.method,
                url,
                request.request_text().as_deref(),
                request.response_body.as_deref(),
                &does,
            )
        };
        // Another code at the place of one that was called is the same call.
        let parsed = url::Url::parse(&request.url).ok();
        let at = |path: &str| {
            let mut url = parsed.clone()?;
            url.set_path(path);
            Some(url.to_string())
        };
        let path = parsed.as_ref().map(|url| url.path().to_owned());
        let path = path.unwrap_or_default();
        let news = self.places.learn(&path);
        let folded = self.places.fold(&path).and_then(|path| at(&path));
        let Some(key) = key_of(folded.as_deref().unwrap_or(&request.url)) else {
            return;
        };
        if news {
            for other in self.places.variants(&path) {
                let Some(other) = at(&other).and_then(|url| key_of(&url)) else {
                    continue;
                };
                if self.novel.contains(&other.whole) {
                    self.novel.insert(key.whole.clone());
                }
                if self.called.contains(&other.call) {
                    self.called.insert(key.call.clone());
                }
            }
        }
        if !does.is_empty() {
            self.note_operations(request);
        }
        if changes_something(request, &does) {
            self.changes += 1;
        }
        if self.novel.insert(key.whole) {
            *self.found.entry(page.clone()).or_default() += 1;
        }
        if self.called.insert(key.call.clone()) {
            self.news.push((page, key.call));
        }
    }

    /// The calls that the page of `turn` sent since it began and that nobody had sent before. The
    /// same call with one field more is none.
    fn finds_of(&self, turn: &Turn) -> Vec<&str> {
        let since = self.news.get(turn.news_before..).unwrap_or_default();
        let own = since
            .iter()
            .filter(|(page, _)| turn.url.as_ref() == Some(page));
        own.map(|(_, call)| call.as_str()).collect()
    }

    /// A picture or a sound that an element of a page loads from an address like that of a call:
    /// `/api/orders/7/label`.
    fn note_load(&mut self, request: &StoredRequest) {
        let element = matches!(request.resource_type.as_str(), "Image" | "Media");
        if !element || !self.explore {
            return;
        }
        let Ok(url) = url::Url::parse(&request.url) else {
            return;
        };
        let ends_like_a_file = url
            .path()
            .rsplit('/')
            .next()
            .is_none_or(|end| end.contains('.'));
        if request.started_at < self.since_ms || request.method != "GET" || ends_like_a_file {
            return;
        }
        let path = rever_analysis::endpoint_template::template_path(url.path());
        let path = rever_analysis::endpoint_template::fold_item_codes(&path).unwrap_or(path);
        let load = self
            .loads
            .entry((url.origin().ascii_serialization(), path))
            .or_default();
        load.requests.insert(request.request_id.clone());
        load.statuses
            .extend(request.status.filter(|status| *status > 0));
    }

    /// What [`Self::note_load`] kept.
    pub(crate) fn loads(&self) -> &std::collections::BTreeMap<(String, String), Loads> {
        &self.loads
    }

    /// Log the first call of each operation at the address of `request`, which takes many: the
    /// address alone is no news there. The first of them can have come before the scan knew.
    fn note_operations(&mut self, request: &StoredRequest) {
        let Some(address) = rever_analysis::endpoints::endpoint_key(request) else {
            return;
        };
        let names = self.site_calls.operations.names(&address).into_iter();
        let keys: Vec<String> = names.map(|name| format!("{address} {name}")).collect();
        let (named, more) = self.activity.new_endpoints(keys.iter().map(String::as_str));
        if more > 0 {
            self.record("api", json!({ "more": more }));
        }
        for key in named {
            self.record("api", json!({ "key": key }));
        }
    }

    /// The groups `url` is sampled in: its shape or its plain word siblings, and its
    /// host when that is not the target's ([`Self::target_host`]). A shape on
    /// another host carries the host: `/docs/` on two hosts are two groups.
    fn repeat_groups(&self, url: &str) -> Vec<(Group, String)> {
        let other = self.other_host(url);
        let mut groups = Vec::new();
        if let Some(parent) = parent_group(url) {
            let kind = if parent.ends_with("/*") {
                Group::Items
            } else {
                Group::Words
            };
            groups.push((kind, format!("{}{parent}", other.as_deref().unwrap_or(""))));
        }
        // The screens of one program: `/index.php?page=`.
        if let Some(shape) = shape_of(url)
            && let Some((program, _)) = shape.split_once('=')
        {
            let program = program.split_once("://").map_or("", |(_, page)| page);
            let path = program.find('/').map_or("", |at| &program[at..]);
            let key = format!("{}{path}=", other.as_deref().unwrap_or(""));
            groups.push((Group::Words, key));
        }
        if let Some(page) = shape_of(url).as_deref().and_then(unfiltered) {
            let page = page.split_once("://").map_or("", |(_, page)| page);
            let path = page.find('/').map_or("", |at| &page[at..]);
            let key = format!("{}{path}?", other.as_deref().unwrap_or(""));
            groups.push((Group::Filters, key));
        }
        groups.extend(other.map(|host| (Group::Host, host)));
        groups
    }

    /// The host of `url` when it is not the target's ([`Self::target_host`]).
    fn other_host(&self, url: &str) -> Option<String> {
        url::Url::parse(url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .filter(|host| !self.target_host(host))
    }

    /// The shape of `url` ([`parent_shape`]) that the queue order counts as visited,
    /// with the host when it is not the target's, as [`Self::repeat_groups`] keys it.
    fn visit_shape(&self, url: &str) -> Option<String> {
        let shape = parent_shape(url)?;
        Some(format!(
            "{}{shape}",
            self.other_host(url).unwrap_or_default()
        ))
    }

    /// Whether `host` is the target's: as typed, as its tab landed after loading, or
    /// the www or bare form of either. Other hosts of its site (`blog.`) are not.
    fn target_host(&self, host: &str) -> bool {
        let bare = |host: &str| host.strip_prefix("www.").unwrap_or(host).to_owned();
        [Some(self.target.as_str()), self.landed.as_deref()]
            .into_iter()
            .flatten()
            .filter_map(|url| url::Url::parse(url).ok()?.host_str().map(bare))
            .any(|target| target == bare(host))
    }

    /// The key of the scanned site, with its port: `https://localhost` can be another app
    /// than `http://localhost`. It is the target's, or where the target's server moved it on
    /// the same host.
    fn site(&self) -> String {
        let moved = self.landed.as_deref();
        let at = moved
            .filter(|url| scope_key(url) == scope_key(&self.target))
            .unwrap_or(&self.target);
        port_key(at).unwrap_or_default()
    }

    /// The target's tab loaded `url`: a redirect's host is the target's too.
    pub fn target_landed(&mut self, url: &str) {
        self.landed = Some(url.to_owned());
    }

    /// The page `url` was explored by the agent `worker` and its tab called `found` new
    /// endpoints. Each group of the page ([`Self::repeat_groups`]) that had its
    /// [`Group::repeats`] pages in a row that found none, after the first one for a shape,
    /// leaves the rest of its pages out. One is enough when it opens with the same controls
    /// as a page of the group before it.
    fn sample(&mut self, worker: u32, url: &str, found: u32) {
        let page = shape_of(url).unwrap_or_default();
        for (group, key) in self.repeat_groups(url) {
            let run = self.shapes.entry((group, key.clone())).or_default();
            let same = |ledger: &mut ExploreLedger| {
                run.pages
                    .iter()
                    .any(|(.., known)| ledger.same_kind(known, &page))
            };
            let of_kind = group != Group::Host && found == 0 && self.share.with(same) == Some(true);
            run.pages.push((worker, found > 0, page.clone()));
            // In the order they began: which of two agents side by side ends first is chance.
            run.pages.sort_by_key(|(worker, ..)| *worker);
            // A closed group stays closed: a page of it still running cannot reopen it.
            if run.closed {
                continue;
            }
            let first = usize::from(matches!(group, Group::Items | Group::Words));
            let counted = run.pages.iter().skip(first).rev();
            let in_vain = counted.take_while(|(_, news, _)| !news).count();
            if !of_kind && in_vain < usize::from(group.repeats()) {
                continue;
            }
            run.closed = true;
            self.close_group(group, key, of_kind);
        }
    }

    /// Leave out the waiting pages of a group that had its repeats, or a page `alike` the
    /// one before it.
    fn close_group(&mut self, group: Group, key: String, alike: bool) {
        let repeats = group.repeats();
        let (whose, event) = match group {
            Group::Host => (format!("on {key}"), "host_sampled"),
            Group::Items | Group::Words | Group::Filters => (format!("of {key}"), "shape_sampled"),
        };
        let line = match alike {
            true => format!(
                "Two pages {whose} have the same controls and call the same. Its other pages are left out"
            ),
            false => format!(
                "{repeats} pages {whose} in a row found no new endpoint. Its other pages are left out"
            ),
        };
        self.log(LineKind::Phase, line, None);
        self.record(
            event,
            json!({ "group": key, "repeats": repeats, "alike": alike }),
        );
        // The pages that wait without a tab leave the queue.
        let waiting = self.without_a_tab();
        let out: Vec<String> = self
            .queue
            .iter()
            .filter(|job| {
                job.attempts == 0
                    && job.lead.is_none()
                    && !job.of_other_kind
                    && waiting(job)
                    && self
                        .repeat_groups(&job.url)
                        .iter()
                        .any(|(kind, of)| *kind == group && *of == key)
            })
            .map(|job| job.url.clone())
            .collect();
        self.queue
            .retain(|job| job.lead.is_some() || !out.contains(&job.url));
        // A typed page count still gets its pages: the frontier may queue others.
        self.explore_queued = self.explore_queued.saturating_sub(out.len());
        for url in out {
            self.mark_tile(&url, TabStatus::Skipped, 0);
            self.leave_out_repeat(group, key.clone(), &url);
        }
    }

    /// Whether `url` belongs to a group that had its repeats: then it is left out.
    fn repeat_shape(&mut self, url: &str) -> bool {
        let closed = self.repeat_groups(url).into_iter().find(|(group, key)| {
            self.shapes
                .get(&(*group, key.clone()))
                .is_some_and(|run| run.closed)
        });
        let Some((group, key)) = closed else {
            return false;
        };
        self.leave_out_repeat(group, key, url);
        true
    }

    /// Count `url` as left out of the group `key`, once per page shape.
    fn leave_out_repeat(&mut self, group: Group, key: String, url: &str) {
        if let Some(page) = shape_of(url)
            && self.left_out.insert(page)
        {
            let counts = match group {
                Group::Host => &mut self.repeat_hosts,
                Group::Items | Group::Words | Group::Filters => &mut self.repeat_shapes,
            };
            *counts.entry(key).or_default() += 1;
        }
    }

    /// Queue `url` for an explore worker. Its tile waits for a tab.
    /// Whether `url` is a page the scan has already, with another query.
    fn is_other_filter(&self, url: &str) -> bool {
        let Some(page) = shape_of(url).as_deref().and_then(unfiltered) else {
            return false;
        };
        let is_it = |other: &String| {
            let shape = shape_of(other).unwrap_or_default();
            other != url && unfiltered(&shape).unwrap_or(shape) == page
        };
        let waiting = self.queue.iter().map(|job| &job.url);
        self.opened.iter().chain(waiting).any(is_it)
    }

    /// The page limit is reached. A page of a new address takes the place of one that waits and
    /// only shows a known address with another query.
    fn makes_room_for(&mut self, link: &str) -> bool {
        if self.is_other_filter(link) {
            return false;
        }
        let waiting = self.without_a_tab();
        let filter = |job: &Job| {
            let plain = job.attempts == 0 && job.lead.is_none() && !job.of_other_kind;
            plain && waiting(job) && self.is_other_filter(&job.url)
        };
        let Some(at) = self.queue.iter().rposition(filter) else {
            return false;
        };
        let Some(job) = self.queue.remove(at) else {
            return false;
        };
        self.explore_queued = self.explore_queued.saturating_sub(1);
        self.mark_tile(&job.url, TabStatus::Skipped, 0);
        self.past_limit.extend(shape_of(&job.url));
        true
    }

    fn queue_page(&mut self, url: String) {
        self.explore_queued += 1;
        if let Some(shape) = shape_of(&url) {
            self.past_limit.remove(&shape);
        }
        if let Some(parent) = parent_shape(&url) {
            *self.parents.entry(parent).or_default() += 1;
        }
        self.show_page(&url);
        let glance = self.walks && self.note_language(&url) && self.glances < GLANCES;
        self.glances += usize::from(glance);
        // A new account is made, and a mail for a new password sent, only where a scan may send.
        let may_send = self.share.with(|ledger| ledger.lifts_sends()) == Some(true);
        let glance = glance || self.walks && !may_send && is_for_visitors(&url);
        self.queue.push_back(Job {
            glance,
            ..Job::new(url)
        });
    }

    /// The page `url` counts as one the scan opened and has its tile.
    fn show_page(&mut self, url: &str) {
        if self.opened.iter().any(|known| known == url) {
            return;
        }
        self.opened.push(url.to_owned());
        self.tabs.push(ScanTab {
            url: url.to_owned(),
            status: TabStatus::Opening,
            findings: 0,
        });
    }

    /// A tab is on its way to `url` or loading it: its template counts as started.
    fn start_page(&mut self, url: &str) {
        let shape = self.visit_shape(url);
        self.visited_shapes.extend(shape);
        let waiting = self.waiting_pages();
        if let Some(template) = page_templates(&waiting).get(url) {
            *self.started_count.entry(template.clone()).or_default() += 1;
        }
        self.started_templates.extend(
            template_masks(&path_of(url))
                .into_iter()
                .map(|(key, _)| key),
        );
    }

    /// The pages that wait for a tab or for a worker on one.
    fn waiting_pages(&self) -> Vec<&str> {
        self.queue
            .iter()
            .map(|job| job.url.as_str())
            .chain(self.pool.iter().filter_map(|turn| turn.url.as_deref()))
            .chain(self.awaiting_tab.iter().map(String::as_str))
            .chain(self.loading.values().map(String::as_str))
            .collect()
    }

    /// Where in the queue the next page is: the first that passes `ready`. A page
    /// of a template nobody started on goes before the sibling of one somebody did.
    /// The pages of a template that had [`PAGES_PER_TEMPLATE`] started leave the
    /// queue here, so they wait for no worker. A Red Team scan takes every page in the
    /// order of its list.
    fn next_page(&mut self, ready: impl Fn(&Job) -> bool) -> Option<usize> {
        if !self.explore {
            return self.queue.iter().position(ready);
        }
        let (fresh_page, folded) = {
            let waiting = self.waiting_pages();
            let templates = page_templates(&waiting);
            let fresh = |at: usize| {
                templates
                    .get(self.queue[at].url.as_str())
                    .is_none_or(|template| !self.started_templates.contains(template))
            };
            // A page of a shape no tab was given yet goes before a further page of
            // one that was. When only those are left they run.
            let new_shape = |url: &str| {
                self.visit_shape(url)
                    .is_none_or(|shape| !self.visited_shapes.contains(&shape))
            };
            let fresh_page = self
                .queue
                .iter()
                .enumerate()
                .position(|(at, job)| {
                    let new = ready(job) && fresh(at) && new_shape(&job.url);
                    new && !self.is_other_filter(&job.url)
                })
                .or_else(|| {
                    self.queue
                        .iter()
                        .enumerate()
                        .position(|(at, job)| ready(job) && fresh(at) && new_shape(&job.url))
                })
                .or_else(|| {
                    self.queue
                        .iter()
                        .enumerate()
                        .position(|(at, job)| ready(job) && fresh(at))
                });
            // Every page left belongs to a template somebody started on. Of a
            // template that had its fill, the pages are folded.
            let folded: Vec<(String, String, usize)> = self
                .queue
                .iter()
                .enumerate()
                .filter(|(at, job)| {
                    let plain = job.lead.is_none() && !job.of_other_kind;
                    ready(job) && plain && !fresh(*at)
                })
                .filter_map(|(_, job)| {
                    let template = templates.get(job.url.as_str())?;
                    let started = *self.started_count.get(template)?;
                    (started >= PAGES_PER_TEMPLATE)
                        .then(|| (job.url.clone(), template.clone(), started))
                })
                .collect();
            (fresh_page, folded)
        };
        if let Some(at) = fresh_page {
            return Some(at);
        }
        if !folded.is_empty() {
            self.fold(folded);
        }
        self.queue
            .iter()
            .enumerate()
            .position(|(_, job)| ready(job))
    }

    /// The pages of a template that had its fill leave the queue. Their tiles read
    /// as skipped, and the scan's log says which pages went into which template.
    fn fold(&mut self, folded: Vec<(String, String, usize)>) {
        let mut by_template: Vec<(String, usize, Vec<String>)> = Vec::new();
        for (url, template, started) in folded {
            match by_template.iter_mut().find(|(key, _, _)| *key == template) {
                Some((_, _, urls)) => urls.push(url),
                None => by_template.push((template, started, vec![url])),
            }
        }
        for (template, started, urls) in by_template {
            self.queue.retain(|job| !urls.contains(&job.url));
            for url in &urls {
                self.mark_tile(url, TabStatus::Skipped, 0);
            }
            let mask = template
                .split_once(':')
                .map_or(template.as_str(), |(_, mask)| mask);
            self.log(
                LineKind::Phase,
                format!(
                    "Folded {} page(s) into {mask}: {started} of the template were started",
                    urls.len()
                ),
                None,
            );
            self.record(
                "fold",
                json!({ "template": mask, "started": started, "pages": urls }),
            );
        }
    }

    /// A numeric suffix can be part of a screen name. Treat it as a record id
    /// only after two explored siblings fetched their ids from the same collection.
    fn fold_observed_details(&mut self, captured: &[CapturedRequest]) {
        // In a code like ABC-123 the letters can name a category of its own, so a
        // page folds only with explored pages of the same letters.
        fn code_prefix(id: &str) -> Option<&str> {
            let prefix = id.trim_end_matches(|c: char| c.is_ascii_digit());
            (!prefix.is_empty() && prefix != id).then_some(prefix)
        }

        if self.explored_details.len() < PAGES_PER_TEMPLATE {
            return;
        }
        let Ok(target) = url::Url::parse(&self.target) else {
            return;
        };
        let mut collections = std::collections::HashMap::<_, std::collections::HashSet<_>>::new();
        for request in captured {
            if request.method != "GET"
                || !matches!(request.status, Some(200..=299))
                || !matches!(request.resource_type.as_str(), "XHR" | "Fetch")
            {
                continue;
            }
            if let Ok(url) = url::Url::parse(&request.url)
                && url.origin() == target.origin()
                && let Some((base, id)) = url.path().rsplit_once('/')
                && id.ends_with(|c: char| c.is_ascii_digit())
            {
                collections
                    .entry(base.to_owned())
                    .or_default()
                    .insert(id.to_owned());
            }
        }
        let mut folded = Vec::new();
        for job in &self.queue {
            let Ok(page) = url::Url::parse(&job.url) else {
                continue;
            };
            let Some((parent, id)) = page.path().rsplit_once('/') else {
                continue;
            };
            let Some(prefix) = code_prefix(id) else {
                continue;
            };
            if parent.is_empty()
                || job.lead.is_some()
                || page.origin() != target.origin()
                || page.query().is_some()
                || page.fragment().is_some()
                || self.tab_of.contains_key(&job.url)
                || self.awaiting_tab.contains(&job.url)
                || self.loading.values().any(|url| url == &job.url)
            {
                continue;
            }
            for ids in collections.values() {
                let started = ids
                    .iter()
                    .filter(|other| {
                        code_prefix(other) == Some(prefix)
                            && self.explored_details.contains(&format!("{parent}/{other}"))
                    })
                    .count();
                if started >= PAGES_PER_TEMPLATE {
                    folded.push((job.url.clone(), format!("code:{parent}/{prefix}*"), started));
                    break;
                }
            }
        }
        if !folded.is_empty() {
            self.fold(folded);
        }
    }

    /// Whether the scan tab `slot` is needed: while a page in the pool or the queue is on
    /// it, while it loads and while its links are read.
    fn slot_busy(&self, slot: usize) -> bool {
        let on_slot = |url: &String| self.tab_of.get(url) == Some(&slot);
        self.loading.contains_key(&slot)
            || self.collecting.contains(&slot)
            || self.queue.iter().any(|job| on_slot(&job.url))
            || self
                .pool
                .iter()
                .any(|turn| turn.url.as_ref().is_some_and(&on_slot))
    }

    /// Load the next waiting page into each scan tab no worker needs
    /// ([`Self::slot_busy`]).
    fn fill_slots<'a>(&mut self, captured: &dyn Fn() -> &'a [CapturedRequest]) {
        self.queue_leads();
        let mut checked = false;
        for slot in self.slots.clone() {
            if self.slot_busy(slot) {
                continue;
            }
            if !checked && !self.queue.is_empty() {
                self.fold_observed_details(captured());
                checked = true;
            }
            let Some(at) = self.next_page(self.without_a_tab()) else {
                return;
            };
            let url = self.queue[at].url.clone();
            if self.queue[at].lead.is_none() {
                self.start_page(&url);
            }
            self.loading.insert(slot, url.clone());
            self.explore_actions.push(ScanAction::LoadInTab(slot, url));
        }
        self.grow_slots();
        // The jobs of the second round are queued after the last tab may have gone.
        self.drop_pages_without_a_tab();
    }

    /// The tabs the scan may hold for its pages while `sessions` workers run at once. An
    /// API scan that only watches opens its pages without such a row.
    fn row_size(&self, sessions: usize) -> usize {
        match self.purpose {
            ScanPurpose::RedTeam => red_team_tabs(sessions),
            ScanPurpose::ApiScan if self.explore => sessions,
            ScanPurpose::ApiScan => 0,
        }
    }

    /// Whether the scan holds fewer tabs than it may. Tabs still opening and tabs the user
    /// closed count, and a rate limit lowers the cap. After one tab failed to open, an exploring
    /// scan grows no more.
    fn may_grow(&self) -> bool {
        let cap = self.row_size(self.agent_slots());
        let held = self.slots.len() + self.awaiting_tab.len() + self.retired_slots;
        !self.stop && !self.open_failed && held < cap
    }

    /// Open one more scan tab for the next waiting page while the scan [may](Self::may_grow):
    /// pages found after the first link read otherwise wait for the tabs it opened at the
    /// start. Says whether it opened one.
    fn grow_slots(&mut self) -> bool {
        if !self.may_grow() {
            return false;
        }
        let Some(at) = self.next_page(self.without_a_tab()) else {
            return false;
        };
        let url = self.queue[at].url.clone();
        if self.queue[at].lead.is_none() {
            self.start_page(&url);
        }
        self.show_page(&url);
        self.awaiting_tab.insert(url.clone());
        self.explore_actions.push(ScanAction::OpenTab(url));
        true
    }

    /// Give back the tabs of a Red Team scan's done pages, the oldest first and only as
    /// many as pages wait for one. With no page left to open the last tabs stay to the end
    /// of the scan, as all of them do in a scan with few pages. Each page gets a tab of its
    /// own: in a used one its worker would read the calls of the page before it. A session for
    /// calls that has none yet gets the first of these tabs, so they stay as long as another
    /// tab goes on with the pages.
    fn give_back_tabs(&mut self, now: Instant) {
        let without_a_tab = self.without_a_tab();
        let mut kept = self.tabs_that_calls_need();
        let reading = self.reads_a_page();
        // A page that no session works on was read when it had its time to load.
        let stays = if self.by_calls() { LOADS } else { PAGE_STAYS };
        let mut waiting = self.queue.iter().filter(|job| without_a_tab(job)).count();
        let waited = waiting;
        for slot in self.slots.clone() {
            if waiting == 0 {
                return;
            }
            if self.slot_busy(slot) {
                continue;
            }
            let Some(agent) = self.agent_tabs.iter_mut().find(|agent| {
                agent.tab == slot && now.saturating_duration_since(agent.since) >= stays
            }) else {
                continue;
            };
            if self.closed_tabs.contains(&slot) {
                // Somebody closed it, and it is no tab that a session could have.
            } else if kept > 0 && (reading || waiting < waited) {
                kept -= 1;
                continue;
            }
            agent.free = true;
            waiting -= 1;
            self.slots.retain(|held| *held != slot);
            self.closed_tabs.insert(slot);
            self.explore_actions.push(ScanAction::CloseTab(slot));
        }
    }

    /// Whether a queued page has no tab yet: none holds it, loads it or is opening for it. A page
    /// whose tab was given back had one: it was read and is not opened again. A session asks once
    /// more for the tab of a page that did not open, and begins without one after that.
    fn without_a_tab(&self) -> impl Fn(&Job) -> bool + use<> {
        let taken: std::collections::HashSet<String> = self
            .tab_of
            .keys()
            .chain(self.loading.values())
            .chain(self.awaiting_tab.iter())
            .cloned()
            .collect();
        let unopened = self.book.unopened.iter().filter(|(_, times)| **times > 1);
        let unopened: std::collections::HashSet<String> =
            unopened.map(|(url, _)| url.clone()).collect();
        move |job: &Job| {
            !taken.contains(&job.url) && (job.task.is_none() || !unopened.contains(&job.url))
        }
    }

    /// Put back in the queue the pages skipped for a worker that only passed
    /// through them, now that they wait again (`waiting`, page keys).
    fn queue_passed(&mut self, waiting: &[String]) {
        let (back, kept): (Vec<String>, Vec<String>) = std::mem::take(&mut self.passed)
            .into_iter()
            .partition(|url| shape_of(url).is_some_and(|shape| waiting.contains(&shape)));
        self.passed = kept;
        for url in back {
            // Its old tab went to another page meanwhile.
            self.tab_of.remove(&url);
            self.mark_tile(&url, TabStatus::Opening, 0);
            self.queue.push_back(Job::new(url));
        }
    }

    /// Whether a tab still has to load a page or to give its links: no scan ends before.
    #[cfg(test)]
    pub(crate) fn waits_for_a_tab(&self) -> bool {
        !self.loading.is_empty() || !self.collecting.is_empty()
    }

    fn is_loading(&self, url: &str) -> bool {
        self.loading.values().any(|loading| loading == url)
    }

    pub fn running(&self) -> bool {
        !matches!(self.phase, Phase::Done | Phase::Failed(_))
    }

    /// Do not drive the watch animation during backoff or while stopping.
    pub(crate) fn watch_running(&self, tab: usize) -> bool {
        self.phase == Phase::Workers
            && (self.purpose == ScanPurpose::RedTeam || self.explore)
            && !self.stop
            && self.pause_until.is_none_or(|until| Instant::now() >= until)
            && self
                .pool
                .iter()
                .any(|turn| !turn.done && !turn.stopped && self.tab_of_turn(turn) == Some(tab))
    }

    /// The last action stays on the agent card. Only the live caption tracks the gap
    /// between a tool result and the next call.
    pub(crate) fn thinking(&self, tab: usize) -> Option<&'static str> {
        self.pool
            .iter()
            .any(|turn| {
                !turn.done && turn.pending_calls.is_empty() && self.tab_of_turn(turn) == Some(tab)
            })
            .then(|| {
                let step = self.display_elapsed().as_millis() / 275 % 4;
                ["thinking", "thinking.", "thinking..", "thinking..."][step as usize]
            })
    }

    fn display_elapsed(&self) -> Duration {
        // A turn that could not start ends the scan, and the phase after it can go on.
        let ended = self.ended.filter(|_| !self.running());
        self.ui_shot_time
            .or(ended)
            .unwrap_or_else(Instant::now)
            .saturating_duration_since(self.started)
    }

    /// End the scan on `phase`, which is [`Phase::Done`] or [`Phase::Failed`].
    fn end(&mut self, phase: Phase) {
        self.phase = phase;
        self.ended = Some(Instant::now());
    }

    /// Seconds from the scan's start to its end, or until now while it runs.
    pub fn elapsed_secs(&self) -> u32 {
        self.display_elapsed().as_secs() as u32
    }

    /// "readonly" | "probe" | "full".
    pub fn intensity(&self) -> &str {
        &self.intensity
    }

    /// What was typed into the dialog's target field when the scan began, with the scheme
    /// that the browser adds: a port follows from it.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Pages the scan opened tabs for so far.
    pub fn pages_seen(&self) -> u32 {
        self.opened.len() as u32
    }

    /// How far the scan is in its pages. A Red Team scan has a list to work through and
    /// says how many of it are done: `12 of 57`.
    pub fn pages_progress(&self) -> String {
        if self.purpose != ScanPurpose::RedTeam || self.links.is_empty() {
            return pages_label(self.pages_seen(), self.pages);
        }
        let ended = |page: &&ScanTab| matches!(page.status, TabStatus::Done | TabStatus::Failed);
        let done = self.tabs.iter().filter(ended).count();
        pages_label(done as u32, Some(self.links.len() as u32))
    }

    /// The target is not a loopback/lab host, so the safety fence held the active
    /// exploit probes off. A run like this finding nothing is "fenced", not clean.
    /// An API scan is fenced when it holds writes back.
    pub fn fenced(&self) -> bool {
        match self.purpose {
            ScanPurpose::RedTeam => !self.aggressive,
            ScanPurpose::ApiScan => self.holds_fence(),
        }
    }

    pub fn stop(&mut self) {
        if self.phase == Phase::Probing && !self.stop {
            self.log(
                LineKind::Phase,
                "Stop requested: the checks under way end first",
                None,
            );
        }
        self.stop = true;
        self.probe_run.stop();
    }

    /// What is set once the user stops the scan, for a thread that asks the site.
    pub(crate) fn stop_of_checks(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.probe_run.flag()
    }

    /// Whether the scan was told to stop.
    pub fn stop_asked(&self) -> bool {
        self.stop
    }

    /// A phase line from the app, e.g. how the report's summaries went.
    pub fn note(&mut self, text: impl Into<String>) {
        self.log(LineKind::Phase, text, None);
    }

    /// Take in what the analysts of the step `who` answered.
    pub(crate) fn analysts_ended(&mut self, who: &'static str, mut answers: Answers) {
        // A step that was stopped ends before it holds its calls against the traffic.
        let seen = self.api_seen();
        answers
            .calls
            .retain(|call| !seen_in(&seen, &call.method, &call.url));
        // The report shows where each call stands.
        for call in &mut answers.calls {
            call.unloaded = self.site_calls.unloaded(&call.script);
            call.script = scrub(&call.script);
        }
        // The first place of a call is the one that stays.
        answers.calls.sort_by_key(|call| call.unloaded);
        if let Some(line) = self.site_calls.originals.news() {
            self.note(line);
        }
        if answers.asked > 0 {
            self.note(answers.log_line(who));
        }
        self.tokens_total += answers.tokens;
        for model in answers.models {
            if !self.models.iter().any(|(known, _)| *known == model) {
                self.models.push((model, false));
            }
        }
        let calls: Vec<String> = answers
            .calls
            .iter()
            .map(|call| format!("{} {}", call.method, call.url))
            .collect();
        self.record(
            "analysts",
            json!({
                "step": who,
                "sessions": answers.asked,
                "answered": answers.answered,
                "dropped": answers.dropped,
                "suspicions": answers.suspicions.len(),
                "calls": calls,
                "named": answers.named.iter().map(|named| &named.call).collect::<Vec<_>>(),
                "tokens": answers.tokens,
                "error": answers.failed,
            }),
        );
        self.open_named_pages(&answers.pages);
        // A piece whose session failed is asked about again in the next round.
        self.pieces_read.extend(answers.pieces);
        if who != Role::SourceAnalyst.name() {
            self.second.results = false;
        } else if std::mem::take(&mut self.second.ahead) {
            // The round after the agents that still work goes by what they leave open.
            self.second.calls_ahead.extend(answers.calls.clone());
        } else {
            self.source_read(answers.named);
        }
        add_suspicions(&mut self.analysis.suspicions, answers.suspicions);
        add_calls(&mut self.analysis.calls, answers.calls);
    }

    /// The method and the action of each form whose submit a script of its page took over.
    pub(crate) fn taken_forms(&self) -> std::collections::HashSet<(String, String)> {
        self.taken_forms
            .clone()
            .unwrap_or_else(|| self.share.taken_forms())
    }

    /// The links that end the session, each with its page.
    pub(crate) fn ends(&self) -> impl Iterator<Item = (&str, &str)> {
        self.ends
            .iter()
            .map(|(url, page)| (url.as_str(), page.as_str()))
    }

    /// Keep the link to `url` on `page`, which stays closed ([`endpoints::takes_away`]). The page
    /// that the scan was started at has a tab.
    fn note_takes(&mut self, url: String, page: &str) {
        if page_key(&url) == page_key(&self.target) {
            return;
        }
        if let Ok(link) = url::Url::parse(&url) {
            let row = (link.origin().ascii_serialization(), takes_row(&link));
            self.takes.entry(row).or_insert((url, page.to_owned()));
        }
    }

    /// The links that read like they take something away, one of each row with its page.
    pub(crate) fn takes(&self) -> impl Iterator<Item = (&str, &str)> {
        let links = self.takes.values();
        links.map(|(url, page)| (url.as_str(), page.as_str()))
    }

    /// The page that is read once as somebody without a session sees it: a new account and a
    /// forgotten password have no link once one is signed in. `None` when it was read, and on a site
    /// of the user.
    pub(crate) fn visitor_start(&mut self) -> Option<String> {
        if !self.explore || !self.walks || own_site::is_own_site(&self.target) {
            return None;
        }
        let start = rever_core::address::normalize_address(&self.target);
        (!std::mem::replace(&mut self.read_as_visitor, true)).then_some(start)
    }

    /// Open the pages that a visitor got links to, by what the page read for it says:
    /// `{"read": [..], "links": [..]}`. Those for an account come first.
    pub(crate) fn visitor_links(&mut self, text: &str) {
        let said: Value = serde_json::from_str(text).unwrap_or_default();
        let list = |name: &str| -> Vec<String> {
            let all = said[name].as_array().into_iter().flatten();
            all.filter_map(Value::as_str).map(str::to_owned).collect()
        };
        // Rever read these itself: no page called them.
        self.site_calls.fetched(&list("read"));
        let site = Some(self.site());
        let mut links = list("links");
        links.retain(|link| port_key(link) == site && !endpoints::is_non_page_asset(link));
        links.sort_by_key(|link| !is_for_visitors(link));
        let mut opened = 0;
        for link in links {
            if opened < VISITOR_PAGES && self.queue_new_page(&link) {
                opened += 1;
            }
        }
        if opened > 0 {
            let text = format!(
                "Opening {opened} page(s) that only a visitor without a session gets a link to"
            );
            self.log(LineKind::Phase, text, None);
        }
    }

    /// Open the pages at `paths` that the scripts of the site name and that no link led to so far.
    /// Not on a site of the user: nobody showed them there.
    fn open_named_pages(&mut self, paths: &[String]) {
        if !self.explore || !self.walks || own_site::is_own_site(&self.target) {
            return;
        }
        let Ok(site) = url::Url::parse(&rever_core::address::normalize_address(&self.target))
        else {
            return;
        };
        // A site can keep its pages behind the hash of one address.
        let shell = self.opened.iter().find_map(|page| page.split_once("#/"));
        let shell = shell.map(|(shell, _)| shell.to_owned());
        let mut opened = 0;
        for path in paths {
            let url = match &shell {
                Some(shell) => format!("{shell}#{path}"),
                None => match site.join(path) {
                    Ok(url) => url.to_string(),
                    Err(_) => continue,
                },
            };
            if self.named_pages >= NAMED_PAGES {
                break;
            }
            if self.queue_new_page(&url) {
                self.named_pages += 1;
                opened += 1;
            }
        }
        if opened > 0 {
            self.second.opens_pages = true;
            let text = format!("Opening {opened} page(s) that only the scripts name");
            self.log(LineKind::Phase, text, None);
        }
    }

    /// The addresses the scan opened, or was about to.
    pub(crate) fn opened_pages(&self) -> &[String] {
        &self.opened
    }

    /// Whether `agent` is a presser of the scan at work.
    pub(crate) fn is_presser(&self, agent: &AgentId) -> bool {
        let pressers = self.pool.iter().filter(|turn| turn.presser.is_some());
        pressers
            .filter_map(|turn| self.tab_of_turn(turn))
            .any(|tab| press::presser_on(tab) == *agent)
    }

    /// Whether the process `pid` is the CLI of one of the scan's sessions, or one that CLI
    /// started (a launcher starts the real one).
    pub fn is_worker(&self, pid: u32) -> bool {
        let parent = rever_control::agent::process(pid).map(|process| process.parent);
        self.turn
            .iter()
            .chain(&self.pool)
            .filter_map(|turn| turn.session.as_ref())
            .any(|session| session.pid() == pid || Some(session.pid()) == parent)
    }

    /// Whether a page worker that has not finished owns the tab at `url`.
    pub fn worker_on(&self, url: &str) -> bool {
        self.pool
            .iter()
            .any(|turn| !turn.done && turn.url.as_deref() == Some(url))
    }

    /// The app opened the page's tab: its number. `None` when the tab could not be opened,
    /// which drops the page from the scan.
    pub fn tab_opened(&mut self, url: &str, tab: Option<usize>) {
        self.awaiting_tab.remove(url);
        match tab {
            Some(tab) => {
                self.closed_tabs.remove(&tab);
                self.tab_of.insert(url.to_owned(), tab);
                self.on_tab.insert(tab, url.to_owned());
                self.loading.remove(&tab);
                self.place_agent(tab, url);
                self.second.was_ahead = false;
                // The readers of one moment end before those of the next one.
                self.second.had_results = self.second.results;
                if self.phase == Phase::ApiDiscover && url == self.target {
                    self.start_reads = Some(StartReads::new(Instant::now()));
                }
                let row = self.row_size(self.pool_size());
                if !self.slots.contains(&tab) && self.slots.len() < row {
                    self.slots.push(tab);
                }
                if self.purpose == ScanPurpose::ApiScan {
                    self.mark_tile(url, TabStatus::Inspecting, 0);
                    if let Some(quiet) = self.quiet.as_mut() {
                        quiet.restart(Instant::now());
                    }
                }
            }
            None if self.is_loading(url) => {
                // The page did not load (a bad URL, or the app did not answer): the
                // page is dropped and its tab takes the next page.
                self.drop_job(url);
                self.loading.retain(|_, loading| loading != url);
                self.mark_tile(url, TabStatus::Failed, 0);
                self.unanswered("load tab", Some(format!("{url}: the page did not load")));
            }
            None => {
                self.drop_job(url);
                self.loading.retain(|_, loading| loading != url);
                self.mark_tile(url, TabStatus::Failed, 0);
                self.unanswered("open tab", Some(format!("{url}: the tab was not opened")));
                *self.book.unopened.entry(url.to_owned()).or_default() += 1;
                // The next page of a Red Team scan's list is asked for all the same.
                self.open_failed = self.explore;
                self.drop_pages_without_a_tab();
                // Without the target's tab an API scan has no page to read links from.
                if self.phase == Phase::ApiDiscover {
                    self.end_why = Some("the target's tab did not open".to_owned());
                    self.start_report();
                }
            }
        }
    }

    /// The page `url` did not open: its job leaves the queue. A session that has something else
    /// to do begins all the same.
    fn drop_job(&mut self, url: &str) {
        let (out, kept): (Vec<Job>, Vec<Job>) = std::mem::take(&mut self.queue)
            .into_iter()
            .partition(|job| job.url == url && job.task.is_none());
        self.queue = kept.into();
        for lead in out.into_iter().filter_map(|job| job.lead) {
            self.lead_failed(url, &lead);
        }
    }

    /// The scan tab that was to load the page `url` is gone (closed, or moved by a
    /// tab closing before it): no page goes there again. The page waits for another
    /// tab.
    pub fn tab_lost(&mut self, url: &str) {
        let lost: Vec<usize> = self
            .loading
            .iter()
            .filter(|(_, loading)| *loading == url)
            .map(|(&slot, _)| slot)
            .collect();
        self.loading.retain(|_, loading| loading != url);
        self.agent_tabs.retain(|agent| !lost.contains(&agent.tab));
        let before = self.slots.len();
        self.slots.retain(|slot| !lost.contains(slot));
        // A Red Team scan opens another tab for it: none of its pages ends without one.
        if self.explore {
            self.retired_slots += before - self.slots.len();
        }
        let waits = |job: &Job| job.url == url && job.task.is_none();
        if !self.queue.iter().any(waits) {
            self.mark_tile(url, TabStatus::Failed, 0);
        }
        self.unanswered("load tab", Some(format!("{url}: the scan tab is gone")));
        self.drop_pages_without_a_tab();
    }

    /// With every scan tab gone and none opening, a page that has no tab will never
    /// get one: drop it, so the scan can end. What a job of the second round was for is
    /// open again.
    fn drop_pages_without_a_tab(&mut self) {
        if !self.explore || !self.slots.is_empty() || !self.awaiting_tab.is_empty() {
            return;
        }
        let (kept, dropped): (Vec<Job>, Vec<Job>) = std::mem::take(&mut self.queue)
            .into_iter()
            .partition(|job| self.tab_of.contains_key(&job.url));
        self.queue = kept.into();
        for job in dropped {
            self.mark_tile(&job.url, TabStatus::Failed, 0);
            if let Some(lead) = job.lead {
                self.lead_failed(&job.url, &lead);
            }
        }
    }

    /// Take the captured requests the `probes` start from out of `traffic`: a finding keeps
    /// the one that found it ([`KeptRequest`]).
    pub(crate) fn keep_requests(&mut self, probes: &[Probe], traffic: &TrafficStore) {
        let rows = traffic.live_snapshot().into_iter();
        let rows: std::collections::HashMap<String, Arc<StoredRequest>> =
            rows.map(|row| (row.request_id.clone(), row)).collect();
        let row_of = |probe: &Probe| rows.get(probe.args["requestId"].as_str()?).cloned();
        let sources = probes
            .iter()
            .map(|probe| (probe.clone(), row_of(probe)))
            .collect();
        match self.early.as_mut().filter(|early| early.running) {
            Some(early) => early.sources.extend(sources),
            None => self.probe_sources = sources,
        }
    }

    /// What the finding of the probe `at` keeps of its request.
    fn kept_request(&self, at: usize, hit: bool, result: &str) -> Option<KeptRequest> {
        let source = self.probe_sources.get(at)?;
        let param = self.probe_params.get(at).and_then(Option::as_deref);
        Some(request_of(source, param, hit, result))
    }

    /// Run what [`ScanAction::RunProbes`] asks for on a thread, with the tools of the app.
    /// `wake` is called when the thread is done: the next pump takes the outcomes.
    pub fn run_probes(
        &mut self,
        mut probes: Vec<Probe>,
        context: Arc<rever_tools_api::tool::ToolContext>,
        registry: fn() -> rever_tools_api::tool::ToolRegistry,
        wake: impl FnOnce() + Send + 'static,
    ) {
        if self.phase == Phase::Probing {
            // What ran beside the sessions does not run again.
            self.known_outcomes = self.said_early(&probes);
            let mut known = self.known_outcomes.iter();
            probes.retain(|_| known.next().is_some_and(Option::is_none));
        }
        let pause = self.site_pause.clone();
        self.probe_run.start(probes, context, registry, pause, wake);
    }

    /// Whether every scan tab is gone and no new one opens ([`Self::grow_slots`]).
    fn no_tab_comes(&self) -> bool {
        let none = self.slots.is_empty() && self.awaiting_tab.is_empty();
        none && (self.open_failed || self.retired_slots >= self.agent_slots())
    }

    /// The app ran the probes ([`ScanAction::RunProbes`]): one outcome each, in the
    /// order they were given. An endpoint where one fired or reported a candidate
    /// gets a model probe and is told what the probe found. Where neither
    /// happened there is nothing left for a session to confirm.
    fn set_probe_outcomes(&mut self, outcomes: Vec<Result<String, String>>) {
        if self.phase != Phase::Probing {
            return;
        }
        self.phase = Phase::ProbeWorkers;
        self.trace("phase probe");
        let mut fired = 0;
        let mut hits = 0;
        let mut candidates = 0;
        let mut told = 0;
        let mut sessions: Vec<(bool, String)> = Vec::new();
        let mut failed: Vec<(&'static str, String)> = Vec::new();
        let mut signs: std::collections::HashMap<&'static str, usize> = Default::default();
        for ProbePlan {
            endpoint,
            indices,
            judged,
        } in std::mem::take(&mut self.probe_plan)
        {
            for &at in &indices {
                if let Some(outcome @ Err(reason)) = outcomes.get(at) {
                    let check = self.probe_checks.get(at).copied().unwrap_or("check");
                    failed.push((check, reason.chars().take(160).collect()));
                    if is_silent(outcome) {
                        let param = self.probe_params.get(at).and_then(Option::as_deref);
                        let row = row_at(&self.probe_sources, at);
                        let name = check_name(check, &endpoint, param, row);
                        self.silent.push((name, reason.clone()));
                    } else {
                        self.missed += 1;
                    }
                }
            }
            let mut notes: Vec<String> = Vec::new();
            let mut checks_fired: Vec<&'static str> = Vec::new();
            let mut unproven = false;
            for &at in &indices {
                let Some(Ok(result)) = outcomes.get(at) else {
                    continue;
                };
                // A hit (`vulnerable=true`) or a candidate the probe says to
                // record: a machine check has no model left to record it.
                let hit = probe_fired(result) == Some(true);
                let check = self.probe_checks.get(at).copied();
                if !says(check.unwrap_or_default(), result) {
                    continue;
                }
                // A check beside the sessions that stands for this one can have asked for
                // another thing of its kind.
                let asked = self.probe_sources.get(at);
                let asked = asked.map_or_else(|| endpoint.clone(), |(of, _)| of.endpoint.clone());
                if check == Some("jwt") && !self.token_is_new(&asked, result) {
                    continue;
                }
                let unjudged = check == Some("idor") && self.unjudged.contains(&asked);
                let confirmed = hit && probe_confirmed(result) && !unjudged;
                // A sign, and a session saw the site refuse it. It is told and no session looks
                // again.
                let param = self.probe_params.get(at).and_then(Option::as_deref);
                let held = |check| self.held(&asked, check, param) == Held::Here;
                let held = !confirmed && check.is_some_and(held);
                notes.push(match unjudged {
                    true => format!("{result}\n{UNJUDGED}"),
                    false => result.clone(),
                });
                let sampled = check.is_some_and(|check| {
                    let count = signs.entry(check).or_default();
                    *count += usize::from(!confirmed);
                    *count > SAME_SIGN
                });
                // A check that gives the same sign at every endpoint is one question, and a
                // few sessions answer it.
                let known = check.is_some_and(|check| self.is_proven(&endpoint, check));
                unproven |= !confirmed && !sampled && !known && !held;
                if hit {
                    fired += 1;
                } else {
                    candidates += 1;
                }
                if let Some(check) = check {
                    checks_fired.push(check);
                    if check == "jwt" {
                        continue;
                    }
                    let request = self.kept_request(at, hit, result);
                    // The store keeps the first of a check and its place, so hits go first.
                    let at = if hit {
                        hits
                    } else {
                        self.pending_machine_findings.len()
                    };
                    hits += usize::from(hit);
                    let mut finding = self.finding_of(check, &asked, param, result);
                    finding.request = request;
                    self.pending_machine_findings.insert(at, finding);
                }
            }
            // A check the machine cannot run gets its model probe whatever the
            // machine found; skipping it would quietly drop it from the scan. What the
            // machine has proven leaves a session nothing to prove.
            if !unproven && !judged {
                continue;
            }
            self.probe_fired.insert(endpoint.clone(), checks_fired);
            if !notes.is_empty() {
                told += 1;
                self.probe_notes.insert(
                    endpoint.clone(),
                    format!(
                        "아래는 기계 프로브의 결과이고 앱이 따로 기록한다. 다시 실행하지 않는다. 이 세션이 직접 재현해 증명한 것만 증명 규칙대로 finding_add 로 기록한다. 증명하지 못하면 candidate 로도 기록하지 않는다.\n{}",
                        notes.join("\n")
                    ),
                );
            }
            sessions.push((notes.is_empty(), endpoint));
        }
        self.probe_sources = Vec::new();
        self.keep_left_early();
        // An endpoint where a probe said something comes before one that is only judged.
        sessions.sort_by_key(|(quiet, _)| *quiet);
        self.cut("scan.cut.sessions", sessions.len(), PROBE_CAP);
        sessions.truncate(PROBE_CAP);
        self.queue
            .extend(sessions.into_iter().map(|(_, endpoint)| Job::new(endpoint)));
        let (refused, why) = (failed.len(), failed_checks(&failed));
        self.trace(format!(
            "probes: {fired} fired and {candidates} candidate on {told} endpoint(s); {refused} refused or failed. {why}"
        ));
        self.record(
            "probes",
            json!({
                "fired": fired,
                "candidates": candidates,
                "endpoints": told,
                "failed": refused,
                "why": why,
            }),
        );
    }

    /// Keeps what a jwt_probe reported at `endpoint`, one finding for each kind of token.
    /// Whether one of the kinds is new to this scan: a session goes to it once, whatever
    /// addresses carry it.
    fn token_is_new(&mut self, endpoint: &str, result: &str) -> bool {
        let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
        let mut new = false;
        for (kind, tags, part) in by_token_kind(result) {
            let hit = probe_fired(&part) == Some(true);
            // Only what the check has proven is a hit, so that is confirmed.
            let mut finding = machine_finding("jwt", method, url, None, &part, hit, hit);
            finding.tags.extend(tags);
            finding.token_kind = Some(kind.clone());
            self.pending_machine_findings.push(finding);
            new |= self.token_kinds.insert(kind);
        }
        new
    }

    /// The app saved `added` machine-probe findings: they count as findings like a
    /// model's `finding_add`, or the panel shows 0 beside a report that lists them.
    pub fn machine_findings_saved(&mut self, added: usize) {
        self.findings = self
            .findings
            .saturating_add(u32::try_from(added).unwrap_or(u32::MAX));
    }

    /// The store holds the records `stored` of this scan as it ends. From here on the scan
    /// counts what its reports list. The count while it runs only goes up, by the record: a
    /// finding a worker removed again was still in it, and one of two workers twice.
    pub fn findings_stored(&mut self, stored: &[Finding]) {
        let listed = merge_reported(reported(stored)).merged.len();
        self.findings = u32::try_from(listed).unwrap_or(u32::MAX);
    }

    /// Log the first `revb` call that could not start, once per scan.
    fn mark_tools_unavailable(&mut self, result: &str, tab: Option<String>) {
        if self.tools_unavailable {
            return;
        }
        self.tools_unavailable = true;
        self.warnings += 1;
        let detail: String = result
            .lines()
            .last()
            .unwrap_or(result)
            .chars()
            .take(160)
            .collect();
        self.trace(format!("tools unavailable: {detail}"));
        self.record(
            "error",
            json!({ "label": tab, "message": format!("tools unavailable: {detail}") }),
        );
        self.log(
            LineKind::Error,
            format!("{}: {detail}", Lang::En.t("scan.log.toolsUnavailable")),
            tab,
        );
    }

    pub fn set_tool_cards(&mut self, cards: String) {
        self.tool_cards = cards;
    }

    /// The prompt as a session gets it: with the tool signatures under it.
    fn with_cards(&self, prompt: impl AsRef<str>) -> String {
        if self.tool_cards.is_empty() {
            return prompt.as_ref().to_owned();
        }
        format!("{}\n\n{}", prompt.as_ref(), self.tool_cards)
    }

    /// Something went wrong that the scan can report but not fix: a warning, said
    /// on stderr with the session's own error when it has one.
    fn unanswered(&mut self, phase: &str, failure: Option<String>) {
        self.warnings += 1;
        let failure = failure.unwrap_or_else(|| "the session gave no usable answer".to_owned());
        self.trace(format!("warning {phase}: {failure}"));
        self.record("error", json!({ "phase": phase, "message": failure }));
    }

    /// Whether the scan stopped the phase's turn at its time cap. Asked before the
    /// turn is taken: that is the scan's doing, not a failure to warn about.
    fn turn_was_stopped(&self) -> bool {
        self.turn.as_ref().is_some_and(|turn| turn.stopped)
    }

    /// Why the phase's turn ended early, when it did. Asked before the turn is taken.
    fn turn_failure(&self) -> Option<String> {
        self.turn.as_ref()?.failed.clone()
    }

    /// One line on stderr for whoever runs the scan unattended (the workbench
    /// reads them): `[scan] <secs>s <event>`.
    fn trace(&self, event: impl std::fmt::Display) {
        eprintln!(
            "[scan] {:.1}s {event}",
            self.started.elapsed().as_secs_f64()
        );
    }

    fn log(&mut self, kind: LineKind, text: impl Into<String>, tab: Option<String>) {
        self.log_line(kind, text.into(), tab, None);
    }

    /// A line `turn` wrote: tagged with its page and its agent.
    fn turn_log(&mut self, turn: &Turn, kind: LineKind, text: impl Into<String>) {
        let agent = self.agent_of_turn(turn).map(|agent| agent.number);
        self.log_line(kind, text.into(), turn.label.clone(), agent);
    }

    fn log_line(&mut self, kind: LineKind, text: String, tab: Option<String>, agent: Option<u32>) {
        self.missed += usize::from(kind == LineKind::Error);
        self.record(
            "log",
            json!({ "kind": format!("{kind:?}").to_lowercase(), "text": text, "tab": tab, "agent": agent }),
        );
        self.log.push(ScanLine {
            kind,
            text,
            at: self.elapsed_secs(),
            tab,
            agent,
        });
        if self.log.len() > LOG_CAP {
            let cut = self.log.len() - LOG_CAP;
            self.log.drain(..cut);
        }
    }

    fn drain_turn(&mut self, turn: &mut Turn) {
        if let Some(presser) = &turn.presser {
            let events = presser.drain();
            return self.apply_events(turn, events);
        }
        // A turn the scan stopped has no session left to drain.
        let Some(session) = turn.session.as_mut() else {
            return;
        };
        let events = session.drain();
        self.apply_events(turn, events);
    }

    /// Route one batch of agent events into the turn. Split out of `drain_turn`
    /// so the finding tally can be exercised without a live CLI session.
    fn apply_events(&mut self, turn: &mut Turn, events: Vec<AgentEvent>) {
        for event in events {
            if matches!(event, AgentEvent::Text(_) | AgentEvent::ToolCall(..)) {
                for refused in &mut self.refusals {
                    refused.over |= refused.worker == turn.id;
                }
            }
            match event {
                AgentEvent::Text(text) => turn.outcome.final_text.push_str(&text),
                AgentEvent::ToolCall(name, input) => {
                    turn.pace.called = Some(Instant::now());
                    self.flush_text(turn);
                    // The tools are a CLI: every call arrives as a Bash command, so
                    // the log and the count read the command.
                    let calls = input
                        .get("command")
                        .and_then(Value::as_str)
                        .map_or_else(Vec::new, own_cli_calls);
                    let text = match calls.first() {
                        Some((tool, args)) => tool_action(tool, args.as_ref()),
                        None => input
                            .get("command")
                            .and_then(Value::as_str)
                            .map(|cmd| format!("$ {}", shell_summary(cmd)))
                            .unwrap_or_else(|| name.clone()),
                    };
                    // A call whose result never came is written without its url.
                    self.flush_calls(turn, None);
                    let worker = worker_name(turn.id);
                    if calls.is_empty() {
                        let command = input
                            .get("command")
                            .and_then(Value::as_str)
                            .map(shell_summary);
                        turn.pending_calls
                            .push(json!({ "worker": worker, "tool": name, "command": command }));
                    }
                    for (tool, args) in &calls {
                        let field =
                            |key: &str| args.as_ref().and_then(|args| args.get(key)).cloned();
                        turn.pending_calls.push(json!({
                            "worker": worker,
                            "tool": tool,
                            "tab": self.tab_number(args.as_ref()),
                            "ref": field("ref"),
                            "args": args.as_ref().map(run_log::scrub_args),
                        }));
                    }
                    if let Some(agent) = self.agent_of_turn(turn) {
                        agent.action = Some(text.clone());
                    }
                    self.turn_log(turn, LineKind::Tool, text);
                    // The command only *asks* to record a finding; it is tallied
                    // and shown as a finding when its result confirms the store
                    // saved it (see the ToolResult arm). Counting the firing is
                    // what made "발견 N" disagree with an empty report: a worker
                    // cut off at its deadline, or refused by the dedup/noise gate,
                    // persisted nothing yet still bumped the count.
                    turn.outcome.pending_cli = !calls.is_empty();
                    turn.outcome.in_flight += 1;
                    let saves = |tool: &str| ["finding_add", "finding_update"].contains(&tool);
                    if calls.iter().any(|(tool, _)| saves(tool)) {
                        turn.outcome.saves = Some(Instant::now());
                    }
                    turn.calls = turn.calls.saturating_add(1);
                    // A worker acts on its own tab and the windows it opened only: a
                    // browser call naming another tab, or none (the shown tab), ends it
                    // before it acts again.
                    // shortcut: the call that names it already ran; refusing it needs
                    // the worker's tab on the tool path.
                    if self.explore && !turn.done {
                        let own = turn.url.as_ref().and_then(|url| self.tab_of.get(url));
                        let stray = calls.iter().any(|(tool, args)| {
                            tool.starts_with("browser_")
                                && self.tab_number(args.as_ref()) != own.copied()
                        });
                        if stray {
                            self.turn_log(
                                turn,
                                LineKind::Phase,
                                "A worker named a tab that is not its own. It stopped",
                            );
                            self.cut_turn(turn, "wrong_tab");
                            continue;
                        }
                    }
                    if self.explore {
                        let acts = calls
                            .iter()
                            .filter(|(tool, _)| EXPLORE_ACTIONS.contains(&tool.as_str()))
                            .count();
                        // A call looks back: the actions before it had their calls
                        // answered by now.
                        let found = match self.walks {
                            true => self.finds_of(turn).len() as u32,
                            false => {
                                let found = turn.url.as_ref().and_then(|url| self.found.get(url));
                                found.copied().unwrap_or(0)
                            }
                        };
                        if found > turn.pace.found {
                            turn.pace.found = found;
                            (turn.pace.fruitless, turn.pace.dry) = (0, 0);
                            turn.pace.turns = 0;
                        }
                        let lead = turn.job.as_ref().and_then(|job| job.lead.as_ref());
                        // After a walk a turn can do several steps, and the turns are counted.
                        let patience = match self.walks {
                            true => FORM_ACTIONS,
                            false => lead.map_or(FRUITLESS_ACTIONS, Lead::patience),
                        };
                        let limit = if turn.pace.fruitless >= patience {
                            Some(patience)
                        } else if self.walks && turn.pace.turns >= IDLE_TURNS {
                            Some(IDLE_TURNS)
                        } else {
                            Some(FORM_ACTIONS).filter(|limit| turn.pace.dry >= *limit)
                        };
                        turn.pace.turns = turn.pace.turns.saturating_add(1);
                        let limit = limit.filter(|_| !turn.done && turn.presser.is_none());
                        if let Some(limit) = limit {
                            self.turn_log(
                                turn,
                                LineKind::Phase,
                                format!(
                                    "{limit} actions in a row found no new endpoint. The worker stopped"
                                ),
                            );
                            self.cut_turn(turn, "no_new_endpoint");
                            continue;
                        }
                        if acts > 0 {
                            turn.pace.acted = Some(Instant::now());
                            turn.pace.fruitless = turn.pace.fruitless.saturating_add(acts as u8);
                            turn.pace.dry = turn.pace.dry.saturating_add(acts as u8);
                        }
                        turn.actions = turn.actions.saturating_add(acts as u8);
                        let (actions, fruitless) = (turn.actions, turn.pace.fruitless);
                        if let Some(agent) = self.agent_of_turn(turn) {
                            (agent.actions, agent.endpoints, agent.fruitless) =
                                (actions, found, fruitless);
                        }
                    }
                    if let Some((_, args)) = calls.iter().find(|(tool, _)| tool == "finding_add") {
                        turn.outcome.pending_finding =
                            Some(finding_title(args.as_ref()).unwrap_or_default());
                    }
                }
                AgentEvent::ToolResult(_, result) => {
                    turn.pace.called = Some(Instant::now());
                    turn.outcome.in_flight = turn.outcome.in_flight.saturating_sub(1);
                    if turn.outcome.in_flight == 0 {
                        turn.outcome.saves = None;
                    }
                    let url = result
                        .lines()
                        .find_map(|line| line.strip_prefix("url: "))
                        .map(str::trim);
                    self.flush_calls(turn, url);
                    if std::mem::take(&mut turn.outcome.pending_cli) && tools_unreachable(&result) {
                        self.mark_tools_unavailable(&result, turn.label.clone());
                    }
                    if let Some(title) = turn.outcome.pending_finding.take()
                        && finding_saved(&result)
                    {
                        turn.outcome.finding_adds += 1;
                        if !title.is_empty() {
                            self.turn_log(turn, LineKind::Finding, title);
                        }
                    }
                    if self.explore && !turn.done {
                        let pace = &mut turn.pace;
                        let first = filled_field(&result).is_some_and(|(place, label)| {
                            if label.is_empty() {
                                let again = pace.unlabelled == place;
                                pace.unlabelled = place;
                                return !again;
                            }
                            pace.fields.insert((place, label))
                        });
                        if first {
                            (turn.pace.fruitless, turn.pace.turns) = (0, 0);
                            if let Some(agent) = self.agent_of_turn(turn) {
                                agent.fruitless = 0;
                            }
                        }
                        self.check_explore(turn, &result);
                    }
                }
                // A worker has nobody to ask: what its own rules do not allow is refused.
                AgentEvent::Permission(ask) => (ask.answer)(RequestPermissionResponse {
                    outcome: RequestPermissionOutcome::Cancelled,
                }),
                AgentEvent::Usage(usage) => {
                    turn.tokens += usage.total();
                    self.tokens_total += usage.total();
                    self.record(
                        "usage",
                        json!({
                            "worker": worker_name(turn.id),
                            "input": usage.input,
                            "cache_write": usage.cache_write,
                            "cache_read": usage.cache_read,
                            "output": usage.output,
                            "worker_total": turn.tokens,
                            "scan_total": self.tokens_total,
                        }),
                    );
                    if self.explore {
                        self.spend(turn, usage);
                    }
                    // One that still finds something may go a little beyond.
                    let max = self.token_budget() / 4 * 5;
                    if self.walks && self.tokens_total > max && !turn.done && turn.job.is_some() {
                        let text = "The scan has used its tokens. The worker stopped";
                        self.turn_log(turn, LineKind::Phase, text);
                        self.cut_turn(turn, "tokens");
                    }
                }
                AgentEvent::Refusal(refusal) => self.refused(turn, refusal),
                AgentEvent::Model(model) => self.answers(turn, model),
                AgentEvent::Done => {
                    self.flush_text(turn);
                    turn.done = true;
                }
                AgentEvent::Unfinished(error) | AgentEvent::Failed(error) => {
                    self.flush_text(turn);
                    self.record(
                        "error",
                        json!({ "worker": worker_name(turn.id), "message": error }),
                    );
                    turn.failed = Some(error);
                    turn.done = true;
                }
            }
        }
    }

    /// Shortly before its limit ends the escalation, have it store what it proved: a
    /// proof that is only in its session is lost with the session.
    fn ask_to_save(&mut self, turn: &mut Turn) {
        if self.phase != Phase::Escalate
            || self.told_to_save
            || turn.done
            || turn.started.elapsed() < ESCALATE_DEADLINE.saturating_sub(SAVE_TIME)
        {
            return;
        }
        self.told_to_save = true;
        let Some(session) = turn.session.as_mut() else {
            return;
        };
        // A CLI that is gone says so by itself at the next drain.
        let _ = session.interrupt_with(SAVE_PROMPT);
        self.log(
            LineKind::Phase,
            "Escalation is almost out of time. It stores what it proved",
            None,
        );
    }

    /// Claude refused a message of `turn`. The scan writes it down and goes on as it is:
    /// no second try and no other words to get past it.
    fn refused(&mut self, turn: &Turn, refusal: Refusal) {
        let bare = Refusal::default();
        // The CLI tells one refusal in up to three lines, and not every line names what it
        // was about.
        let known = self
            .refusals
            .iter_mut()
            .rfind(|known| known.worker == turn.id && !known.over);
        let (step, line) = match known {
            Some(_) if refusal == bare => return,
            Some(known)
                if known.refusal.category.is_none()
                    && (known.refusal.model.is_none()
                        || refusal.model.is_none()
                        || known.refusal.model == refusal.model) =>
            {
                known.refusal.category = refusal.category.clone();
                known.refusal.model = refusal.model.clone().or(known.refusal.model.take());
                (known.step, refusal_why(Lang::En, &known.refusal))
            }
            _ => {
                let step = self.step_of(turn);
                self.warnings += 1;
                self.refusals.push(Refused {
                    worker: turn.id,
                    step,
                    refusal: refusal.clone(),
                    over: false,
                });
                (step, refusal_line(Lang::En, step, &refusal, 1))
            }
        };
        self.record(
            "refusal",
            json!({
                "worker": worker_name(turn.id),
                "step": step,
                "category": refusal.category,
                "model": refusal.model,
            }),
        );
        self.turn_log(turn, LineKind::Error, line);
        // The reports have a note of its own for it, and the model may have gone on.
        self.missed -= 1;
    }

    /// Whether `turn` failed with `error` since the model refused its message: that message
    /// gets no second try.
    fn ended_on_refusal(&self, turn: &Turn, error: &str) -> bool {
        let mut refused = self.refusals.iter();
        refused.any(|known| known.worker == turn.id && !known.over)
            || turn_trouble(error) == TurnTrouble::Refused
    }

    /// `model` answers in `turn` from here on.
    fn answers(&mut self, turn: &Turn, model: String) {
        let mut refused = self.refusals.iter_mut().filter(|it| it.worker == turn.id);
        let took_over = match refused.next_back() {
            // The CLI does not always say which model it went on with.
            Some(last) if !last.over => {
                last.refusal.model.get_or_insert_with(|| model.clone());
                true
            }
            last => last.is_some(),
        };
        self.record(
            "model",
            json!({ "worker": worker_name(turn.id), "model": model }),
        );
        if !self.models.iter().any(|(known, _)| *known == model) {
            self.models.push((model, took_over));
        }
    }

    /// The models that really answered, as the report names them. `None` when none did.
    pub fn answered_by(&self) -> Option<String> {
        let names = self.models.iter().map(|(model, took_over)| {
            let after = if *took_over { " after a refusal" } else { "" };
            format!("{model}{after}")
        });
        Some(names.collect::<Vec<_>>().join(" and ")).filter(|names| !names.is_empty())
    }

    /// What `turn` was started for ([`Self::begin_worker`]).
    fn step_of(&self, turn: &Turn) -> &'static str {
        let at = (turn.id as usize).checked_sub(1);
        at.and_then(|at| self.missions.get(at))
            .copied()
            .unwrap_or_default()
    }

    /// Add an explore worker's usage to its page and its scan. No count stops a
    /// worker or the scan: the owner lifted the token limits on 2026-12-14.
    fn spend(&mut self, turn: &mut Turn, usage: Usage) {
        let total = usage.total();
        self.explore_tokens += total;
        if let Some(job) = turn.job.as_mut() {
            job.tokens += total;
        }
    }

    /// End an explore worker that used its actions or left the site. `result` is
    /// what its last tool call returned: an action's result starts its snapshot
    /// with a `url:` line.
    fn check_explore(&mut self, turn: &mut Turn, result: &str) {
        let site = scope_key(&self.target);
        let landed = result
            .lines()
            .find_map(|line| line.strip_prefix("url: "))
            .map(str::trim);
        let sent_for = turn.job.as_ref().is_some_and(|job| job.lead.is_some());
        if sent_for || turn.presser.is_some() {
            // It is there for one thing or for its own page only: a page it comes through that
            // nobody knew waits for an explorer, as a page that a link leads to.
            if let Some(url) = landed.filter(|url| port_key(url) == Some(self.site())) {
                self.queue_new_page(url);
            }
        // A press that took the worker to another page of the site makes it that
        // page's worker, so the queue does not hand the page to a second one.
        } else if let Some(shape) = landed
            .filter(|url| scope_key(url) == site)
            .and_then(shape_of)
            && let Some(tab) = turn
                .url
                .as_ref()
                .and_then(|url| self.tab_of.get(url))
                .copied()
        {
            self.share.claim_page(tab, &shape);
        }
        if turn.presser.is_some() {
            // It goes back to its page by itself, and it ends by itself. A window that a press
            // opened is a page of its own.
            let opened = result.lines().filter(|line| line.starts_with("[popup] "));
            let opened: Vec<&str> = opened
                .filter_map(|line| line.split_once(" opened "))
                .map(|(_, url)| url.trim())
                .filter(|url| port_key(url) == Some(self.site()))
                .collect();
            for url in opened {
                self.queue_link(url, true);
            }
            return;
        }
        let left = landed
            .and_then(scope_key)
            .filter(|key| Some(key) != site.as_ref());
        let (why, reason) = if let Some(key) = left {
            (
                format!("Left the site for {key}. The worker stopped"),
                "left_site",
            )
        } else if turn.actions >= EXPLORE_ACTION_BACKSTOP && !turn.done {
            self.unfinished += 1;
            (
                format!(
                    "{EXPLORE_ACTION_BACKSTOP} actions taken and new endpoints still came. The page is left unfinished"
                ),
                "action_backstop",
            )
        } else {
            return;
        };
        self.turn_log(turn, LineKind::Phase, why);
        self.cut_turn(turn, reason);
    }

    /// Ends the sessions of a scan that was stopped.
    fn end_turns(&mut self) {
        let mut turns = std::mem::take(&mut self.pool);
        turns.extend(self.turn.take());
        // Dropping a turn kills its session.
        for mut turn in turns {
            self.flush_calls(&mut turn, None);
            if !turn.done {
                self.record(
                    "cut",
                    json!({ "worker": worker_name(turn.id), "reason": "scan_stopped" }),
                );
            }
        }
    }

    /// Tells the pause what the site answered to the scan's own `tabs`. In a Red Team scan only a
    /// read counts: its sessions try the limits of a sign-in on purpose. [`Self::hear_start`]
    /// hears the same.
    pub(crate) fn hear_answers(
        &self,
        rows: &[&StoredRequest],
        tabs: &std::collections::HashSet<u64>,
    ) {
        self.hear_start(rows, tabs);
        // A frame in a page is no page of the scan.
        let pages = std::cell::LazyCell::new(|| {
            let pages = self.opened.iter().chain(self.tab_of.keys());
            let pages = pages
                .chain(self.loading.values())
                .map(|page| page_key(page));
            pages.collect::<std::collections::HashSet<String>>()
        });
        for row in rows {
            let Some(status) = row.status else {
                continue;
            };
            let (document, refused) = (
                row.resource_type == "Document",
                [429, 503].contains(&status),
            );
            let counts =
                self.purpose == ScanPurpose::ApiScan || rever_scope::fence::is_read(&row.method);
            if !(document || refused)
                || !counts
                || row.tab_id.is_none_or(|tab| !tabs.contains(&tab))
            {
                continue;
            }
            let is_page = document && pages.contains(&row.url);
            // Behind a sign-in at another host it is that one which says no.
            let from = row.went_to.as_deref().unwrap_or(&row.url);
            if !rever_scope::scope::same_site(&self.target, from) {
                continue;
            }
            let mut headers = row.response_headers.iter().flatten();
            let told = headers.find(|(name, _)| name.eq_ignore_ascii_case("retry-after"));
            self.site_pause.answered(site_pause::Answer {
                url: if is_page { &row.url } else { from },
                sent_ms: row.started_at,
                status,
                retry_after: told.map(|(_, value)| value.as_str()),
                is_page,
            });
        }
    }

    /// Whether the app may ask the site for something now, which it does not in a pause. `None`
    /// once the scan was stopped or ended: nothing is asked for any more.
    pub(crate) fn may_ask(&self) -> Option<bool> {
        (!self.stop && self.running()).then(|| !self.site_pause.is_on())
    }

    /// Says a new pause in the log. While it is on nobody is idle and nothing is quiet.
    fn note_pause(&mut self) {
        let pauses = self.site_pause.pauses();
        let (told, used_up) = self.pauses_told;
        if pauses.count > told {
            let (status, time) = pauses.last;
            let line = Lang::En.t("scan.log.sitePause");
            let line = line.replace("{status}", &status.to_string());
            let line = line.replace("{secs}", &time.as_secs().to_string());
            self.trace(&line);
            self.log(LineKind::Phase, line, None);
        }
        if pauses.used_up && !used_up {
            let line = Lang::En.t("scan.log.sitePausesUsed");
            self.trace(line);
            self.log(LineKind::Phase, line, None);
        }
        self.pauses_told = (pauses.count, pauses.used_up);
        if !self.site_pause.is_on() {
            return;
        }
        let now = Instant::now();
        if let Some(quiet) = self.quiet.as_mut() {
            quiet.used(now);
        }
        for turn in self.pool.iter_mut().filter(|turn| turn.presser.is_some()) {
            turn.pace.acted = Some(now);
        }
    }

    /// Keeps what asks the site for a page until its pause is over, in the order it came. All else
    /// goes out: a stop waits for the outcomes of the checks, which wait by themselves.
    fn hold_pages(&mut self, actions: &mut Vec<ScanAction>) {
        if self.stop || !self.running() || self.phase == Phase::Report {
            self.held_pages.clear();
            return;
        }
        let mut all = std::mem::take(&mut self.held_pages);
        all.append(actions);
        let waits = self.site_pause.is_on();
        (self.held_pages, *actions) = all.into_iter().partition(|action| {
            use ScanAction::{CollectLinks, LoadInTab, OpenTab};
            waits && matches!(action, OpenTab(_) | LoadInTab(..) | CollectLinks(_))
        });
    }

    /// Advance the scan one tick. `spawn` creates a CLI session for a prompt;
    /// `captured` gives what the traffic store holds, for the scope follow-up and for
    /// telling each probe the id of the request it works on. Most pumps do not ask for it,
    /// and copying 5,000 rows on the main thread takes its time. It locks the store, so it
    /// is never called with [`Self::capture`] locked: the network thread locks them in turn.
    /// Returns actions the app must run.
    pub fn pump_rows<'a>(
        &mut self,
        spawn: &mut Spawner,
        captured: &dyn Fn() -> &'a [CapturedRequest],
    ) -> Vec<ScanAction> {
        let with_start = std::cell::OnceCell::new();
        let mut actions = match self.refused_start() {
            None => self.advance(spawn, captured),
            Some((page, at)) => self.advance(spawn, &|| {
                let rows = || start_page::as_call(captured(), &page, &at);
                with_start.get_or_init(rows).as_slice()
            }),
        };
        self.hold_pages(&mut actions);
        actions
    }

    fn advance<'a>(
        &mut self,
        spawn: &mut Spawner,
        captured: &dyn Fn() -> &'a [CapturedRequest],
    ) -> Vec<ScanAction> {
        let mut actions = Vec::new();
        if !self.running() || self.ui_shot_time.is_some() {
            return actions;
        }
        self.note_pause();
        self.note_start();
        if let Some(outcomes) = self.probe_run.take() {
            match self.early.as_mut().filter(|early| early.running) {
                Some(early) => {
                    early.running = false;
                    early.outcomes.extend(outcomes);
                }
                None => {
                    let mut ran = outcomes.into_iter();
                    let known = std::mem::take(&mut self.known_outcomes);
                    let mut all: Vec<_> = known
                        .into_iter()
                        .filter_map(|known| known.or_else(|| ran.next()))
                        .collect();
                    all.extend(ran);
                    self.set_probe_outcomes(all);
                }
            }
        }
        // 1. Drain everyone. Events route into `self`, so each drained turn
        // is taken out and put back.
        let working = self.pool.iter().filter(|turn| !turn.done).count();
        let alone = working == 1 && self.queue.is_empty();
        for turn in std::mem::take(&mut self.pool) {
            let mut turn = turn;
            self.drain_turn(&mut turn);
            self.ask_to_end(&mut turn, alone);
            if let Some(secs) = turn.enforce_deadline() {
                // Also on stderr: a stopped worker is what makes a slow scan
                // finish, and a headless run has no dialog log to read.
                eprintln!("[scan] worker stopped at its {secs}s cap");
                let reason = if self.explore {
                    turn.pace.idle = true;
                    let why = format!("No page action for {secs} s. The worker stopped");
                    self.turn_log(&turn, LineKind::Phase, why);
                    "idle"
                } else {
                    "time_cap"
                };
                self.record(
                    "cut",
                    json!({ "worker": worker_name(turn.id), "reason": reason, "secs": secs }),
                );
            }
            self.pool.push(turn);
        }
        if let Some(mut turn) = self.turn.take() {
            self.drain_turn(&mut turn);
            self.ask_to_save(&mut turn);
            if let Some(secs) = turn.enforce_deadline() {
                self.missed += 1;
                eprintln!("[scan] turn stopped at its {secs}s cap");
                self.record(
                    "cut",
                    json!({ "worker": worker_name(turn.id), "reason": "time_cap", "secs": secs }),
                );
            }
            self.turn = Some(turn);
        }
        self.count_seats();

        // Deterministic machine-probe hits go to the store straight away (the app
        // persists them), so a model worker cut off at its deadline cannot lose
        // them. Done before the stop jump so a stop keeps them too.
        if !self.pending_machine_findings.is_empty() {
            let items = std::mem::take(&mut self.pending_machine_findings);
            self.log(
                LineKind::Finding,
                format!("Recording {} machine-probe hit(s)", items.len()),
                None,
            );
            actions.push(ScanAction::PersistFindings(items));
        }

        // 2. A stop request jumps to the report (keeping what was found);
        //    never twice — the report phase owns the scan from then on. While the
        //    machine probes it waits for their last answer: the app gives back what limits
        //    them when the scan ends.
        let ends = self.stop && !matches!(self.phase, Phase::Report | Phase::Probing);
        if ends && self.early.as_ref().is_some_and(|early| early.running) {
            // The checks beside the sessions say what they found first.
            self.end_turns();
            return actions;
        }
        if ends {
            // A scan cut short says how much it left.
            let (leads, pages): (Vec<&Job>, Vec<&Job>) = self
                .queue
                .iter()
                .filter(|job| job.attempts == 0 && job.tokens == 0)
                .partition(|job| job.lead.is_some());
            let (pages, leads) = (pages.len(), leads.len() + self.leads_waiting());
            for (count, what) in [(pages, "page(s)"), (leads, "job(s) of the second look")] {
                if self.phase == Phase::Workers && count > 0 {
                    self.log(
                        LineKind::Phase,
                        format!("{count} {what} were not started"),
                        None,
                    );
                }
            }
            self.end_why = Some(
                self.stop_why
                    .clone()
                    .unwrap_or_else(|| "the user stopped the scan".to_owned()),
            );
            self.end_turns();
            self.queue.clear();
            match self.stop_why.take() {
                Some(why) => self.log(LineKind::Phase, why, None),
                None => self.log(
                    LineKind::Phase,
                    "Stop requested: writing the report from what was collected",
                    None,
                ),
            }
            self.trace("stop requested: the report is written from what was found");
            self.start_report();
            return actions;
        }

        // The report is the app's to write: it holds the findings. Asked for on every
        // pump until the app answers with `set_report`.
        if self.phase == Phase::Report {
            // The app writes the report before it does the other actions, so what was found last
            // is saved first.
            if actions.is_empty() {
                actions.push(ScanAction::ExportReport);
            }
            return actions;
        }

        if self.phase == Phase::ApiDiscover {
            self.pump_api_discover(&mut actions);
            return actions;
        }

        // 3. The very first pump starts the auth bootstrap.
        if self.phase == Phase::Auth && self.turn.is_none() && self.pool.is_empty() {
            if self.fenced() {
                self.log(LineKind::Phase, Lang::En.t("scan.log.fenced"), None);
            }
            if self.holds_own_site() {
                self.log(LineKind::Phase, Lang::En.t("scan.log.writesHeld"), None);
            }
            let header = |row: &CapturedRequest| {
                row.authorization.is_some() && matches!(row.status, Some(200..300))
            };
            if self.by_calls() && self.is_of_site(captured(), header) {
                self.log(LineKind::Phase, "The site is signed in already", None);
                self.start_book();
                return actions;
            }
            self.log(LineKind::Phase, "Auth bootstrap", None);
            self.trace("phase auth");
            self.start_turn(
                spawn,
                &auth_prompt(&self.target, &throwaway_user(), &throwaway_pass()),
                Some(AUTH_DEADLINE),
                "auth",
            );
            return actions;
        }

        // 4. Phase transitions.
        let turn_done = self.turn.as_ref().is_some_and(|turn| turn.done);
        match &self.phase {
            Phase::Auth if turn_done => {
                let stopped = self.turn_was_stopped();
                let failure = self.turn_failure();
                let text = self.take_turn_text();
                let authed = text.contains("AUTHED") && !text.contains("PUBLIC");
                // Neither word means the session was refused its tools or died. Said
                // as that, or a scan that never logged in reads as a site without a login.
                let answered = text.contains("AUTHED") || text.contains("PUBLIC");
                self.log(
                    LineKind::Phase,
                    if authed {
                        "Auth session established"
                    } else if answered && self.start_was_refused() {
                        "Not signed in (continuing as public scan)"
                    } else if answered {
                        "No auth gate (public scan)"
                    } else if stopped {
                        "Auth check timed out (continuing as public scan)"
                    } else {
                        "Auth check failed (continuing as public scan)"
                    },
                    None,
                );
                if !answered && !stopped {
                    self.unanswered("auth", failure);
                }
                // Beside the first calls when these have sessions of their own ([`book`]).
                if authed && self.intensity == "full" && !self.by_calls() {
                    // A second identity is what confirms BOLA/IDOR: anonymous is
                    // denied, but can a different tenant read the owner's object?
                    self.log(LineKind::Phase, "Registering alternate tenant", None);
                    self.trace("phase alt-tenant");
                    self.start_turn(
                        spawn,
                        &alt_tenant_prompt(&self.origin(), &self.second_user, &throwaway_pass()),
                        Some(ALT_TENANT_DEADLINE),
                        "alt_tenant",
                    );
                    self.phase = Phase::AltTenant;
                } else {
                    self.start_discovery(spawn);
                }
            }
            Phase::AltTenant if turn_done => {
                let stopped = self.turn_was_stopped();
                let failure = self.turn_failure();
                let text = self.take_turn_text();
                let ready = text.contains("ALT_READY") && !text.contains("NO_ALT");
                let answered = ready || text.contains("NO_ALT");
                self.log(
                    LineKind::Phase,
                    if ready {
                        "Attacker tenant ready (idor_probe cross-check available)"
                    } else if answered {
                        "No alternate tenant (IDOR stays a candidate)"
                    } else if stopped {
                        "Alternate tenant setup timed out (IDOR stays a candidate)"
                    } else {
                        "Alternate tenant setup failed (IDOR stays a candidate)"
                    },
                    None,
                );
                if !answered && !stopped {
                    self.unanswered("alt-tenant", failure);
                }
                self.start_discovery(spawn);
            }
            Phase::Discovery if turn_done => {
                let stopped = self.turn_was_stopped();
                let failure = self.turn_failure();
                let text = self.take_turn_text();
                let captured = captured();
                self.landed = captured
                    .iter()
                    .filter(|request| page_key(&request.url) == page_key(&self.target))
                    .find_map(|request| request.moved_to.clone());
                let site = self.site();
                let mut links = parse_links(&text, &site, LINKS_READ, self.holds_wide());
                self.limit_pages(&mut links);
                self.links = links;
                if self.links.is_empty() {
                    if !stopped && (failure.is_some() || !text.contains('[')) {
                        self.unanswered("discovery", failure);
                    }
                    // Whatever came back, the page the scan started on deserves a worker:
                    // with no page there is no worker, and so no scan at all.
                    self.links = vec![self.target.clone()];
                }
                self.log(
                    LineKind::Phase,
                    format!("{} page(s) to inspect", self.links.len()),
                    None,
                );
                // Scope follow for the hosts the app really talked to.
                let hosts = connected_hosts(captured, &site);
                if !hosts.is_empty() {
                    self.log(
                        LineKind::Phase,
                        format!("Scope expanded: {}", hosts.join(", ")),
                        None,
                    );
                    // No session for a call whose arguments are already known.
                    actions.push(ScanAction::AddScopeHosts(hosts));
                }
                self.enter_workers(spawn, captured, &mut actions);
            }
            Phase::Workers if self.purpose == ScanPurpose::ApiScan => {
                self.load_refused_pages();
                self.pump_pool(spawn, captured);
                if self.explore {
                    self.fill_slots(captured);
                }
                actions.append(&mut self.explore_actions);
                let calls = self
                    .capture
                    .lock()
                    .unwrap()
                    .map
                    .entries()
                    .iter()
                    .map(|ep| ep.count)
                    .sum();
                // Counted while the workers are at it, so their end finds a count that stood.
                let quiet = self.quiet.as_mut();
                let still = quiet.is_some_and(|quiet| quiet.still(Instant::now(), calls));
                if self.explore {
                    self.look_ahead(still, &mut actions);
                }
                let settled = self.idle() && self.api_settled(Instant::now(), calls);
                if settled || self.explore && self.round_ended() {
                    // The scan ends when nothing new is open.
                    if !self.explore || !self.second_round(&mut actions) {
                        self.end_why =
                            Some("every page was done and the traffic went quiet".to_owned());
                        self.start_report();
                    }
                }
            }
            Phase::Workers => {
                self.load_refused_pages();
                self.hand_out_calls(captured);
                self.pump_pool(spawn, captured);
                self.open_found_pages(captured);
                self.give_back_tabs(Instant::now());
                while self.grow_slots() {}
                actions.append(&mut self.explore_actions);
                let checks = self.early.as_ref().is_some_and(|early| early.running);
                if self.pool.is_empty() && self.queue.is_empty() && !self.calls_wait() && !checks {
                    if self.intensity == "readonly" {
                        self.start_report();
                    } else {
                        self.enter_probes(spawn, captured(), &mut actions);
                    }
                }
            }
            Phase::Probing => {}
            Phase::ProbeWorkers => {
                // The sweep waits while the machine runs its probes; it starts once.
                if self.sweep_pending {
                    self.sweep_pending = false;
                    self.start_path_sweep(spawn);
                }
                self.pump_pool(spawn, captured);
                if self.pool.is_empty()
                    && self.queue.is_empty()
                    && !self.queue_pairs()
                    && !self.queue_proofs()
                {
                    if self.intensity == "full" && self.aggressive && self.impact_is_open() {
                        self.log(LineKind::Phase, "Escalation: proving impact", None);
                        self.trace("phase escalate");
                        self.start_turn(
                            spawn,
                            &self.escalation(),
                            Some(ESCALATE_DEADLINE),
                            "escalate",
                        );
                        self.phase = Phase::Escalate;
                    } else {
                        self.start_report();
                    }
                }
            }
            Phase::Escalate if turn_done => {
                // Its cap stopping it is not a failure of the phase.
                let failure = self
                    .turn_failure()
                    .filter(|_| !self.turn.as_ref().is_some_and(|turn| turn.stopped));
                self.take_turn_text();
                if let Some(failure) = failure {
                    self.unanswered("escalate", Some(failure));
                }
                self.start_report();
            }
            Phase::Failed(_) | Phase::Done => {}
            _ => {}
        }
        actions
    }

    /// Take out the workers that ended. One the model's API cut off before it could
    /// look at its page gets another worker, and the pool then runs narrower. So does the page
    /// of a presser whose tab somebody closed, with the pool as it is.
    fn reap_pool(&mut self) {
        // The pages that ended at the last reap: their late calls are in by now.
        for (worker, url, explored) in std::mem::take(&mut self.pending_samples) {
            let found = self.found.remove(&url).unwrap_or(0);
            if explored {
                self.sample(worker, &url, found);
            }
        }
        let mut keep = Vec::new();
        for mut turn in std::mem::take(&mut self.pool) {
            if !turn.done {
                keep.push(turn);
                continue;
            }
            self.flush_calls(&mut turn, None);
            let label = turn.label.clone();
            let failed = turn.failed.clone();
            // A presser whose tab somebody closed ends like one that is through with its page, and
            // so does one that had the refusal of the site in place of its page.
            let tab = self.tab_of_turn(&turn);
            let may = |job: &Job| job.attempts + 1 < WORKER_TRIES;
            let presses = turn.presser.is_some()
                && turn
                    .job
                    .as_ref()
                    .is_some_and(|job| job.lead.is_none() && may(job));
            let lost_tab = presses && tab.is_some_and(|tab| self.closed_tabs.contains(&tab));
            let page = turn.url.as_ref().filter(|_| presses && failed.is_none());
            let refused = page.is_some_and(|url| self.load_again(url));
            let tries = failed.as_ref().map_or(lost_tab || refused, |error| {
                !turn.stopped && !self.ended_on_refusal(&turn, error)
            });
            let again = turn.job.clone().filter(|job| tries && may(job));
            let task = turn.job.as_ref().and_then(|job| job.task.as_ref());
            if let Some(Task::Calls { calls, .. }) = task.filter(|_| again.is_none()) {
                self.note_tried(turn.id, calls, &turn.outcome.final_text);
            }
            let named = label.as_deref().unwrap_or("scan");
            if let Some(error) = &failed {
                if turn.stopped {
                    // The scan's own time cap, or the user's stop: said, not counted.
                    self.turn_log(&turn, LineKind::Error, error.clone());
                } else {
                    self.warnings += 1;
                    self.trace(format!("warning worker {named}: {error}"));
                    match &again {
                        Some(_) => {
                            self.slow_down(error);
                            self.turn_log(
                                &turn,
                                LineKind::Phase,
                                format!("Worker interrupted, restarting ({named})"),
                            );
                        }
                        None => self.turn_log(&turn, LineKind::Error, error.clone()),
                    }
                }
            } else if lost_tab {
                let text = format!("The tab of {named} was closed. The page waits for another one");
                self.turn_log(&turn, LineKind::Phase, text);
            }
            if let Some(job) = &again {
                let page = page_key(&job.url);
                let had_it = self.site_pause.gave(&page) || !self.site_pause.refused(&page);
                self.queue.push_back(Job {
                    attempts: job.attempts + 1,
                    pressed: job.pressed || turn.presser.is_some() && had_it,
                    ..job.clone()
                });
            }
            let result = if turn.stopped {
                "stopped"
            } else if again.is_some() {
                "retry"
            } else if failed.is_none() {
                "done"
            } else {
                "failed"
            };
            if self.explore {
                // A model that answers its usage limit as plain text ends done
                // without a call: that page did no work either.
                // So does one stopped idle before its first action: a hung model.
                let idle = result == "done" && turn.actions == 0 && turn.calls == 0
                    || turn.pace.idle && turn.actions == 0;
                if idle || result == "failed" {
                    self.failed_in_a_row = self.failed_in_a_row.saturating_add(1);
                    if let Some(job) = &turn.job
                        && let Some(lead) = &job.lead
                    {
                        self.lead_failed(&job.url, lead);
                    }
                } else if result != "retry" {
                    self.failed_in_a_row = 0;
                }
                // Judged when the worker ended: a model that reports usage after its
                // call (GLM) has a count by then.
                let by_model = turn.presser.is_none();
                if by_model && turn.calls > 0 && turn.tokens == 0 && !self.uncounted_noted {
                    self.uncounted_noted = true;
                    self.turn_log(
                        &turn,
                        LineKind::Phase,
                        "No token count from the model. The scan cannot say what it spent",
                    );
                }
                if self.failed_in_a_row >= FAILED_IN_A_ROW {
                    self.stop_for(format!(
                        "{FAILED_IN_A_ROW} pages in a row failed. The scan stopped"
                    ));
                }
            }
            let missed = turn.presser.as_ref().map(Presser::missed);
            let of_round = turn.job.as_ref().is_some_and(|job| job.lead.is_some());
            let news: Vec<String> = self
                .finds_of(&turn)
                .into_iter()
                .map(str::to_owned)
                .collect();
            if self.walks && missed.is_none() && of_round && again.is_none() {
                self.agent_ended(!news.is_empty());
            }
            let found = turn.url.as_ref().and_then(|url| self.found.get(url));
            let endpoints = match &missed {
                Some(_) => Some(found.copied().unwrap_or(0)),
                // What it says itself counts the calls of others too.
                None if self.walks => Some(news.len() as u32),
                None => done_count(&turn.outcome.final_text),
            };
            if let (Some(missed), Some(url)) = (&missed, &turn.url) {
                let lead = turn.job.as_ref().and_then(|job| job.lead.clone());
                let first = lead.is_none();
                if !first {
                    self.presser_missed(url, missed);
                }
                let glance = turn.job.as_ref().is_some_and(|job| job.glance);
                if self.walks && again.is_none() && !glance {
                    let (times, idle) = self.walk_counts.entry(url.clone()).or_default();
                    *times += 1;
                    *idle = if first || turn.actions > 0 {
                        0
                    } else {
                        *idle + 1
                    };
                    let (times, idle) = (*times, *idle);
                    self.walked.retain(|walked| walked.page != *url);
                    self.walked.push(Walked {
                        page: url.clone(),
                        before: turn.changes,
                        missed: if first { missed.clone() } else { Vec::new() },
                        times,
                        idle,
                        bare: first && turn.actions == 0,
                    });
                }
            }
            self.record(
                "worker_end",
                json!({
                    "worker": worker_name(turn.id),
                    "page": turn.url,
                    "result": result,
                    "error": failed,
                    "findings": turn.outcome.finding_adds,
                    "endpoints": endpoints,
                    "new": news,
                    "missed": missed,
                    "actions": turn.actions,
                    "tokens": turn.tokens,
                }),
            );
            self.findings += turn.outcome.finding_adds;
            // The calls the last action set off get their quiet seconds too.
            let used = turn.pace.called.unwrap_or(turn.started);
            if let Some(quiet) = self.quiet.as_mut() {
                quiet.used(used);
            }
            if let Some(url) = &turn.url {
                self.trace(format!(
                    "worker done {named} findings={}{}",
                    turn.outcome.finding_adds,
                    if turn.failed.is_some() { " failed" } else { "" }
                ));
                // A page that gets another worker is back to waiting for one.
                let status = if again.is_some() {
                    TabStatus::Opening
                } else if failed.is_none() {
                    TabStatus::Done
                } else {
                    TabStatus::Failed
                };
                self.mark_tile(url, status, turn.outcome.finding_adds);
                if self.explore && failed.is_none() && again.is_none() && turn.actions > 0 {
                    self.explored_details.insert(path_of(url));
                }
                // A page that gets another worker keeps what its tab found so far. A
                // second look says nothing about how much its page has.
                if self.explore && again.is_none() {
                    let looked = turn.job.as_ref().is_some_and(|job| job.lead.is_some());
                    let explored = failed.is_none() || turn.actions > 0;
                    self.pending_samples
                        .push((turn.id, url.clone(), explored && !looked));
                }
                if self.explore
                    && again.is_none()
                    && let Some(&tab) = self.tab_of.get(url)
                {
                    if let Some(shape) = shape_of(url) {
                        self.share.with(|ledger| ledger.finish_page(&shape, tab));
                    }
                    let waiting = self
                        .share
                        .with(|ledger| ledger.release_pages(tab))
                        .unwrap_or_default();
                    self.queue_passed(&waiting);
                    // The page's links grow the queue before the tab takes another page.
                    // Without a running share the queue cannot grow, so nothing is read.
                    if !self.stop && self.share.active() && self.collecting.insert(tab) {
                        let used = turn.settles_from(used);
                        self.last_used.insert(tab, used);
                        self.explore_actions.push(ScanAction::CollectLinks(tab));
                    }
                }
            }
        }
        self.pool = keep;
    }

    /// Stop the scan on its own account: `why` is logged and the next pump writes the report.
    fn stop_for(&mut self, why: impl Into<String>) {
        if self.stop {
            return;
        }
        let why = why.into();
        self.trace(&why);
        self.stop_why = Some(why);
        self.stop();
    }

    /// After the model's API cut a worker off: a moment of quiet, and fewer workers
    /// at once when it said why.
    fn slow_down(&mut self, error: &str) {
        self.pause_until = Some(Instant::now() + API_BACKOFF);
        if is_rate_limited(error) {
            // A user who runs one agent keeps one.
            self.parallel = (self.parallel / 2).max(MIN_PARALLEL.min(self.parallel));
        }
    }

    #[cfg(test)]
    pub(crate) fn pump(
        &mut self,
        spawn: &mut Spawner,
        captured: &[CapturedRequest],
    ) -> Vec<ScanAction> {
        self.pump_rows(spawn, &|| captured)
    }

    /// Keep the pool at its size, once the pause after an API refusal or for the site is over.
    fn pump_pool<'a>(&mut self, spawn: &mut Spawner, captured: &dyn Fn() -> &'a [CapturedRequest]) {
        self.reap_pool();
        self.ask_for_new_tabs();
        if self.pause_until.is_some_and(|until| Instant::now() < until) || self.site_pause.is_on() {
            return;
        }
        // The first workers wait for the tabs opened for them, so none runs alone first.
        if let Some(since) = self.start_together {
            if !self.awaiting_tab.is_empty() && since.elapsed() < SCAN_LINKS_WAIT {
                return;
            }
            self.start_together = None;
        }
        self.start_pressers();
        self.count_seats();
        while self.seats.page(self.sessions_on_pages()) {
            // After a walk each agent's end says whether another one is worth it.
            if self.walks && self.sessions_on_pages() >= AGENTS_AFTER_WALK {
                break;
            }
            // A page worker starts once the app opened its tab, so it can be told the index.
            let ready = |job: &Job| {
                job.task.is_some()
                    || self.phase != Phase::Workers
                    || !self.by_calls() && self.open_tab(&job.url).is_some()
            };
            let Some(at) = self.queue.iter().position(ready) else {
                break;
            };
            let Some(mut job) = self.queue.remove(at) else {
                break;
            };
            self.seat_calls(&mut job);
            let url = &job.url;
            let tab = self.open_tab(url);
            if self.explore
                && let Some(tab) = tab
            {
                self.share
                    .revisit(tab, job.lead.is_some() || job.of_other_kind);
                self.share.presses(tab, false);
            }
            if self.explore
                && let Some(tab) = tab
                && self.is_taken(&job, tab)
            {
                continue;
            }
            let role = job.lead.as_ref().map_or(Role::Explorer, Lead::role);
            let limit = Some(if self.phase == Phase::ProbeWorkers {
                PROBE_DEADLINE
            } else if self.explore {
                role.limit()
            } else {
                WORKER_DEADLINE
            });
            let (prompt, label) = if let Some(task) = &job.task {
                let prompt = self.task_prompt(url, tab, task, captured());
                (prompt, Some(task.name().to_uppercase()))
            } else if self.phase == Phase::ProbeWorkers {
                let (method, rest) = url.split_once(' ').unwrap_or(("GET", url.as_str()));
                let captured = captured();
                // Where the checks may go, only what may be sent again is named.
                let replayable = self.replayable(captured);
                let captured = if self.checks_at(url, &replayable) {
                    &*replayable
                } else {
                    captured
                };
                // After the machine ran its probes, the model is asked for what is left.
                let checklist = if self.intensity == "full" {
                    match self.probe_fired.get(url) {
                        Some(fired) => checklist_keeping(method, rest, |check| {
                            !MACHINE_CHECKS.contains(&check.id) || fired.contains(&check.id)
                        }),
                        None => checklist_for(method, rest),
                    }
                } else {
                    String::new()
                };
                let tail = if checklist.is_empty() {
                    String::new()
                } else {
                    format!("{checklist}\n")
                };
                (
                    format!(
                        "{PROBE_PROMPT}\n{PROOF_RULE}\n\n{}\n대상: {url}\n{}\n{}{}{tail}",
                        self.level_for(url, captured),
                        capture_note(method, rest, captured),
                        self.recorded_at(url),
                        self.probe_notes
                            .get(url)
                            .map_or(String::new(), |note| format!("{note}\n")),
                    ),
                    Some(method.to_owned()),
                )
            } else if let Some(lead) = &job.lead {
                let site = scope_key(&self.target).unwrap_or_default();
                let tab = tab.unwrap_or_default();
                let prompt = lead_prompt(tab, url, &site, self.explore_tools(), lead);
                let (said, known) = (self.said_about(url, lead), self.known_about(url, lead));
                let prompt = format!("{prompt}{said}{known}");
                (self.with_forms(prompt), Some(short_tag(url)))
            } else if self.explore {
                let site = scope_key(&self.target).unwrap_or_default();
                let mut prompt = self.with_forms(explore_prompt(
                    tab.unwrap_or_default(),
                    url,
                    &site,
                    self.explore_tools(),
                    url == &self.target,
                ));
                if self.presser.is_some() {
                    prompt.push_str(PRESSED_LATER);
                }
                (prompt, Some(short_tag(url)))
            } else {
                (
                    worker_prompt(tab, url, self.disposable()),
                    Some(short_tag(url)),
                )
            };
            let owned_tab = if self.phase == Phase::ProbeWorkers {
                None
            } else {
                Some(url.clone())
            };
            let prompt = self.with_cards(prompt);
            let mission = if let Some(task) = &job.task {
                task.name()
            } else if self.phase == Phase::ProbeWorkers {
                "probe"
            } else if self.explore {
                role.name()
            } else {
                "page"
            };
            let page = job.url.clone();
            let calls = match &job.task {
                Some(Task::Calls { calls, .. }) => calls.clone(),
                _ => Vec::new(),
            };
            let id = self.begin_worker(mission, &page, label.as_deref());
            if let Some(lead) = &job.lead {
                self.log_lead(&worker_name(id), lead);
            }
            match Turn::spawn_into(
                &mut self.pool,
                spawn,
                &prompt,
                label.clone(),
                owned_tab.clone(),
                Some(job),
                limit,
                id,
            ) {
                Ok(()) => {
                    if let Some(turn) = self.pool.last_mut() {
                        turn.news_before = self.news.len();
                    }
                    self.trace(format!(
                        "worker start {}",
                        label.as_deref().unwrap_or("scan")
                    ));
                    if let Some(url) = &owned_tab {
                        self.mark_tile(url, TabStatus::Inspecting, 0);
                    }
                }
                Err(error) => {
                    eprintln!("[scan] worker spawn failed: {error}");
                    self.spawn_failed(id, &error);
                    if !calls.is_empty() {
                        self.note_tried(id, &calls, "");
                    }
                    self.log(LineKind::Error, error, label);
                    if let Some(url) = &owned_tab {
                        self.mark_tile(url, TabStatus::Failed, 0);
                    }
                }
            }
        }
        // The last seat was taken for nobody when no job was ready for it.
        self.count_seats();
    }

    /// Whether another worker has the page of `job`, which `tab` wants to explore.
    fn is_taken(&mut self, job: &Job, tab: usize) -> bool {
        let url = &job.url;
        if !job.takes_its_page() {
            return false;
        }
        let claim = shape_of(url).and_then(|shape| self.share.claim_page(tab, &shape));
        let Some(PageClaim::Taken(state)) = claim else {
            return false;
        };
        // A press took another worker here first: the page is its.
        if matches!(state, PageState::Exploring(_)) {
            self.passed.push(url.clone());
        }
        self.log(
            LineKind::Phase,
            format!("Skipped {url}: another worker has the page ({state:?})"),
            Some(short_tag(url)),
        );
        self.mark_tile(url, TabStatus::Done, 0);
        true
    }

    /// Start the presser of each page whose tab has it.
    fn start_pressers(&mut self) {
        let Some(start) = self.presser.take() else {
            return;
        };
        loop {
            let walks = self.walks && self.explore && self.phase == Phase::Workers;
            let ready = |job: &Job| {
                let lead = job.lead.as_ref();
                let presses = lead.map_or(walks, |lead| lead.to_press().is_some());
                presses && self.open_tab(&job.url).is_some()
            };
            let at = self.queue.iter().position(ready);
            let Some(job) = at.and_then(|at| self.queue.remove(at)) else {
                break;
            };
            let lead = job.lead.clone();
            // One without a lead walks through the page: it finds what is there itself.
            let open = lead.as_ref().and_then(Lead::to_press).unwrap_or_default();
            let Some(tab) = self.open_tab(&job.url) else {
                break;
            };
            if self.is_taken(&job, tab) {
                continue;
            }
            self.share.revisit(tab, true);
            self.share.presses(tab, true);
            let language = self.second.language.then(|| self.share.language());
            self.share.hush(tab, language.is_some() || job.glance);
            let presser = start(PressJob {
                tab,
                url: job.url.clone(),
                open,
                own_site: self.own_mark.is_some(),
                walks: walks_through(&lead),
                again: lead.is_some() || job.pressed,
                first_round: lead.is_none(),
                text: self.file_name().to_owned(),
                language,
                glance: job.glance,
                pause: self.site_pause.clone(),
            });
            let (url, label) = (job.url.clone(), short_tag(&job.url));
            let id = self.begin_worker(Role::Presser.name(), &url, Some(&label));
            if let Some(lead) = &lead {
                self.log_lead(&worker_name(id), lead);
            }
            let mut turn = Turn::pressing(presser, job, id);
            (turn.changes, turn.news_before) = (self.changes, self.news.len());
            self.pool.push(turn);
            self.trace(format!("worker start {label}"));
            self.mark_tile(&url, TabStatus::Inspecting, 0);
        }
        self.presser = Some(start);
    }

    /// The API scan before its pages: open the target, ask for its links once the tab
    /// is open, then open the other pages and watch them.
    fn pump_api_discover(&mut self, actions: &mut Vec<ScanAction>) {
        if self.opened.is_empty() {
            // The scan panel and its log are English whatever the app's language.
            let writes = self.forms_line().unwrap_or_else(|| {
                let key = if self.holds_fence() {
                    "scan.log.writesHeld"
                } else {
                    "scan.log.writesLocal"
                };
                Lang::En.t(key).to_owned()
            });
            self.log(LineKind::Phase, writes, None);
            self.log(
                LineKind::Phase,
                format!("API discovery: {}", self.target),
                None,
            );
            self.trace("phase api-discover");
            let target = self.target.clone();
            actions.push(ScanAction::OpenTab(target.clone()));
            self.opened.push(target.clone());
            self.tabs.push(ScanTab {
                url: target,
                status: TabStatus::Opening,
                findings: 0,
            });
            return;
        }
        if self.links_set {
            self.enter_api_workers(actions);
            return;
        }
        let target = self.target.clone();
        if self.is_loading(&target) || self.load_again(&target) {
            actions.append(&mut self.explore_actions);
            return;
        }
        let (Some(&tab), Some(reads)) = (self.tab_of.get(&target), &self.start_reads) else {
            return;
        };
        // A page that never says it loaded is read once the bound is used up.
        let now = Instant::now();
        let due = if reads.loaded.is_some() {
            now >= reads.next
        } else {
            now.saturating_duration_since(reads.opened) >= SCAN_LINKS_WAIT
        };
        if !self.links_asked && due {
            self.links_asked = true;
            actions.push(ScanAction::CollectLinks(tab));
        }
    }

    /// Open a tab for every page but the target, which has one, and watch them all.
    /// An exploring scan opens only as many tabs as it runs workers and queues every
    /// page: the next one loads into a tab its worker left ([`ScanAction::LoadInTab`]).
    fn enter_api_workers(&mut self, actions: &mut Vec<ScanAction>) {
        if self.explore {
            self.enter_explore(actions);
            return;
        }
        for url in self.links.iter().skip(1).cloned().collect::<Vec<_>>() {
            actions.push(ScanAction::OpenTab(url.clone()));
            self.opened.push(url.clone());
            self.tabs.push(ScanTab {
                url,
                status: TabStatus::Opening,
                findings: 0,
            });
        }
        self.log(
            LineKind::Phase,
            format!("Watching the traffic of {} tab(s)", self.links.len()),
            None,
        );
        self.trace("phase workers");
        self.quiet = Some(Quiet::new(Instant::now()));
        self.phase = Phase::Workers;
    }

    /// [`ScanRun::enter_api_workers`] for an exploring scan.
    fn enter_explore(&mut self, actions: &mut Vec<ScanAction>) {
        let mut pages: Vec<String> = Vec::new();
        for url in self.links.clone() {
            // A page shape the ledger knows already is explored once.
            if let Some(shape) = shape_of(&url)
                && self.share.with(|ledger| ledger.add_page(&shape)) == Some(false)
            {
                continue;
            }
            self.queue_page(url.clone());
            pages.push(url);
        }
        for url in std::mem::take(&mut self.start_kinds) {
            self.queue_kind(url);
        }
        // The target has its tab. The next pages get one each up to the pool's size:
        // a page of a template nobody started on before the sibling of one that has.
        let target = self.target.clone();
        for _ in 1..self.agent_slots() {
            let awaiting: Vec<String> = self.awaiting_tab.iter().cloned().collect();
            let other = |job: &Job| job.url != target && !awaiting.contains(&job.url);
            let Some(at) = self.next_page(other) else {
                break;
            };
            let url = self.queue[at].url.clone();
            self.start_page(&url);
            self.awaiting_tab.insert(url.clone());
            actions.push(ScanAction::OpenTab(url));
        }
        // The workers start together once these tabs opened, the target's included.
        if !self.awaiting_tab.is_empty() {
            self.start_together = Some(Instant::now());
        }
        self.log(
            LineKind::Phase,
            format!(
                "Exploring {} page(s) {}. More are added as they are found",
                pages.len(),
                match self.walks {
                    true => "without a model",
                    false => "with model workers",
                }
            ),
            None,
        );
        self.trace("phase workers");
        self.quiet = Some(Quiet::new(Instant::now()));
        self.phase = Phase::Workers;
    }

    /// Whether the API scan's tabs are done at `now`, with `calls` API calls counted.
    /// The tabs that opened are marked done when they are.
    fn api_settled(&mut self, now: Instant, calls: usize) -> bool {
        let waiting = self
            .tabs
            .iter()
            .any(|tile| tile.status == TabStatus::Opening);
        let Some(quiet) = self.quiet.as_mut() else {
            return false;
        };
        if !quiet.settled(now, calls, waiting) {
            return false;
        }
        for tile in &mut self.tabs {
            if tile.status == TabStatus::Inspecting {
                tile.status = TabStatus::Done;
            }
        }
        true
    }

    /// Update one tile of the tab grid (no-op for unknown URLs).
    fn mark_tile(&mut self, url: &str, status: TabStatus, findings: u32) {
        let explored = self.second.explored.contains(url);
        if let Some(tile) = self.tabs.iter_mut().find(|tile| tile.url == url) {
            tile.status = match status {
                // How a second look ends does not make its page unexplored.
                TabStatus::Failed | TabStatus::Skipped if explored => TabStatus::Done,
                status => status,
            };
            if status == TabStatus::Done {
                tile.findings = findings;
            }
        }
    }

    fn start_discovery(&mut self, spawn: &mut Spawner) {
        if self.by_calls() {
            // The app reads the links itself, from the target on.
            self.start_book();
            return;
        }
        // The scope that the app set at the start, with its port: 127.0.0.1 alone would
        // open every port.
        let site = port_key(&self.target).unwrap_or_else(|| self.target.clone());
        self.log(LineKind::Phase, format!("Discovery phase: {site}"), None);
        self.trace("phase discovery");
        self.start_turn(
            spawn,
            &discovery_prompt(&self.target, &site, FRONTIER_LINKS),
            Some(DISCOVERY_DEADLINE),
            "discovery",
        );
        self.phase = Phase::Discovery;
    }

    /// The target's origin (scheme://host[:port]).
    fn origin(&self) -> String {
        url::Url::parse(&self.target)
            .map(|parsed| parsed.origin().ascii_serialization())
            .unwrap_or_else(|_| self.target.clone())
    }

    /// Put the calls of the endpoints to probe in the scan's map, also those a page made
    /// before the scan: the report shows what the scan worked on. A call counts once.
    pub(crate) fn take_in(&mut self, endpoints: &[String], captured: &[CapturedRequest]) {
        let site = self.site();
        let mut capture = self.capture.lock().unwrap();
        // Oldest first, as the pages called them.
        for call in calls_of(endpoints, captured, &site).rev() {
            capture.take_in(&rever_core::traffic::StoredRequest {
                request_id: call.request_id.clone(),
                method: call.method.clone(),
                url: call.url.clone(),
                resource_type: call.resource_type.clone(),
                status: call.status,
                let_go: call.let_go,
                ..Default::default()
            });
        }
    }

    /// Queue the pages of the list and open tabs for the first of them. The others get one
    /// as pages are done ([`Self::give_back_tabs`]).
    fn enter_workers(
        &mut self,
        spawn: &mut Spawner,
        captured: &[CapturedRequest],
        actions: &mut Vec<ScanAction>,
    ) {
        self.queue = self.links.iter().cloned().map(Job::new).collect();
        while self.grow_slots() {}
        actions.append(&mut self.explore_actions);
        self.log(
            LineKind::Phase,
            format!(
                "Inspecting {} page(s) in up to {} tab(s)",
                self.queue.len(),
                self.row_size(self.pool_size())
            ),
            None,
        );
        self.trace("phase workers");
        // Workers can start before the tabs attach; their first browser_tabs
        // call just won't see them yet — they retry by listing again.
        self.phase = Phase::Workers;
        self.pump_pool(spawn, &|| captured);
    }

    /// Enter the report phase: the next pump asks the app for the report.
    /// Read the endpoints to probe from what the tabs called. No session for it: the
    /// store already holds every call, and the session that listed them took minutes.
    fn enter_probes(
        &mut self,
        spawn: &mut Spawner,
        captured: &[CapturedRequest],
        actions: &mut Vec<ScanAction>,
    ) {
        for request in captured {
            self.note_own_host(request.tab_id, &request.url);
        }
        self.leave_out_tried(captured);
        let captured = &*self.without_tried(captured);
        let site = self.site();
        self.note_closed_pages();
        let mut endpoints = api_endpoints(captured, &site, usize::MAX);
        endpoints = merge_query_endpoints(endpoints, &self.links, usize::MAX);
        self.add_screens(&mut endpoints, captured);
        endpoints = self.one_of_each(endpoints);
        let gone = self.capture.lock().unwrap().gone.not_in(&endpoints, &site);
        self.cut("scan.cut.calls", SCAN_ENTRIES + gone, SCAN_ENTRIES);
        // Where a probe is really sent (a disposable target), the machine runs the
        // probes that are only a tool call.
        let machine = self.aggressive && self.intensity == "full";
        let cap = if machine {
            MACHINE_PROBE_CAP
        } else {
            PROBE_CAP
        };
        self.cut("scan.cut.endpoints", endpoints.len(), cap);
        endpoints.truncate(cap);
        self.take_in(&endpoints, captured);
        if endpoints.is_empty() {
            self.unanswered(
                "collect",
                Some("no API call of the site was captured".to_owned()),
            );
        }
        self.log(
            LineKind::Phase,
            format!("{} active probe target(s)", endpoints.len()),
            None,
        );
        self.trace("phase collect");
        // A model session then goes to an endpoint where a machine probe fired: on
        // 2026-11-30 sixteen sessions of four minutes each added two findings, and the
        // scan did not end inside thirty minutes.
        if machine {
            self.note_left_out(captured);
            let captured = &*self.replayable(captured);
            let mut endpoints = self.queue_unproven(endpoints, captured);
            let let_in = self.let_in(captured);
            self.take_foreign(&mut endpoints, captured, &let_in);
            for endpoint in &endpoints {
                let fields = body_fields(endpoint, captured);
                self.cut("scan.cut.fields", fields, BODY_FIELD_CAP);
            }
            let checks = self.plan_checks(&endpoints, captured, &let_in);
            self.cut("scan.cut.rights", checks.left_out.len(), 0);
            if !checks.left_out.is_empty() {
                let some: Vec<&str> = checks.left_out.iter().take(5).map(String::as_str).collect();
                let line = format!("A session let the second user into: {}", some.join(", "));
                self.log(LineKind::Phase, line, None);
            }
            self.probe_plan = checks.plan;
            self.unjudged = checks.unjudged;
            let mut all = checks.probes;
            // What the site refused, the sessions included, is asked for in other spellings. On
            // a real site nobody tries its doors.
            if self.disposable() {
                self.probe_plan.push(ProbePlan {
                    endpoint: format!("GET {}", self.origin()),
                    indices: vec![all.len()],
                    judged: false,
                });
                all.push(refused_paths(&self.origin()));
            }
            self.one_user = checks.one_user;
            self.probe_checks = all.iter().map(|probe| probe.check).collect();
            let params = all.iter().map(|probe| probe.args["param"].as_str());
            self.probe_params = params.map(|param| param.map(str::to_owned)).collect();
            self.phase = Phase::Probing;
            self.sweep_pending = true;
            self.trace(format!("probes to run: {}", all.len()));
            actions.push(ScanAction::RunProbes(all));
            return;
        }
        self.queue = endpoints.into_iter().map(Job::new).collect();
        self.start_probe_workers(spawn);
    }

    /// The checks of the machine for `endpoints`. A session can let the second user into things
    /// of the first one (`let_in`). What is theirs too gets no check for foreign things but one
    /// that ran before that.
    fn plan_checks(
        &self,
        endpoints: &[String],
        captured: &[CapturedRequest],
        let_in: &LetIn,
    ) -> Checks {
        let mut all: Vec<Probe> = Vec::new();
        let mut left_out = Vec::new();
        let mut unjudged = std::collections::HashSet::new();
        let early = self.asked_early();
        let two_users = self.has_second_user();
        let mut one_user = false;
        let plan = endpoints.iter().map(|endpoint| {
            let (mut probes, judged) = probe_plan(endpoint, captured);
            // Without a second user nobody can be refused what belongs to the first.
            if !two_users {
                let all = probes.len();
                probes.retain(|probe| probe.check != "idor");
                one_user |= probes.len() < all;
            }
            let foreign = probes.iter().find(|probe| probe.check == "idor");
            let foreign = foreign.filter(|_| !early.contains(&self.place_of(endpoint)));
            let foreign = foreign.map(|probe| {
                let request_id = probe.args["requestId"].as_str().unwrap_or_default();
                self.is_foreign(let_in, endpoint, request_id)
            });
            match foreign {
                Some(Foreign::No) => {
                    probes.retain(|probe| probe.check != "idor");
                    left_out.push(endpoint.clone());
                }
                Some(Foreign::Unknown) => {
                    unjudged.insert(endpoint.clone());
                }
                Some(Foreign::Yes) | None => {}
            }
            // Its session had the whole list of what to try.
            let judged = judged && !self.by_calls();
            let from = all.len();
            all.extend(probes);
            ProbePlan {
                endpoint: endpoint.clone(),
                indices: (from..all.len()).collect(),
                judged,
            }
        });
        let mut plan: Vec<ProbePlan> = plan.collect();
        // A site grants an origin only when a request names one, and no page of its own does. So
        // where no answer had a grant some reads with a login are asked all the same.
        let read = |plan: &&mut ProbePlan| {
            plan.endpoint.split_once(' ').is_some_and(|(method, url)| {
                let rows = captures_of(method, url, captured);
                method == "GET"
                    // A browser opens a socket to any site, so no answer allows it.
                    && !rever_tools_probe::is_websocket_handshake(url)
                    // Nor does the refusal of the start page say anything worth reading.
                    && rows.iter().any(|row| {
                        row.is_call && is_signed_in(row) && !start_page::is_refused(row)
                    })
                    // Each request to one of these waits for the end of its time.
                    && !rows.iter().any(|row| row.endless)
            })
        };
        if !all.iter().any(|probe| probe.check == "cors") {
            let reads = plan.iter_mut().filter(read);
            let checked = reads.filter_map(|plan| Some((*plan.indices.first()?, plan)));
            for (first, plan) in checked.take(CORS_READS) {
                let mut probe = all[first].clone();
                (probe.tool, probe.check, probe.severity) = ("cors_probe", "cors", "high");
                probe.args = json!({ "requestId": probe.args["requestId"] });
                plan.indices.push(all.len());
                all.push(probe);
            }
        }
        Checks {
            plan,
            probes: all,
            one_user,
            left_out,
            unjudged,
        }
    }

    /// Starts the checks of what the pages read beside the last sessions, once in a scan. Those
    /// of a call that writes wait for the end of the sessions: a session would see what a check
    /// used up.
    fn check_early(&mut self, captured: &[CapturedRequest]) {
        let machine = self.aggressive && self.intensity == "full";
        if !machine || self.early.is_some() || self.stop {
            return;
        }
        let captured = &*self.replayable(captured);
        let mut endpoints = api_endpoints(captured, &self.site(), usize::MAX);
        self.add_screens(&mut endpoints, captured);
        let mut endpoints = self.one_of_each(endpoints);
        endpoints.retain(|endpoint| endpoint.starts_with("GET "));
        endpoints.truncate(MACHINE_PROBE_CAP);
        self.rights_asked = self.has_second_user();
        let probes = self
            .plan_checks(&endpoints, captured, &LetIn::default())
            .probes;
        self.trace(format!("probes beside the sessions: {}", probes.len()));
        self.early = Some(Early {
            running: !probes.is_empty(),
            probes: probes.clone(),
            sources: Vec::new(),
            outcomes: Vec::new(),
            asked_again: Default::default(),
        });
        if !probes.is_empty() {
            self.explore_actions.push(ScanAction::RunProbes(probes));
        }
    }

    fn has_second_user(&self) -> bool {
        #[cfg(test)]
        if self.with_second_user {
            return true;
        }
        rever_scope::redteam_tenants::has_alt_user()
    }

    /// Starts the checks for things of somebody else as soon as there is a second user, once:
    /// who is made for the scan was let into nothing yet, and later a session invites them.
    fn check_rights(&mut self, captured: &[CapturedRequest]) {
        if self.rights_asked || self.stop || !self.has_second_user() {
            return;
        }
        self.check_early(captured);
        if self.rights_asked || self.early.as_ref().is_none_or(|early| early.running) {
            return;
        }
        self.rights_asked = true;
        let captured = &*self.replayable(captured);
        let endpoints = api_endpoints(captured, &self.site(), usize::MAX);
        let mut endpoints = self.one_of_each(endpoints);
        endpoints.retain(|endpoint| endpoint.starts_with("GET "));
        endpoints.truncate(MACHINE_PROBE_CAP);
        let nothing = LetIn::default();
        let mut probes = self.plan_checks(&endpoints, captured, &nothing).probes;
        probes.retain(|probe| probe.check == "idor");
        self.trace(format!("probes for the second user: {}", probes.len()));
        if let Some(early) = self.early.as_mut().filter(|_| !probes.is_empty()) {
            early.running = true;
            early.probes.extend(probes.iter().cloned());
            self.explore_actions.push(ScanAction::RunProbes(probes));
        }
    }

    /// What the checks beside the sessions ([`Self::check_early`]) said, for each of `probes`
    /// that was one of them.
    fn said_early(&mut self, probes: &[Probe]) -> Vec<Option<Result<String, String>>> {
        let Some(mut early) = self.early.take() else {
            return vec![None; probes.len()];
        };
        // A newer call of the endpoint can stand for it now.
        let what = |probe: &Probe| {
            let param = probe.args["param"].as_str().map(str::to_owned);
            (probe.tool, param, self.place_of(&probe.endpoint))
        };
        let mut known: std::collections::HashMap<_, Vec<usize>> = Default::default();
        for (at, probe) in early.probes.iter().enumerate() {
            known.entry(what(probe)).or_default().push(at);
        }
        let first = |probe| known.get(&what(probe))?.first().copied();
        let first: Vec<Option<usize>> = probes.iter().map(first).collect();
        let mut said = Vec::new();
        for (at, first) in first.into_iter().enumerate() {
            let outcome = first.and_then(|first| early.outcomes.get(first)).cloned();
            if outcome.is_some() {
                early.asked_again.extend(first);
            }
            // The site may answer by now. These only read, so it is asked once more.
            let outcome = outcome.filter(|outcome| !is_silent(outcome));
            // A finding names what the check asked for, with the request it started from.
            if outcome.is_some()
                && let Some(source) = first.and_then(|first| early.sources.get(first))
                && let Some(own) = self.probe_sources.get_mut(at)
            {
                own.clone_from(source);
            }
            said.push(outcome);
        }
        self.early = Some(early);
        said
    }

    /// Records what the checks beside the sessions found and no check at the end stands for:
    /// the user stopped the scan before those, or the call has another address by now.
    fn keep_left_early(&mut self) {
        let Some(early) = self.early.as_mut() else {
            return;
        };
        let outcomes = std::mem::take(&mut early.outcomes);
        let sources = std::mem::take(&mut early.sources);
        let (probes, again) = (early.probes.clone(), early.asked_again.clone());
        for (at, (probe, outcome)) in probes.iter().zip(outcomes).enumerate() {
            if again.contains(&at) {
                continue;
            }
            let param = probe.args["param"].as_str();
            let silent = is_silent(&outcome);
            let result = match outcome {
                Err(why) if silent => {
                    let row = row_at(&sources, at);
                    let name = check_name(probe.check, &probe.endpoint, param, row);
                    self.silent.push((name, why));
                    continue;
                }
                // The user stopped the scan before it was done, or something held it.
                Err(_) => {
                    self.missed += 1;
                    continue;
                }
                Ok(result) if says(probe.check, &result) => result,
                Ok(_) => continue,
            };
            let hit = probe_fired(&result) == Some(true);
            if probe.check == "jwt" {
                self.token_is_new(&probe.endpoint, &result);
                continue;
            }
            let mut finding = self.finding_of(probe.check, &probe.endpoint, param, &result);
            let source = sources.get(at);
            finding.request = source.map(|source| request_of(source, param, hit, &result));
            self.pending_machine_findings.push(finding);
        }
    }

    /// The finding of a `check` of `endpoint` that said `result`. A sign that a session saw the
    /// site refuse says so.
    fn finding_of(
        &self,
        check: &'static str,
        endpoint: &str,
        param: Option<&str>,
        result: &str,
    ) -> MachineFinding {
        // A check of the whole site says where it found it.
        let there = found_at(result);
        let own = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
        let (method, url) = there.as_deref().map_or(own, |url| ("GET", url));
        let hit = probe_fired(result) == Some(true);
        let unjudged = check == "idor" && self.unjudged.contains(endpoint);
        let confirmed = hit && probe_confirmed(result) && !unjudged;
        let mut finding = machine_finding(check, method, url, param, result, hit, confirmed);
        if unjudged {
            finding.body = format!("{UNJUDGED}\n\n{}", finding.body);
        }
        match self.held(endpoint, check, param) {
            _ if confirmed => {}
            Held::Here => finding.disputed = Some(HELD.to_owned()),
            Held::Near => finding.body = format!("{}\n\n{HELD_NEAR}", finding.body),
            Held::No => {}
        }
        finding
    }

    /// Say what `cap` leaves out of `total`, here and in the report ([`Self::notes`]).
    fn cut(&mut self, key: &'static str, total: usize, cap: usize) {
        let left = total.saturating_sub(cap);
        if left == 0 {
            return;
        }
        self.log(LineKind::Phase, cut_line(Lang::En, key, left, cap), None);
        match self.cuts.iter_mut().find(|cut| cut.0 == key) {
            Some(cut) => cut.1 += left,
            None => self.cuts.push((key, left, cap)),
        }
    }

    /// What Claude refused in this scan and which model went on, a line for each step.
    fn refusal_notes(&self, lang: Lang) -> Vec<String> {
        // Workers of one step that met the same refusal share a line.
        let mut refused: Vec<(&Refused, usize)> = Vec::new();
        for one in &self.refusals {
            let same = refused
                .iter_mut()
                .find(|(known, _)| (known.step, &known.refusal) == (one.step, &one.refusal));
            match same {
                Some((_, times)) => *times += 1,
                None => refused.push((one, 1)),
            }
        }
        refused
            .iter()
            .map(|(one, times)| refusal_line(lang, one.step, &one.refusal, *times))
            .collect()
    }

    /// That a Red Team scan was stopped before anything was checked and found nothing: its empty
    /// list would read like a safe site.
    pub fn unchecked_note(&self, lang: Lang) -> Option<&'static str> {
        (self.unchecked && self.findings == 0).then(|| lang.t("scan.stoppedUnchecked"))
    }

    /// What the reports of the scan say above its findings, a few sentences each: that a Red
    /// Team scan was stopped, that the site refused the start page, what Claude refused, what a
    /// cap left out, for how long the site wanted a pause, and how much did not run.
    pub fn notes(&self, lang: Lang) -> Vec<String> {
        let red_team = self.purpose == ScanPurpose::RedTeam;
        let early = || (self.cut_short && red_team).then(|| lang.t("scan.stoppedEarly"));
        let stopped = self
            .unchecked_note(lang)
            .or_else(early)
            .map(ToOwned::to_owned);
        let cuts = self
            .cuts
            .iter()
            .map(|&(key, left, cap)| cut_line(lang, key, left, cap));
        let missed = match self.missed {
            0 => None,
            1 => Some("scan.missed.one"),
            _ => Some("scan.missed.many"),
        }
        .filter(|_| red_team)
        .map(|key| lang.t(key).replace("{n}", &self.missed.to_string()));
        let one_user = self.one_user.then(|| lang.t("scan.oneUser").to_owned());
        stopped
            .into_iter()
            .chain(self.start_note(lang))
            .chain(self.refusal_notes(lang))
            .chain(cuts)
            .chain(one_user)
            .chain(self.calls_notes(lang))
            .chain(self.pause_note(lang))
            .chain(self.silent_note(lang))
            .chain(missed)
            .collect()
    }

    /// That the site got too many requests, and what the scan did.
    fn pause_note(&self, lang: Lang) -> Option<String> {
        let pauses = self.site_pause.pauses();
        let line = (pauses.count > 0).then(|| lang.t("scan.sitePause"))?;
        let line = line.replace("{n}", &pauses.count.to_string());
        let line = line.replace("{secs}", &pauses.time.as_secs().to_string());
        Some(match pauses.used_up {
            true => format!("{line} {}", lang.t("scan.sitePausesUsed")),
            false => line,
        })
    }

    /// One line for all checks that the site did not answer: it was away then, for all of
    /// them alike.
    fn silent_note(&self, lang: Lang) -> Option<String> {
        let names: Vec<String> = self.silent.iter().map(|(name, _)| name.clone()).collect();
        let said = |words: &str| self.silent.iter().any(|(_, why)| why.contains(words));
        let why: Vec<&str> = rever_tools_http::SILENCE
            .into_iter()
            .zip(SILENT)
            .filter(|(words, _)| said(words))
            .map(|(_, key)| lang.t(key))
            .collect();
        let line = names_note(lang, "scan.silent", &names, SILENT_NAMED)?;
        Some(line.replace("{why}", &why.join(" ")))
    }

    /// Start the endpoint probes that are queued, and the hidden-path sweep.
    fn start_probe_workers(&mut self, spawn: &mut Spawner) {
        self.phase = Phase::ProbeWorkers;
        self.trace("phase probe");
        self.start_path_sweep(spawn);
    }

    /// The hidden-path sweep, redteam only: one deterministic worker.
    fn start_path_sweep(&mut self, spawn: &mut Spawner) {
        if self.intensity == "full" && !std::mem::replace(&mut self.swept, true) {
            let origin = url::Url::parse(&self.target)
                .map(|parsed| parsed.origin().ascii_serialization())
                .unwrap_or_else(|_| self.target.clone());
            let site = port_key(&self.target).unwrap_or_default();
            let prompt = self.with_cards(path_probe_prompt(&origin, &site, &[]));
            let id = self.begin_worker("path_sweep", &origin, Some("scan"));
            if let Err(error) = Turn::spawn_into(
                &mut self.pool,
                spawn,
                &prompt,
                Some("scan".into()),
                None,
                None,
                Some(PROBE_DEADLINE),
                id,
            ) {
                self.spawn_failed(id, &error);
                self.log(LineKind::Error, error, None);
            }
        }
    }

    fn start_report(&mut self) {
        self.cut_short = self.stop;
        // A session that got its calls checks them, and one looks for hidden paths.
        let checks = matches!(
            self.phase,
            Phase::Probing | Phase::ProbeWorkers | Phase::Escalate
        ) || self.book.sessions > 0
            || self.swept
            || self
                .early
                .as_ref()
                .is_some_and(|early| !early.probes.is_empty());
        self.unchecked = self.stop && !checks && self.purpose == ScanPurpose::RedTeam;
        self.site_pause.end();
        self.keep_left_early();
        if self.explore {
            let used = format!("Explore used {} tokens", grouped(self.explore_tokens));
            self.log(LineKind::Phase, used, None);
        }
        // What the scan skipped, for the owner to see.
        let mut skipped: Vec<String> = self
            .cut_parents
            .iter()
            .map(|(parent, count)| format!("{count} page(s) under {parent} were left out"))
            .collect();
        if self.ledger_left_out > 0 {
            skipped.push(format!(
                "{} page(s) were left out: the page ledger was full",
                self.ledger_left_out
            ));
        }
        skipped.extend(self.repeat_shapes.iter().map(|(shape, count)| {
            format!("{count} page(s) of {shape} were left out: its pages found no new endpoint")
        }));
        skipped.extend(self.repeat_hosts.iter().map(|(host, count)| {
            format!("{count} page(s) on {host} were left out: its pages found no new endpoint")
        }));
        if self.unfinished > 0 {
            skipped.push(format!(
                "{} page(s) were left unfinished: new endpoints still came after {EXPLORE_ACTION_BACKSTOP} actions",
                self.unfinished
            ));
        }
        for line in skipped {
            self.log(LineKind::Phase, line, None);
        }
        self.say_past_limit();
        // The checks say it when they begin. This scan has none.
        if self.phase == Phase::Workers {
            self.note_closed_pages();
        }
        self.end_second_round();
        if self.explore {
            let own_site = self.own_mark.is_some();
            let left = self.share.with(|ledger| ledger.not_pressed(own_site));
            self.not_pressed = left.unwrap_or_default();
            let unsent = self.share.with(|ledger| ledger.not_sent());
            self.not_pressed.extend(unsent.unwrap_or_default());
            self.taken_forms = Some(self.share.taken_forms());
            let named = self.not_pressed.iter().map(|(page, name, why)| {
                json!({ "page": page, "name": name, "why": format!("{why:?}").to_lowercase() })
            });
            let named: Vec<Value> = named.collect();
            self.record("not_pressed", json!({ "controls": named }));
        }
        self.masked = Default::default();
        // A page made some of them after a script named them.
        let seen = self.api_seen();
        let made = |call: &SourceEndpoint| seen_in(&seen, &call.method, &call.url);
        crate::scan_analysts::place(&mut self.analysis.calls, &sent_calls(&seen));
        self.analysis.calls.retain(|call| !made(call));
        // And a page loaded the script of some of them. A call holds the masked address of it.
        let pieces = self.pieces.iter();
        let unloaded = pieces.filter(|url| self.site_calls.unloaded(url));
        let unloaded: std::collections::HashSet<String> = unloaded.map(|url| scrub(url)).collect();
        for call in &mut self.analysis.calls {
            call.unloaded &= unloaded.contains(&call.script);
        }
        self.log(LineKind::Phase, "Writing report", None);
        self.trace("phase report");
        self.phase = Phase::Report;
    }

    /// The app wrote the report ([`ScanAction::ExportReport`]): the scan ends with
    /// it, well or badly, and puts its notes above it in `lang`. Either way its tabs are
    /// the app's to close.
    pub fn set_report(&mut self, report: Result<String, String>, lang: Lang) -> Vec<ScanAction> {
        self.capture.lock().unwrap().finish();
        match report {
            Ok(report) => {
                let blind = self
                    .tools_unavailable
                    .then(|| lang.t("scan.report.toolsUnavailable").to_owned());
                self.report = blind
                    .into_iter()
                    .chain(self.notes(lang))
                    .map(|note| format!("> {}\n\n", md_text(&note)))
                    .chain([report])
                    .collect();
                let warnings = if self.warnings > 0 {
                    format!(" ({} warning(s))", self.warnings)
                } else {
                    String::new()
                };
                let done = match self.purpose {
                    ScanPurpose::RedTeam => format!("Done: {} finding(s){warnings}", self.findings),
                    ScanPurpose::ApiScan => {
                        format!(
                            "Done: {} endpoint(s) seen in this scan{warnings}",
                            self.site_endpoints()
                        )
                    }
                };
                self.log(LineKind::Phase, done, None);
                for line in self.refusal_notes(Lang::En) {
                    self.log(LineKind::Phase, line, None);
                }
                self.trace(format!(
                    "done findings={} warnings={}",
                    self.findings, self.warnings
                ));
                self.end(Phase::Done);
            }
            Err(error) => {
                self.log(LineKind::Error, error.clone(), None);
                self.trace(format!("failed {error}"));
                self.end(Phase::Failed(error));
            }
        }
        vec![ScanAction::CloseScanTabs]
    }

    /// The finished report has `new` where it had `old`. What stands around it stays.
    pub(crate) fn renew_report(&mut self, old: &str, new: &str) {
        self.report = self.report.replacen(old, new, 1);
        if let Some(input) = &mut self.html_input {
            input.findings_markdown.clone_from(&self.report);
        }
    }

    /// `limit` is how long the turn may run before the scan stops it, as it stops
    /// a worker; `None` for the phases that cannot be skipped.
    fn start_turn(
        &mut self,
        spawn: &mut Spawner,
        prompt: &str,
        limit: Option<Duration>,
        mission: &'static str,
    ) {
        let prompt = self.with_cards(prompt);
        let target = self.target.clone();
        let id = self.begin_worker(mission, &target, None);
        match spawn(&prompt) {
            Ok(session) => {
                let mut turn = Turn {
                    session: Some(session),
                    presser: None,
                    changes: 0,
                    news_before: 0,
                    label: None,
                    url: None,
                    outcome: TurnOutcome::default(),
                    failed: None,
                    done: false,
                    started: Instant::now(),
                    limit,
                    job: None,
                    stopped: false,
                    actions: 0,
                    calls: 0,
                    id,
                    tokens: 0,
                    pending_calls: Vec::new(),
                    text_seen: 0,
                    pace: Pace::default(),
                };
                if let Some(session) = turn.session.as_mut() {
                    let _ = session.send(&prompt);
                }
                self.turn = Some(turn);
            }
            Err(error) => {
                eprintln!("[scan] turn spawn failed: {error}");
                self.spawn_failed(id, &error);
                self.log(LineKind::Error, error, None);
                self.end(Phase::Failed("could not start a session".into()));
                self.trace("failed could not start a session");
            }
        }
    }

    fn take_turn_text(&mut self) -> String {
        let Some(mut turn) = self.turn.take() else {
            return String::new();
        };
        self.flush_calls(&mut turn, None);
        let result = if turn.stopped {
            "stopped"
        } else if turn.failed.is_some() {
            "failed"
        } else {
            "done"
        };
        self.record(
            "worker_end",
            json!({
                "worker": worker_name(turn.id),
                "result": result,
                "error": turn.failed,
                "findings": turn.outcome.finding_adds,
                "tokens": turn.tokens,
            }),
        );
        self.findings += turn.outcome.finding_adds;
        turn.outcome.final_text
    }

    /// Open the scan's log in `dir` (the data folder's `scan-logs`) and write its
    /// `scan_start`. `model` names the agent and model the sessions run on. A folder
    /// that cannot be written leaves the scan without a log.
    pub fn open_run_log(&mut self, dir: &Path, model: &str) {
        let purpose = match self.purpose {
            ScanPurpose::RedTeam => "redteam",
            ScanPurpose::ApiScan => "apiscan",
        };
        match run_log::RunLog::create(dir, purpose, &self.target, crate::app::now_ms()) {
            Ok(log) => self.run_log = Some(log),
            Err(error) => {
                eprintln!("[scan] the scan log was not opened: {error}");
                return;
            }
        }
        let parallel = self.agent_slots();
        let budget = if self.explore {
            json!({
                "pages": self.pages,
                "per_parent": PAGES_PER_PARENT,
                "idle_secs": EXPLORE_IDLE.as_secs(),
                "fruitless_actions": FRUITLESS_ACTIONS,
                "form_actions": FORM_ACTIONS,
                "action_backstop": EXPLORE_ACTION_BACKSTOP,
                "repeats": {
                    "items": SHAPE_REPEATS,
                    "words": WORD_REPEATS,
                    "host": HOST_REPEATS,
                },
            })
        } else {
            json!({
                "worker_secs": WORKER_DEADLINE.as_secs(),
                "probe_secs": PROBE_DEADLINE.as_secs(),
            })
        };
        self.record(
            "scan_start",
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "purpose": purpose,
                "target": self.target,
                "pages": self.pages,
                "intensity": self.intensity,
                "explore": self.explore,
                "model": model,
                "parallel": parallel,
                "budget": budget,
            }),
        );
    }

    /// End the scan's log: a panel line with its path, then `scan_end`. `summaries`
    /// is how many endpoints the report summarized, `reused` how many of those
    /// summaries an earlier scan made. The path, when there was a log.
    pub fn close_run_log(&mut self, summaries: usize, reused: usize) -> Option<PathBuf> {
        let path = self.run_log.as_ref()?.path().to_owned();
        self.log(
            LineKind::Phase,
            format!("Scan log saved to {}", path.display()),
            None,
        );
        let reason = match &self.phase {
            Phase::Failed(error) => format!("failed: {error}"),
            _ => self
                .end_why
                .clone()
                .unwrap_or_else(|| "finished".to_owned()),
        };
        let pages = |status: TabStatus| {
            self.tabs
                .iter()
                .filter(|tile| tile.status == status)
                .count()
        };
        let (pages_done, pages_skipped) = (pages(TabStatus::Done), pages(TabStatus::Skipped));
        self.record(
            "scan_end",
            json!({
                "reason": reason,
                "models": self.answered_by(),
                "secs": self.elapsed_secs(),
                "pages_opened": self.opened.len(),
                "pages_done": pages_done,
                "pages_skipped": pages_skipped,
                "endpoints": self.site_endpoints(),
                "pages_left_out": {
                    "limit": self.past_limit,
                    "parents": self.cut_parents,
                    "ledger_full": self.ledger_left_out,
                    "repeats": self.repeat_shapes,
                    "hosts": self.repeat_hosts,
                    "unfinished": self.unfinished,
                },
                "summaries": summaries,
                "summaries_reused": reused,
                "findings": self.findings,
                "warnings": self.warnings,
                "tokens": self.tokens_total,
            }),
        );
        self.run_log = None;
        Some(path)
    }

    /// `--ui-shot`: a finished exploring API scan whose agents took `rows` of
    /// (actions, endpoints), for the scan view's agent cards. Agent n works in the
    /// browser tab at `first_tab + n`.
    pub(crate) fn ui_shot_agents(target: &str, rows: &[(u8, u32)], first_tab: usize) -> Self {
        let mut scan = Self::api_scan(target, None);
        (scan.explore, scan.links_set, scan.phase) = (true, true, Phase::Done);
        scan.agent_tabs = rows
            .iter()
            .enumerate()
            .map(|(n, &(actions, endpoints))| AgentTab {
                number: n as u32 + 1,
                tab: first_tab + n,
                page: format!("{target}page/{}", n + 1),
                actions,
                endpoints,
                fruitless: actions.min(FRUITLESS_ACTIONS),
                action: Some("click Load more".to_owned()),
                since: Instant::now(),
                free: false,
            })
            .collect();
        scan
    }

    /// `--ui-shot`: a refusal, a cut and a check without an answer for the log and the report
    /// of a finished scan.
    pub(crate) fn ui_shot_notes(&mut self) {
        self.missions = vec!["escalate"];
        let refusal = Refusal {
            category: Some("cyber".to_owned()),
            model: Some("claude-opus-4-8".to_owned()),
        };
        self.refused(&live_turn(&self.target), refusal);
        self.cut(
            "scan.cut.endpoints",
            MACHINE_PROBE_CAP + 12,
            MACHINE_PROBE_CAP,
        );
        let away = "Could not tell: 4 of 4 requests had no answer (connection refused).";
        let name = "sqli GET /search q".to_owned();
        self.silent.push((name, away.to_owned()));
    }

    /// Keep the first card live across pumps without running a scan or starting a session.
    pub(crate) fn ui_shot_cursor(&mut self, now: Instant, action: Option<&str>) {
        let agent = &mut self.agent_tabs[0];
        self.phase = Phase::Workers;
        self.started = now - Duration::from_secs(11);
        self.ui_shot_time = Some(now);
        self.tab_of.insert(agent.page.clone(), agent.tab);
        let mut worker = live_turn(&agent.page);
        if let Some(action) = action {
            agent.action = Some(action.to_owned());
            worker.pending_calls.push(Value::Null);
        }
        self.pool = vec![worker];
    }

    /// The pages the scan left out of its queue: per parent path, past a full ledger,
    /// per closed page group and other host, and the pages left unfinished.
    pub(crate) fn pages_left_out(&self) -> crate::scan_report::LeftOut {
        let pairs = |counts: &std::collections::BTreeMap<String, usize>| {
            counts.iter().map(|(key, n)| (key.clone(), *n)).collect()
        };
        crate::scan_report::LeftOut {
            hidden: 0,
            limit: (self.past_limit.iter().cloned().collect(), self.pages),
            parents: pairs(&self.cut_parents),
            ledger_full: self.ledger_left_out,
            shapes: pairs(&self.repeat_shapes),
            hosts: pairs(&self.repeat_hosts),
            unfinished: (self.unfinished, EXPLORE_ACTION_BACKSTOP),
            scripts: (self.pieces_left.len(), seen_links::PIECES),
            unstarted: self.unstarted(),
            tokens: self.token_budget(),
            controls: self.not_pressed.clone(),
        }
    }

    /// Write the explore tools' claim decisions as `claim` events. `tab` joins them
    /// with the `tab` of a `tool_call`.
    pub fn record_claims(&mut self, events: Vec<rever_tools_browser::explore_share::ClaimEvent>) {
        for event in events {
            self.record(
                "claim",
                json!({
                    "tab": event.tab,
                    "kind": event.kind,
                    "key": event.key,
                    "result": event.result,
                    "by": event.by,
                }),
            );
        }
    }

    /// Append one event to the scan's log, when it has one, and its line to the
    /// activity log.
    fn record(&mut self, event: &str, fields: Value) {
        let at = self.started.elapsed().as_secs_f64();
        let agents = &self.agent_tabs;
        let agent_of_tab = |tab: usize| {
            agents
                .iter()
                .find(|agent| agent.tab == tab)
                .map(|agent| agent.number)
        };
        let page_agent = fields
            .get("page")
            .and_then(Value::as_str)
            .and_then(|page| self.tab_of.get(page))
            .and_then(|tab| agent_of_tab(*tab));
        let scene = activity::Scene {
            at: at as u32,
            tokens: self.tokens_total,
            agent_of_tab: &agent_of_tab,
            page_agent,
        };
        self.activity.note(event, &fields, &scene);
        // The model's words are for the view only: free text may hold a secret the
        // file's patterns miss.
        if event == "text" {
            return;
        }
        let mut fields = fields;
        // What a worker typed stays out of the file: the field may be a password.
        if event == "tool_call"
            && matches!(
                fields.get("tool").and_then(Value::as_str),
                Some("browser_type" | "browser_fill")
            )
            && let Some(text) = fields.pointer_mut("/args/text")
        {
            *text = json!(run_log::MASK);
        }
        if let Some(log) = self.run_log.as_mut() {
            log.write(crate::app::now_ms(), at, event, fields);
        }
    }

    /// Write the model's text since its last tool call as a `text` event.
    fn flush_text(&mut self, turn: &mut Turn) {
        let text = turn
            .outcome
            .final_text
            .get(turn.text_seen..)
            .unwrap_or_default()
            .trim();
        if !text.is_empty() {
            let text: String = text.chars().take(TEXT_CHARS).collect();
            self.record(
                "text",
                json!({ "worker": worker_name(turn.id), "text": text }),
            );
        }
        turn.text_seen = turn.outcome.final_text.len();
    }

    /// Log first sightings and return only the named lines for the live feed.
    pub fn note_endpoints<'a>(
        &mut self,
        arrivals: &'a [rever_ui_apimap::api_map_panel::Arrival],
    ) -> Vec<(usize, &'a rever_ui_apimap::api_map_panel::Arrival)> {
        let visible = arrivals
            .iter()
            .filter(|a| {
                !a.key.split_once(' ').is_some_and(|(method, path)| {
                    crate::scan_report::hidden_endpoint(a.kind, method, path)
                })
            })
            .map(|a| a.key.as_str());
        let (named, more) = self.activity.new_endpoints(visible);
        let mut lines = Vec::with_capacity(named.len());
        for key in named {
            self.record("api", json!({ "key": key }));
            if let Some(first) = arrivals.iter().find(|a| a.key == key) {
                lines.push((self.activity.total, first));
            }
        }
        if more > 0 {
            self.record("api", json!({ "more": more }));
        }
        lines
    }

    /// Number the next session and log its `worker_start`: its `mission` (explore,
    /// page, probe, path_sweep or a phase) and the `page` it works on.
    fn begin_worker(&mut self, mission: &'static str, page: &str, label: Option<&str>) -> u32 {
        self.missions.push(mission);
        let id = self.missions.len() as u32;
        self.record(
            "worker_start",
            json!({ "worker": worker_name(id), "mission": mission, "page": page, "label": label }),
        );
        id
    }

    /// A session that never started: its error and its end.
    fn spawn_failed(&mut self, id: u32, error: &str) {
        let worker = worker_name(id);
        self.record("error", json!({ "worker": worker, "message": error }));
        self.record(
            "worker_end",
            json!({ "worker": worker, "result": "spawn_failed" }),
        );
    }

    /// Write `turn`'s waiting `tool_call` events with `result_url`, the `url:` line of
    /// the result that answered them (`None` when it had none or never came).
    fn flush_calls(&mut self, turn: &mut Turn, result_url: Option<&str>) {
        for mut call in std::mem::take(&mut turn.pending_calls) {
            call["result_url"] = json!(result_url);
            self.record("tool_call", call);
        }
    }

    /// End `turn` because the scan says so, with the `reason` in the log.
    fn cut_turn(&mut self, turn: &mut Turn, reason: &str) {
        self.record(
            "cut",
            json!({ "worker": worker_name(turn.id), "reason": reason }),
        );
        turn.cut();
    }
}

/// The captured request that the check `at` was asked with, while it is kept.
fn row_at(sources: &probes::Sources, at: usize) -> Option<&StoredRequest> {
    sources.get(at)?.1.as_deref()
}

/// What a finding keeps of the request that a check started from.
fn request_of(
    (Probe { tool, .. }, row): &(Probe, Option<Arc<StoredRequest>>),
    param: Option<&str>,
    hit: bool,
    result: &str,
) -> KeptRequest {
    let kept = match row {
        Some(row) => KeptRequest::of(row, tool, param),
        None => KeptRequest::not_kept(tool, NeedsScan::NotKept),
    };
    kept.found(hit, result)
}

/// A [`ScanRun::cut`] as the log and the reports say it.
fn cut_line(lang: Lang, key: &'static str, left: usize, cap: usize) -> String {
    lang.t(key)
        .replace("{n}", &grouped(left as u64))
        .replace("{cap}", &grouped(cap as u64))
}

/// A message Claude refused, and the step whose worker sent it.
struct Refused {
    worker: u32,
    step: &'static str,
    refusal: Refusal,
    /// The worker went on after it, so what the CLI says next is about another message.
    over: bool,
}

/// What a refusal was about and which model went on, as far as the CLI said it.
pub(crate) fn refusal_why(lang: Lang, refusal: &Refusal) -> String {
    let category = refusal
        .category
        .iter()
        .map(|it| lang.t("scan.refusal.category").replace("{category}", it));
    let model = refusal
        .model
        .iter()
        .map(|it| lang.t("scan.refusal.model").replace("{model}", it));
    category.chain(model).collect::<Vec<_>>().join(" ")
}

/// `times` refusals of one step, as the log and the reports say it.
fn refusal_line(lang: Lang, step: &str, refusal: &Refusal, times: usize) -> String {
    let step = lang.t(match step {
        "auth" => "scan.step.auth",
        "alt_tenant" => "scan.step.altTenant",
        "discovery" => "scan.step.discovery",
        "explore" => "scan.step.explore",
        "form" => "scan.step.form",
        "second_look" => "scan.step.secondLook",
        "probe" => "scan.step.probe",
        "path_sweep" => "scan.step.pathSweep",
        "escalate" => "scan.step.escalate",
        "calls" => "scan.step.calls",
        "compare" => "scan.step.compare",
        "proof" => "scan.step.proof",
        "second_user" => "scan.step.altTenant",
        _ => "scan.step.page",
    });
    let said = lang
        .t("scan.refusal.step")
        .replace("{step}", step)
        .replace("{n}", &times.to_string());
    format!("{said} {}", refusal_why(lang, refusal))
        .trim_end()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::checks::{checks_for, is_auth_endpoint, needs_model_probe};
    use super::probes::{body_params, probe_candidate, probes_for};
    use super::*;
    use serde_json::json;

    #[test]
    fn redteam_default_pages_is_the_same_for_every_host() {
        let _lab = lab_hosts_for_test(&["staging.example.com"]);
        for target in [
            "",
            "http://localhost:8099/",
            "127.0.0.1:3000",
            "https://staging.example.com/",
            "https://shop.example.com/",
        ] {
            assert_eq!(redteam_default_pages(target), Some(24), "{target}");
            assert_eq!(redteam_pages_placeholder(target), "24", "{target}");
        }
    }

    #[test]
    fn a_scan_model_named_for_a_test_instance_tells_the_agent_from_its_name() {
        use rever_ui_state::constants::AcpAgentId;
        let named = |value: &str| test_scan_model_named(Some(value));
        assert_eq!(
            named("glm-5.4[1m]"),
            Some((AcpAgentId::Glm, "glm-5.4[1m]".to_owned()))
        );
        assert_eq!(
            named("claude-sonnet-5-5"),
            Some((AcpAgentId::ClaudeCode, "claude-sonnet-5-5".to_owned()))
        );
        for codex in ["gpt-6.3-astra", "gpt-7", "codex-mini"] {
            assert_eq!(named(codex), Some((AcpAgentId::Codex, codex.to_owned())));
        }
        // `glm` alone is GLM at its own default, as the picker's `default` is.
        assert_eq!(
            named("  glm  "),
            Some((AcpAgentId::Glm, "default".to_owned()))
        );
        // Nothing named leaves the app's default.
        for value in [None, Some(""), Some("  ")] {
            assert_eq!(test_scan_model_named(value), None, "{value:?}");
        }
    }

    #[test]
    fn the_hook_line_names_the_agent_with_the_model_asked_for() {
        let line =
            |value: &str| test_hook_line(test_scan_model_named(Some(value)).as_ref(), Some(value));
        assert_eq!(line(" glm ").as_deref(), Some("[scan-bench] Glm glm"));
        assert_eq!(
            line("glm-5.4[1m]").as_deref(),
            Some("[scan-bench] Glm glm-5.4[1m]")
        );
        assert_eq!(line("gpt-7").as_deref(), Some("[scan-bench] Codex gpt-7"));
        assert_eq!(
            line("claude-opus-5-6").as_deref(),
            Some("[scan-bench] Claude claude-opus-5-6")
        );
        // A name the CLI would resolve on its own and no name confirm nothing.
        for alias in ["opus", "default", "sonnet"] {
            assert_eq!(line(alias), None, "{alias}");
        }
        assert_eq!(test_hook_line(None, None), None);
    }

    #[test]
    fn a_build_without_test_hooks_never_reads_the_scan_model() {
        assert_eq!(test_value(false, || panic!("it was read")), None);
        assert_eq!(
            test_value(true, || Some("glm".to_owned())).as_deref(),
            Some("glm")
        );
    }

    #[test]
    fn extracts_only_same_site_page_links_excluding_assets() {
        let site = scope_key("https://shop.example.test/a").unwrap();
        let text = r#"설명 ["https://shop.example.test/a","https://shop.example.test/b?x=1","https://other.test/c","https://shop.example.test/logo.png","https://shop.example.test/a"]"#;
        assert_eq!(
            parse_links(text, &site, 10, false),
            vec![
                "https://shop.example.test/a".to_owned(),
                "https://shop.example.test/b?x=1".to_owned()
            ]
        );
        assert_eq!(
            parse_links("배열 없음", &site, 10, false),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_plain_anchor_is_the_same_page_and_a_hash_route_is_another() {
        let site = scope_key("http://127.0.0.1:8120/").unwrap();
        let text = r##"["http://127.0.0.1:8120/#archive","http://127.0.0.1:8120/","http://127.0.0.1:8120/shop#top","http://127.0.0.1:8120/shop","http://127.0.0.1:8120/#","http://127.0.0.1:8120/#/cart","http://127.0.0.1:8120/#!/orders"]"##;
        assert_eq!(
            parse_links(text, &site, 10, false),
            vec![
                "http://127.0.0.1:8120/".to_owned(),
                "http://127.0.0.1:8120/shop".to_owned(),
                "http://127.0.0.1:8120/#/cart".to_owned(),
                "http://127.0.0.1:8120/#!/orders".to_owned(),
            ]
        );
    }

    fn api_call(id: &str, method: &str, url: &str, status: Option<u16>) -> CapturedRequest {
        CapturedRequest {
            url: url.to_owned(),
            method: method.to_owned(),
            status,
            request_id: id.to_owned(),
            resource_type: "XHR".to_owned(),
            is_call: true,
            body: None,
            response_acao: None,
            authorization: None,
            has_cookie: false,
            content_type: None,
            request_content_type: None,
            cache_poison_relevant: false,
            response_proxy: false,
            initiator: None,
            moved_to: None,
            endless: false,
            tab_id: None,
            server_action: false,
            let_go: Default::default(),
        }
    }

    #[test]
    fn uppercase_codes_fold_only_within_their_own_letters() {
        let root = "https://example.test/";
        let mut scan = ScanRun::api_scan(root, 10);
        scan.set_explore(true, true);
        for code in ["ABC-1", "DEF-2"] {
            scan.explored_details.insert(format!("/items/{code}"));
        }
        for id in ["ABC-3", "XYZ-3", "tab-3", "V3", "3"] {
            scan.queue_page(format!("{root}items/{id}"));
        }
        let mut calls = vec![
            api_call("a", "GET", "https://example.test/data/ABC-1", Some(200)),
            api_call("b", "GET", "https://example.test/data/DEF-2", Some(200)),
        ];
        // One explored page of ABC and one of DEF fold nothing.
        scan.fold_observed_details(&calls);
        assert_eq!(scan.queue.len(), 5);
        scan.explored_details.insert("/items/ABC-2".to_owned());
        calls.push(api_call(
            "c",
            "GET",
            "https://example.test/data/ABC-2",
            Some(200),
        ));
        scan.fold_observed_details(&calls);
        assert_eq!(scan.queue.len(), 4);
        assert!(scan.queue.iter().all(|job| !job.url.ends_with("/ABC-3")));
    }

    #[test]
    fn a_page_on_a_tab_or_loading_is_never_folded() {
        let root = "https://example.test/";
        let mut scan = ScanRun::api_scan(root, 10);
        scan.set_explore(true, true);
        let page = |id: &str| format!("{root}items/{id}");
        for id in ["ref-1", "ref-2"] {
            scan.explored_details.insert(format!("/items/{id}"));
        }
        for id in ["ref-3", "ref-4", "ref-5", "ref-6"] {
            scan.queue_page(page(id));
        }
        scan.tab_of.insert(page("ref-3"), 0);
        scan.awaiting_tab.insert(page("ref-4"));
        scan.loading.insert(1, page("ref-5"));
        scan.fold_observed_details(&[
            api_call("a", "GET", "https://example.test/data/ref-1", Some(200)),
            api_call("b", "GET", "https://example.test/data/ref-2", Some(200)),
        ]);
        let left: Vec<_> = scan.queue.iter().map(|job| job.url.clone()).collect();
        assert_eq!(left, [page("ref-3"), page("ref-4"), page("ref-5")]);
    }

    #[test]
    fn coded_siblings_need_matching_data_calls_from_two_explored_pages() {
        let root = "https://example.test/";
        let mut scan = ScanRun::api_scan(root, 10);
        scan.set_explore(true, true);
        assert!(scan.explore);
        let page = |id: &str| format!("{root}items/{id}");
        for id in ["ref-11", "ref-12", "ref-13", "other-14", "details"] {
            scan.queue_page(page(id));
        }
        for id in ["ref-11", "ref-12"] {
            scan.start_page(&page(id));
            scan.queue.pop_front();
        }
        let first = api_call("a", "GET", "https://example.test/data/ref-11", Some(200));
        let second = api_call("b", "GET", "https://example.test/data/ref-12", Some(200));
        // A tab can load and then be skipped when another worker claims it.
        scan.fold_observed_details(&[first.clone(), second.clone()]);
        assert_eq!(scan.queue.len(), 3);
        for id in ["ref-11", "ref-12"] {
            let mut turn = turn_with(None, Instant::now());
            turn.url = Some(page(id));
            turn.actions = 1;
            turn.done = true;
            scan.pool.push(turn);
        }
        scan.reap_pool();
        for other in [
            first.clone(),
            api_call("c", "GET", "https://other.test/data/ref-12", Some(200)),
            api_call("d", "GET", "https://example.test/b/ref-12", Some(200)),
            CapturedRequest {
                status: Some(404),
                ..second.clone()
            },
            CapturedRequest {
                resource_type: "Document".into(),
                ..second.clone()
            },
        ] {
            scan.fold_observed_details(&[first.clone(), other]);
            assert!(scan.queue.iter().any(|job| job.url == page("ref-13")));
        }
        scan.fold_observed_details(&[first, second]);
        assert_eq!(scan.queue.len(), 2);
        assert!(scan.queue.iter().all(|job| job.url != page("ref-13")));
    }

    #[test]
    fn api_endpoints_are_one_per_method_path_and_query_names() {
        let site = scope_key("https://shop.example.test/a").unwrap();
        let store = [
            api_call(
                "r1",
                "GET",
                "https://shop.example.test/api/orders?id=1",
                Some(403),
            ),
            api_call(
                "r2",
                "get",
                "https://shop.example.test/api/orders?id=2",
                Some(200),
            ),
            api_call(
                "r3",
                "GET",
                "https://shop.example.test/api/orders",
                Some(200),
            ),
            api_call(
                "r4",
                "POST",
                "https://shop.example.test/api/orders",
                Some(201),
            ),
            api_call(
                "r5",
                "GET",
                "https://shop.example.test/api/orders?page=2",
                Some(200),
            ),
        ];
        // Three of one path are three endpoints; the successful capture stands for them.
        // The plain read comes last: it has nothing to put a value in.
        assert_eq!(
            api_endpoints(&store, &site, 30),
            [
                "GET https://shop.example.test/api/orders?id=2",
                "POST https://shop.example.test/api/orders",
                "GET https://shop.example.test/api/orders?page=2",
                "GET https://shop.example.test/api/orders",
            ]
        );
        assert_eq!(api_endpoints(&store, &site, 2).len(), 2);
    }

    // The lab scan of 2026-12-23: 19 of its 30 probe slots went to addresses a worker
    // had guessed, and `POST /search` waited behind them unprobed.
    #[test]
    fn an_address_that_only_answered_404_takes_no_probe_slot() {
        let site = scope_key("http://127.0.0.1:8099/").unwrap();
        let url = |path: &str| format!("http://127.0.0.1:8099{path}");
        let mut store: Vec<CapturedRequest> = (0..30)
            .map(|n| api_call("g", "GET", &url(&format!("/guess/{n}")), Some(404)))
            .collect();
        store.push(api_call("s", "POST", &url("/search"), Some(200)));
        // Every other answer says the address is there, and so may one with no answer.
        for (path, status) in [
            ("/admin", Some(401)),
            ("/admin/users", Some(403)),
            ("/api/login", Some(405)),
            ("/api/report", Some(500)),
            ("/api/slow", None),
        ] {
            store.push(api_call("r", "GET", &url(path), status));
        }
        // It answered once, so the 404 before it was about something else.
        store.push(api_call("t", "GET", &url("/api/item"), Some(404)));
        store.push(api_call("t", "GET", &url("/api/item"), Some(200)));
        assert_eq!(
            api_endpoints(&store, &site, 30),
            [
                "POST http://127.0.0.1:8099/search",
                "GET http://127.0.0.1:8099/admin",
                "GET http://127.0.0.1:8099/admin/users",
                "GET http://127.0.0.1:8099/api/login",
                "GET http://127.0.0.1:8099/api/report",
                "GET http://127.0.0.1:8099/api/slow",
                "GET http://127.0.0.1:8099/api/item",
            ]
        );
    }

    #[test]
    fn a_capture_that_is_not_a_404_stands_for_its_endpoint() {
        let site = scope_key("http://127.0.0.1:8099/").unwrap();
        let of = |id: &str, item: u32, status| {
            let url = format!("http://127.0.0.1:8099/api/item?id={item}");
            api_call(id, "GET", &url, status)
        };
        for status in [Some(401), Some(403), Some(500), None] {
            let store = [of("missing", 1, Some(404)), of("there", 2, status)];
            let endpoint = "GET http://127.0.0.1:8099/api/item?id=2";
            assert_eq!(api_endpoints(&store, &site, 30), [endpoint], "{status:?}");
            // The probes work from the capture of the same answer.
            let same_url = [of("missing", 2, Some(404)), of("there", 2, status)];
            let (probes, _) = probe_plan(endpoint, &same_url);
            assert!(!probes.is_empty());
            for probe in probes {
                assert_eq!(probe.args["requestId"], "there", "{status:?}");
            }
        }
        // One that succeeded still comes first.
        let store = [
            of("a", 1, Some(404)),
            of("b", 2, Some(403)),
            of("c", 3, Some(200)),
        ];
        let endpoint = "GET http://127.0.0.1:8099/api/item?id=3";
        assert_eq!(api_endpoints(&store, &site, 30), [endpoint]);
    }

    #[test]
    fn api_endpoints_leave_out_static_files_and_other_sites() {
        let site = scope_key("https://shop.example.test/a").unwrap();
        let mut image = api_call(
            "r1",
            "GET",
            "https://shop.example.test/img/7.jpg?v=7",
            Some(200),
        );
        (image.resource_type, image.is_call) = ("Image".to_owned(), false);
        let mut page = api_call("r2", "GET", "https://shop.example.test/cart", Some(200));
        (page.resource_type, page.is_call) = ("Document".to_owned(), false);
        let mut search = api_call(
            "r3",
            "GET",
            "https://shop.example.test/search?q=x",
            Some(200),
        );
        (search.resource_type, search.is_call) = ("Document".to_owned(), false);
        let other = api_call("r4", "GET", "https://other.test/api/x", Some(200));
        // A page load is probed only when it carries something to test.
        assert_eq!(
            api_endpoints(&[image, page, search, other], &site, 30),
            ["GET https://shop.example.test/search?q=x"]
        );
    }

    #[test]
    fn api_endpoints_treat_a_cache_buster_as_no_parameter() {
        let site = scope_key("https://shop.example.test/a").unwrap();
        let store = [
            api_call(
                "r1",
                "GET",
                "https://shop.example.test/api/poll?t=1796",
                Some(200),
            ),
            api_call(
                "r2",
                "GET",
                "https://shop.example.test/api/poll?t=1800",
                Some(200),
            ),
            api_call(
                "r3",
                "GET",
                "https://shop.example.test/api/items?page=2&v=9#top",
                Some(200),
            ),
        ];
        assert_eq!(
            api_endpoints(&store, &site, 30),
            [
                "GET https://shop.example.test/api/items?page=2#top",
                "GET https://shop.example.test/api/poll",
            ]
        );
    }

    #[test]
    fn machine_probes_cover_auth_and_each_parameter_once() {
        let get = probes_for(
            "GET http://a.test/api/items?sort=asc&q=x&cb=now",
            "GET",
            "http://a.test/api/items?sort=asc&q=x&cb=now",
            "r1",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        // A cache-busting name is no parameter.
        assert_eq!(
            get.iter().map(|probe| probe.tool).collect::<Vec<_>>(),
            [
                "noauth_probe",
                "payload_probe",
                "crlf_test",
                "ssti_probe",
                "sqli_probe",
                "nosqli_probe",
                "cmd_probe",
                "payload_probe",
                "crlf_test",
                "ssti_probe",
                "sqli_probe",
                "nosqli_probe",
                "cmd_probe",
            ]
        );
        assert_eq!(get[8].args, json!({ "requestId": "r1", "param": "q" }));
        assert_eq!((get[8].check, get[8].severity), ("crlf", "medium"));
        // A write with a JSON body: its keys are parameters.
        let post = probes_for(
            "POST http://a.test/api/login",
            "POST",
            "http://a.test/api/login",
            "r2",
            Some(r#"{"username":"a","password":"b"}"#),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert_eq!(
            post.iter().map(|probe| probe.check).collect::<Vec<_>>(),
            [
                "broken_auth",
                // an auth endpoint (login): the host-header probe runs too.
                "host_header",
                "xss",
                "crlf",
                "ssti",
                "sqli",
                "nosqli",
                "cmdi",
                "xss",
                "crlf",
                "ssti",
                "sqli",
                "nosqli",
                "cmdi",
            ]
        );
        // A form body and a path with an id.
        let form = probes_for(
            "PUT http://a.test/api/order/7",
            "PUT",
            "http://a.test/api/order/7",
            "r3",
            Some("note=hi&status=open"),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(form.iter().any(|probe| probe.tool == "idor_probe"));
        assert_eq!(form[3].args, json!({ "requestId": "r3", "param": "note" }));
    }

    #[test]
    fn body_parameters_come_from_a_json_object_or_a_form_and_nothing_else() {
        assert_eq!(
            body_params(r#"{"username":"a","password":"b"}"#),
            ["username", "password"]
        );
        assert_eq!(body_params("note=hi&status=open"), ["note", "status"]);
        // A field inside an object is named by its JSON pointer, and a list by its first
        // item: `{"filter":{"q":..}}` had one slot that replaced the whole filter.
        assert_eq!(
            body_params(r#"{"filter":{"q":"a","a/b":1},"tags":["x","y"],"page":2,"sort":{}}"#),
            ["/filter/q", "/filter/a~1b", "/tags/0", "page", "sort"]
        );
        // No value yet, a bracketed name and an encoded one are still fields.
        assert_eq!(
            body_params("token=&filter[name]=x&user%20name=y"),
            ["token", "filter[name]", "user%20name"]
        );
        // A list of 25 is one field, and the report says of none that it was left out.
        let items = CapturedRequest::from(&StoredRequest {
            method: "POST".to_owned(),
            url: "http://a.test/cart".to_owned(),
            request_post_data: Some(["item[]=1"; 25].join("&")),
            status: Some(200),
            ..StoredRequest::default()
        });
        assert_eq!(body_fields("POST http://a.test/cart", &[items]), 1);
        // A multipart part is no slot a probe can mark: six probes of a file
        // part either refused or appended their payload past the last boundary.
        assert!(body_params(
            "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nx\r\n--b--"
        )
        .is_empty());
        // Bodies that are not a form: six probes of an XML body each sent their
        // payloads into the declaration.
        assert!(body_params("<?xml version=\"1.0\"?><root><note>hello</note></root>").is_empty());
        assert!(body_params("[{\"a\":1}]").is_empty());
        assert!(body_params("hello world").is_empty());
    }

    #[test]
    fn cors_probe_attaches_only_when_the_response_carried_cors_headers() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);

        // The captured response returned an Access-Control-Allow-Origin header.
        let with_cors = probes_for(
            "GET http://a.test/api/me",
            "GET",
            "http://a.test/api/me",
            "r1",
            None,
            true,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(has("cors_probe", &with_cors));

        // The same endpoint with no CORS grant in the capture: no cors_probe, and
        // the needs_model_probe invariant holds because cors is a machine check.
        let no_cors = probes_for(
            "GET http://a.test/api/me",
            "GET",
            "http://a.test/api/me",
            "r2",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!has("cors_probe", &no_cors));
        assert!(!needs_model_probe("GET", "http://a.test/api/me"));
    }

    #[test]
    fn jwt_probe_attaches_only_when_a_token_is_present() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig";
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);

        // A Bearer header carries the JWT the URL and body cannot show.
        let bearer = probes_for(
            "GET http://a.test/api/orders?id=1",
            "GET",
            "http://a.test/api/orders?id=1",
            "r1",
            None,
            false,
            Some(&format!("Bearer {jwt}")),
            false,
            false,
            false,
            false,
            false,
        );
        assert!(has("jwt_probe", &bearer));
        // A token in the URL (an access_token query) is caught too.
        let in_url = probes_for(
            &format!("GET http://a.test/cb?access_token={jwt}"),
            "GET",
            &format!("http://a.test/cb?access_token={jwt}"),
            "r2",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(has("jwt_probe", &in_url));
        // A token in the body is caught.
        let in_body = probes_for(
            "POST http://a.test/api/session",
            "POST",
            "http://a.test/api/session",
            "r3",
            Some(&format!("{{\"token\":\"{jwt}\"}}")),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(has("jwt_probe", &in_body));

        // No token anywhere: no jwt_probe, and the invariant at the needs_model_probe
        // test holds because jwt is a machine check.
        let none = probes_for(
            "GET http://a.test/api/orders?id=1",
            "GET",
            "http://a.test/api/orders?id=1",
            "r4",
            None,
            false,
            Some("Basic dXNlcjpwYXNz"),
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!has("jwt_probe", &none));
        assert!(!needs_model_probe("GET", "http://a.test/api/orders?id=1"));
    }

    #[test]
    fn graphql_probe_attaches_only_to_graphql_endpoints() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);
        // A GraphQL endpoint: graphql_probe attaches.
        let gql = probes_for(
            "POST http://a.test/graphql",
            "POST",
            "http://a.test/graphql",
            "r1",
            Some(r#"{"query":"{ me { id } }"}"#),
            false,
            None,
            rever_tools_probe::is_graphql_endpoint(
                "http://a.test/graphql",
                Some(r#"{"query":"{ me { id } }"}"#),
            ),
            false,
            false,
            false,
            false,
        );
        assert!(has("graphql_probe", &gql));
        // A plain REST endpoint with the same shape: no graphql_probe, and the
        // needs_model_probe invariant holds because graphql is a machine check.
        let rest = probes_for(
            "POST http://a.test/api/login",
            "POST",
            "http://a.test/api/login",
            "r2",
            Some(r#"{"username":"a","password":"b"}"#),
            false,
            None,
            rever_tools_probe::is_graphql_endpoint(
                "http://a.test/api/login",
                Some(r#"{"username":"a","password":"b"}"#),
            ),
            false,
            false,
            false,
            false,
        );
        assert!(!has("graphql_probe", &rest));
        // graphql is not in checks_for and is a machine check, so a bare GraphQL
        // GET (only broken_auth applies) still needs no model probe.
        assert!(!needs_model_probe("GET", "http://a.test/graphql"));
    }

    #[test]
    fn oauth_probe_attaches_only_to_an_oauth_endpoint() {
        let authorize = "http://a.test/oauth/authorize?response_type=code&client_id=a&redirect_uri=http://app/cb";
        let probes = probes_for(
            authorize, "GET", authorize, "r1", None, false, None, false, false, false, false, false,
        );
        assert!(
            probes
                .iter()
                .any(|probe| probe.tool == "oauth_probe" && probe.check == "oauth"),
            "oauth_probe must attach to an /authorize request"
        );
        assert!(checks_for("GET", authorize).iter().any(|c| c.id == "oauth"));
        // A token exchange whose body carries the OAuth parameters also attaches.
        let token = "http://a.test/oauth/token";
        assert!(
            probes_for(
                token,
                "POST",
                token,
                "r2",
                Some("grant_type=authorization_code&client_id=a"),
                false,
                None,
                false,
                false,
                false,
                false,
                false,
            )
            .iter()
            .any(|probe| probe.tool == "oauth_probe")
        );
        // A plain endpoint does not, keeping the narrow-matcher invariants green.
        let plain = "http://a.test/api/items?q=1";
        assert!(
            probes_for(
                plain, "GET", plain, "r3", None, false, None, false, false, false, false, false
            )
            .iter()
            .all(|probe| probe.tool != "oauth_probe")
        );
        assert!(checks_for("GET", plain).iter().all(|c| c.id != "oauth"));
        // oauth is a machine check, so it never forces a model probe on its own.
        assert!(!needs_model_probe("GET", "http://a.test/api/orders?id=1"));
    }

    #[test]
    fn race_probe_attaches_only_to_single_use_state_changing_endpoints() {
        // A single-use state-changing action gets race_probe once, with the
        // "race" check at high severity.
        let redeem = probes_for(
            "POST http://a.test/api/coupon/redeem",
            "POST",
            "http://a.test/api/coupon/redeem",
            "r1",
            Some(r#"{"code":"SAVE10"}"#),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        let race: Vec<_> = redeem
            .iter()
            .filter(|probe| probe.tool == "race_probe")
            .collect();
        assert_eq!(race.len(), 1);
        assert_eq!((race[0].check, race[0].severity), ("race", "high"));
        assert_eq!(race[0].args, json!({ "requestId": "r1" }));
        // Body-only signal (generic path) still attaches in probes_for.
        let transfer = probes_for(
            "POST http://a.test/api/do",
            "POST",
            "http://a.test/api/do",
            "r2",
            Some(r#"{"action":"withdraw","amount":5}"#),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(transfer.iter().any(|probe| probe.tool == "race_probe"));
        // A plain POST and a GET on a sensitive path do NOT get race_probe.
        let login = probes_for(
            "POST http://a.test/api/login",
            "POST",
            "http://a.test/api/login",
            "r3",
            Some(r#"{"user":"a"}"#),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!login.iter().any(|probe| probe.tool == "race_probe"));
        let get = probes_for(
            "GET http://a.test/api/coupon/redeem?code=x",
            "GET",
            "http://a.test/api/coupon/redeem?code=x",
            "r4",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!get.iter().any(|probe| probe.tool == "race_probe"));
        // The checklist lists the race check for a sensitive path, and race is a
        // machine check, so it never forces a model probe on its own.
        assert!(checklist_for("POST", "http://a.test/api/wallet/transfer").contains("race"));
        assert!(MACHINE_CHECKS.contains(&"race"));
    }

    /// Its name in another spelling, or an address in it, says that a parameter leads on.
    #[test]
    fn a_parameter_that_carries_an_address_leads_on() {
        for (name, value) in [
            ("return_to", ""),
            ("redirectUrl", ""),
            ("goto", ""),
            ("after", "/home"),
            ("from", "https://a.test/x"),
        ] {
            assert!(checks::leads_on(name, value), "{name}={value}");
        }
        for (name, value) in [
            ("q", "x"),
            ("to", "Ann"),
            ("photo", "a.png"),
            ("url_id", "7"),
        ] {
            assert!(!checks::leads_on(name, value), "{name}={value}");
        }
    }

    #[test]
    fn open_redirect_probe_attaches_only_to_redirect_params() {
        // A redirect-like query parameter gets the probe; a plain one does not.
        let probes = probes_for(
            "GET http://a.test/login?next=/home&q=x",
            "GET",
            "http://a.test/login?next=/home&q=x",
            "r1",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        let open_redirect: Vec<&Value> = probes
            .iter()
            .filter(|probe| probe.tool == "open_redirect_probe")
            .map(|probe| &probe.args)
            .collect();
        assert_eq!(
            open_redirect,
            [&json!({ "requestId": "r1", "param": "next" })]
        );
        // A redirect-like field in a form body is covered too.
        let form = probes_for(
            "POST http://a.test/login",
            "POST",
            "http://a.test/login",
            "r2",
            Some("return=/a&user=bob"),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(form.iter().any(|probe| probe.tool == "open_redirect_probe"
            && probe.args == json!({ "requestId": "r2", "param": "return" })));
        // The items of a list have the name of their list.
        let list = probes_for(
            "POST http://a.test/login",
            "POST",
            "http://a.test/login",
            "r4",
            Some(r#"{"redirect":["/home"],"next":{"0":["/a"]},"ids":[1]}"#),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        let fields: Vec<&Value> = list
            .iter()
            .filter(|probe| probe.tool == "open_redirect_probe")
            .map(|probe| &probe.args["param"])
            .collect();
        assert_eq!(fields.len(), 2, "{fields:?}");
        assert!(fields.contains(&&json!("/redirect/0")), "{fields:?}");
        assert!(fields.contains(&&json!("/next/0/0")), "{fields:?}");
        // No redirect-like parameter: the probe is never attached.
        let none = probes_for(
            "GET http://a.test/items?q=1&id=2",
            "GET",
            "http://a.test/items?q=1&id=2",
            "r3",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(none.iter().all(|probe| probe.tool != "open_redirect_probe"));
    }

    #[test]
    fn open_redirect_is_a_machine_check_that_does_not_force_a_model_probe() {
        // The checklist lists it for a redirect parameter, with medium severity.
        let list = checklist_for("GET", "http://a.test/login?next=/home");
        assert!(list.contains("open_redirect"), "{list}");
        // It is machine-run: a redirect parameter that is not also a broader
        // url-like one (so no model-only ssrf) needs no model probe.
        assert!(MACHINE_CHECKS.contains(&"open_redirect"));
        assert!(!needs_model_probe("GET", "http://a.test/go?u=/home"));
    }

    #[test]
    fn ssrf_probe_attaches_only_to_url_bearing_params_with_url_values() {
        // A url-bearing query param whose value is a server-fetched URL gets it.
        let probes = probes_for(
            "GET http://a.test/f?url=http://169.254.169.254/&q=x",
            "GET",
            "http://a.test/f?url=http://169.254.169.254/&q=x",
            "r1",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        let ssrf: Vec<&Value> = probes
            .iter()
            .filter(|probe| probe.tool == "ssrf_probe")
            .map(|probe| &probe.args)
            .collect();
        assert_eq!(ssrf, [&json!({ "requestId": "r1", "param": "url" })]);

        // A url-bearing name with a relative value (open-redirect territory, not a
        // server-fetched URL) is NOT attached.
        let relative = probes_for(
            "GET http://a.test/f?dest=/home",
            "GET",
            "http://a.test/f?dest=/home",
            "r2",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(relative.iter().all(|probe| probe.tool != "ssrf_probe"));

        // A url-bearing field in a form body with a URL value is covered too.
        let form = probes_for(
            "POST http://a.test/f",
            "POST",
            "http://a.test/f",
            "r3",
            Some("webhook=https://10.0.0.1/hook&name=bob"),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(form.iter().any(|probe| probe.tool == "ssrf_probe"
            && probe.args == json!({ "requestId": "r3", "param": "webhook" })));

        // A plain endpoint with no url-bearing param: never attached.
        let none = probes_for(
            "GET http://a.test/items?q=1&id=2",
            "GET",
            "http://a.test/items?q=1&id=2",
            "r4",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(none.iter().all(|probe| probe.tool != "ssrf_probe"));
    }

    #[test]
    fn ssrf_is_a_machine_check_listed_for_a_url_bearing_param() {
        let list = checklist_for("GET", "http://a.test/f?url=http://x/");
        assert!(list.contains("ssrf"), "{list}");
        assert!(MACHINE_CHECKS.contains(&"ssrf"));
        // Machine-run: a url-bearing param alone no longer forces a model probe.
        assert!(!needs_model_probe("GET", "http://a.test/f?url=http://x/"));
    }

    #[test]
    fn host_header_attaches_only_to_auth_reset_endpoints() {
        // Attaches to login / reset / forgot / password / account / verify paths.
        for url in [
            "http://a.test/api/login",
            "http://a.test/auth/password/reset",
            "http://a.test/forgot-password",
            "http://a.test/account/verify?token=1",
        ] {
            assert!(is_auth_endpoint(url), "{url}");
            assert!(
                checks_for("POST", url)
                    .iter()
                    .any(|c| c.id == "host_header"),
                "{url}"
            );
            assert!(
                probes_for(
                    &format!("POST {url}"),
                    "POST",
                    url,
                    "r1",
                    None,
                    false,
                    None,
                    false,
                    false,
                    false,
                    false,
                    false
                )
                .iter()
                .any(|p| p.tool == "host_header_probe"),
                "{url}"
            );
        }
        // Not on an unrelated endpoint.
        let url = "http://a.test/api/orders?id=1";
        assert!(!is_auth_endpoint(url));
        assert!(!checks_for("GET", url).iter().any(|c| c.id == "host_header"));
        assert!(
            !probes_for(
                &format!("GET {url}"),
                "GET",
                url,
                "r1",
                None,
                false,
                None,
                false,
                false,
                false,
                false,
                false
            )
            .iter()
            .any(|p| p.tool == "host_header_probe")
        );
        // host_header is a machine check, so attaching it does not force a model
        // probe: an auth GET with no judged check stays machine-only.
        assert!(MACHINE_CHECKS.contains(&"host_header"));
        assert!(!needs_model_probe(
            "GET",
            "http://a.test/account/verify?id=1"
        ));
    }

    #[test]
    fn csrf_probe_attaches_only_to_cookie_bearing_state_changing_form_requests() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);

        // A state-changing form POST that carries cookies: csrf_probe attaches.
        let form = probes_for(
            "POST http://a.test/account/update",
            "POST",
            "http://a.test/account/update",
            "r1",
            Some("name=bob&email=b@x.test"),
            false,
            None,
            false,
            true,
            false,
            false,
            false,
        );
        assert!(has("csrf_probe", &form));

        // The same request with no CSRF signal (cookie-less, or a JSON API):
        // csrf_probe does not attach, and the needs_model_probe invariant holds
        // because csrf is a machine check.
        let plain = probes_for(
            "POST http://a.test/account/update",
            "POST",
            "http://a.test/account/update",
            "r2",
            Some("name=bob"),
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!has("csrf_probe", &plain));

        // csrf is a machine check, so attaching it never forces a model probe.
        assert!(MACHINE_CHECKS.contains(&"csrf"));
    }

    #[test]
    fn csrf_candidate_matcher_excludes_reads_cookieless_and_json_apis() {
        // The classic shape: a cookie-bearing form POST.
        assert!(rever_tools_probe::is_csrf_candidate(
            "POST",
            Some("application/x-www-form-urlencoded"),
            true
        ));
        // A JSON API is CSRF-resistant (custom content type → preflight).
        assert!(!rever_tools_probe::is_csrf_candidate(
            "POST",
            Some("application/json"),
            true
        ));
        // No cookie: nothing to ride.
        assert!(!rever_tools_probe::is_csrf_candidate(
            "POST",
            Some("application/x-www-form-urlencoded"),
            false
        ));
        // A read is never a candidate.
        assert!(!rever_tools_probe::is_csrf_candidate(
            "GET",
            Some("application/x-www-form-urlencoded"),
            true
        ));
    }

    #[test]
    fn file_upload_attaches_only_to_multipart_uploads_with_a_file_part() {
        let url = "http://a.test/api/avatar";
        let boundary = "----b";
        let upload = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nbytes\r\n--{boundary}--\r\n"
        );
        // A multipart POST that carries a file part attaches the probe.
        assert!(
            probes_for(
                &format!("POST {url}"),
                "POST",
                url,
                "r1",
                Some(&upload),
                false,
                None,
                false,
                false,
                false,
                false,
                false
            )
            .iter()
            .any(|p| p.tool == "file_upload_probe")
        );
        // A urlencoded form POST (no multipart, no file part) does not attach.
        assert!(
            !probes_for(
                &format!("POST {url}"),
                "POST",
                url,
                "r2",
                Some("name=a&avatar=b"),
                false,
                None,
                false,
                false,
                false,
                false,
                false
            )
            .iter()
            .any(|p| p.tool == "file_upload_probe")
        );
        // A GET with no body never attaches.
        assert!(
            !probes_for(
                &format!("GET {url}"),
                "GET",
                url,
                "r3",
                None,
                false,
                None,
                false,
                false,
                false,
                false,
                false
            )
            .iter()
            .any(|p| p.tool == "file_upload_probe")
        );
        // file_upload is a machine check and is not in checks_for (which has no
        // body), so attaching it does not change needs_model_probe.
        assert!(MACHINE_CHECKS.contains(&"file_upload"));
        assert!(!needs_model_probe("GET", "http://a.test/api/orders?id=1"));
    }

    #[test]
    fn cache_poison_attaches_only_to_cacheable_get_endpoints() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);

        // A cacheable GET (cache_relevant from the captured response): attaches.
        let cacheable = probes_for(
            "GET http://a.test/api/item",
            "GET",
            "http://a.test/api/item",
            "r1",
            None,
            false,
            None,
            false,
            false,
            true,
            false,
            false,
        );
        assert!(has("cache_poison_probe", &cacheable));

        // The same GET with no cache signal: no cache_poison_probe.
        let plain = probes_for(
            "GET http://a.test/api/item",
            "GET",
            "http://a.test/api/item",
            "r2",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!has("cache_poison_probe", &plain));

        // A non-GET method never attaches, even when the capture looked cacheable.
        let post = probes_for(
            "POST http://a.test/api/item",
            "POST",
            "http://a.test/api/item",
            "r3",
            None,
            false,
            None,
            false,
            false,
            true,
            false,
            false,
        );
        assert!(!has("cache_poison_probe", &post));

        // cache_poison is a machine check and is not in checks_for, so attaching it
        // never forces a model probe: the needs_model_probe invariant holds.
        assert!(MACHINE_CHECKS.contains(&"cache_poison"));
        assert!(!needs_model_probe("GET", "http://a.test/api/item"));
    }

    #[test]
    fn xxe_probe_attaches_only_to_xml_accepting_endpoints() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);

        // An XML Content-Type marks the endpoint as XML-accepting.
        let ct = rever_tools_probe::is_xml_endpoint(Some("application/xml"), Some("<a/>"));
        let xml = probes_for(
            "POST http://a.test/api/import",
            "POST",
            "http://a.test/api/import",
            "r1",
            Some("<a/>"),
            false,
            None,
            false,
            false,
            false,
            ct,
            false,
        );
        assert!(has("xxe_probe", &xml));

        // A SOAP body with no Content-Type is caught by the body heuristic.
        let body = "<soap:Envelope xmlns:soap=\"...\"><soap:Body/></soap:Envelope>";
        let soap_relevant = rever_tools_probe::is_xml_endpoint(None, Some(body));
        let soap = probes_for(
            "POST http://a.test/api/soap",
            "POST",
            "http://a.test/api/soap",
            "r2",
            Some(body),
            false,
            None,
            false,
            false,
            false,
            soap_relevant,
            false,
        );
        assert!(has("xxe_probe", &soap));

        // A JSON endpoint of the same shape does not attach, and the
        // needs_model_probe invariant holds because xxe is a machine check.
        let json_body = r#"{"name":"a"}"#;
        let json_relevant =
            rever_tools_probe::is_xml_endpoint(Some("application/json"), Some(json_body));
        let not_xml = probes_for(
            "POST http://a.test/api/import",
            "POST",
            "http://a.test/api/import",
            "r3",
            Some(json_body),
            false,
            None,
            false,
            false,
            false,
            json_relevant,
            false,
        );
        assert!(!has("xxe_probe", &not_xml));
        // xxe is machine-run and, like cors / jwt / graphql, body-and-header
        // dependent: it lives only in probes_for, never in the checklist, so it
        // can never force a model probe on its own.
        assert!(MACHINE_CHECKS.contains(&"xxe"));
        assert!(
            !checks_for("POST", "http://a.test/api/import")
                .iter()
                .any(|c| c.id == "xxe")
        );
    }

    #[test]
    fn websocket_attaches_only_to_ws_handshakes_and_is_the_only_probe() {
        let ws = "wss://a.test/socket";
        // A WebSocket handshake gets websocket_probe, and only that.
        let probes = probes_for(
            &format!("GET {ws}"),
            "GET",
            ws,
            "r1",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert_eq!(probes.len(), 1, "only websocket_probe on a WS handshake");
        assert_eq!(probes[0].tool, "websocket_probe");
        assert!(checks_for("GET", ws).iter().any(|c| c.id == "websocket"));
        // Not on a plain HTTP endpoint, which never gets a websocket check.
        let http = "https://a.test/socket";
        assert!(
            !probes_for(
                &format!("GET {http}"),
                "GET",
                http,
                "r1",
                None,
                false,
                None,
                false,
                false,
                false,
                false,
                false
            )
            .iter()
            .any(|p| p.tool == "websocket_probe")
        );
        assert!(!checks_for("GET", http).iter().any(|c| c.id == "websocket"));
        // websocket is a machine check, so a WS handshake needs no model probe.
        assert!(MACHINE_CHECKS.contains(&"websocket"));
        assert!(!needs_model_probe("GET", ws));
    }

    #[test]
    fn api_endpoints_include_a_websocket_handshake() {
        let site = scope_key("https://shop.example.test/a").unwrap();
        let mut ws = api_call("r1", "GET", "wss://shop.example.test/socket", Some(101));
        ws.resource_type = "WebSocket".to_owned();
        assert_eq!(
            api_endpoints(&[ws], &site, 30),
            ["GET wss://shop.example.test/socket"]
        );
    }

    #[test]
    fn ws_candidates_extracts_dedupes_and_respects_the_loopback_fence() {
        let target = "http://127.0.0.1:8099/app";
        let html = r#"<script>var s=new WebSocket("ws://127.0.0.1:8099/ws");
            connect("wss://127.0.0.1:8099/live");</script>
            <a href="ws://evil.example.com/ws">x</a>"#;
        // One captured ws handshake, plus a duplicate of the default, plus noise.
        let captured = ["http://127.0.0.1:8099/api", "ws://127.0.0.1:8099/ws"];
        let got = ws_candidates(target, html, &captured, 8);
        // Default first, then the page's own, the external host dropped, no dupes.
        assert_eq!(
            got,
            [
                "ws://127.0.0.1:8099/ws".to_owned(),
                "wss://127.0.0.1:8099/live".to_owned(),
            ]
        );
    }

    #[test]
    fn ws_candidates_is_empty_for_a_non_loopback_target() {
        // Even with a loopback ws:// in the page, an external target opens nothing.
        let html = r#"new WebSocket("ws://127.0.0.1:8099/ws")"#;
        assert!(ws_candidates("https://example.com/", html, &[], 8).is_empty());
    }

    #[test]
    fn ws_candidates_respects_the_cap() {
        let html = r#"a ws://localhost/one b ws://localhost/two c ws://localhost/three"#;
        // Cap counts the same-origin default too.
        assert_eq!(ws_candidates("http://localhost/", html, &[], 2).len(), 2);
    }

    #[test]
    fn http_smuggling_attaches_only_behind_a_proxy_chain() {
        let has = |tool: &str, probes: &[Probe]| probes.iter().any(|p| p.tool == tool);
        // A proxy-fronted endpoint (offline signals present) gets the probe once,
        // with the "http_smuggling" check at critical severity.
        let fronted = probes_for(
            "GET http://a.test/api/items",
            "GET",
            "http://a.test/api/items",
            "r1",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            true,
        );
        let smuggling: Vec<_> = fronted
            .iter()
            .filter(|probe| probe.tool == "http_smuggling_probe")
            .collect();
        assert_eq!(smuggling.len(), 1);
        assert_eq!(
            (smuggling[0].check, smuggling[0].severity),
            ("http_smuggling", "critical")
        );
        // The same endpoint with no proxy signal in the capture: no probe, and
        // the needs_model_probe invariant holds because http_smuggling is a
        // machine check that is not in checks_for.
        let plain = probes_for(
            "GET http://a.test/api/items",
            "GET",
            "http://a.test/api/items",
            "r2",
            None,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!has("http_smuggling_probe", &plain));
        assert!(MACHINE_CHECKS.contains(&"http_smuggling"));
        assert!(!needs_model_probe("GET", "http://a.test/api/items"));
    }

    #[test]
    fn a_probe_result_fires_only_on_a_true_in_its_json() {
        assert_eq!(
            probe_fired(r#"{"sqli": true, "contexts": ["error"]}"#),
            Some(true)
        );
        assert_eq!(
            probe_fired(r#"{"sqli": false, "contexts": []}"#),
            Some(false)
        );
        assert_eq!(
            probe_fired(r#"{"brokenAuth": true, "note": "x"}"#),
            Some(true)
        );
        assert_eq!(probe_fired("revb: no owner credential available"), None);
    }

    #[test]
    fn a_race_burst_that_ran_is_not_a_firing_unless_a_race_was_found() {
        // race_probe reports `fired: true` for "the burst was sent" next to its
        // own `vulnerable` verdict. A run that found no race must not persist as
        // a firing.
        let no_race = r#"{"vulnerable": false, "fired": true, "successes": 1, "rejects": 14}"#;
        assert_eq!(probe_fired(no_race), Some(false));
        let race = r#"{"vulnerable": true, "fired": true, "successes": 2, "rejects": 13}"#;
        assert_eq!(probe_fired(race), Some(true));
    }

    /// The page the scan starts on was open before it, in a tab that is not the scan's.
    /// Its calls are what the checks run on, so they are in the map of the report.
    #[test]
    fn the_calls_the_checks_run_on_are_in_the_map_of_the_scan() {
        // A page and a part of a page, which are no calls.
        let of = |kind: &str, call: CapturedRequest| CapturedRequest {
            resource_type: kind.to_owned(),
            is_call: false,
            ..call
        };
        let captured = [
            of(
                "Document",
                api_call("8", "GET", "http://localhost:8099/search?q=x", Some(200)),
            ),
            // The scan tests no address that only answered 404.
            api_call("7", "GET", "http://localhost:8099/api/gone", Some(404)),
            // Another project of the owner, and a picture.
            api_call("5", "GET", "http://localhost:3000/api/private", Some(200)),
            of(
                "Image",
                api_call("4", "GET", "http://localhost:8099/a?w=1", Some(200)),
            ),
            api_call("3", "POST", "http://localhost:8099/api/pay", Some(201)),
            api_call("2", "GET", "http://localhost:8099/api/orders/8", Some(403)),
            api_call("1", "GET", "http://localhost:8099/api/orders/7", Some(200)),
        ];
        for intensity in ["readonly", "full"] {
            let mut scan = ScanRun::new("http://localhost:8099/", 1, intensity);
            let mut spawn = |_: &str| Err("no session in a test".to_owned());
            scan.enter_workers(&mut spawn, &captured, &mut Vec::new());
            // A scan that tests nothing has only what its own pages call.
            assert!(scan.capture.lock().unwrap().map.sorted().is_empty());
            scan.enter_probes(&mut spawn, &captured, &mut Vec::new());
            scan.refresh_site_endpoints(false);
            assert_eq!(scan.site_endpoints(), 3, "{intensity}");
            let map = scan.capture.lock().unwrap().map.sorted();
            let rows: Vec<_> = map
                .iter()
                .map(|ep| {
                    (
                        ep.method.as_str(),
                        ep.path.as_str(),
                        ep.count,
                        &ep.statuses[..],
                    )
                })
                .collect();
            let expected: [(&str, &str, usize, &[u16]); 3] = [
                ("GET", "/api/orders/:id", 2, &[200, 403]),
                ("POST", "/api/pay", 1, &[201]),
                ("GET", "/search", 1, &[200]),
            ];
            assert_eq!(rows, expected, "{intensity}");
        }
    }

    #[test]
    fn an_endpoint_where_a_probe_fired_gets_a_model_probe_and_the_others_none() {
        let mut scan = ScanRun::new("http://a.test/", 4, "full");
        let plan = |endpoint: &str, indices: Vec<usize>| ProbePlan {
            endpoint: endpoint.to_owned(),
            indices,
            judged: false,
        };
        scan.probe_plan = vec![
            plan("GET http://a.test/a", vec![0, 1]),
            plan("GET http://a.test/b", vec![2, 3]),
            // What the machine has proven itself leaves a session nothing to do.
            plan("GET http://a.test/c", vec![4]),
        ];
        let outcomes = vec![
            Ok(r#"{"brokenAuth": false}"#.to_owned()),
            Ok(r#"{"bola": true}"#.to_owned()),
            Err("revb: no owner credential".to_owned()),
            Ok(r#"{"brokenAuth": false, "note": "enforced"}"#.to_owned()),
            Ok(r#"{"sqli": true}"#.to_owned()),
        ];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(outcomes);
        assert_eq!(queued(&scan), [("GET http://a.test/a".to_owned(), 0)]);
        assert!(scan.probe_notes["GET http://a.test/a"].contains(r#"{"bola": true}"#));
        assert_eq!(scan.phase, Phase::ProbeWorkers);
        // Outcomes that come late, after the scan moved on, change nothing.
        scan.phase = Phase::Done;
        let before = queued(&scan);
        scan.set_probe_outcomes(vec![Ok(r#"{"brokenAuth": true}"#.to_owned())]);
        assert_eq!(queued(&scan), before);
    }

    #[test]
    fn the_scan_log_says_why_each_check_failed() {
        let dir = Scratch::new("failed-checks");
        let mut scan = ScanRun::new("http://a.test/", 4, "full");
        scan.open_run_log(dir.path(), "ClaudeCode test-model");
        scan.probe_plan = vec![ProbePlan {
            endpoint: "GET http://a.test/a".to_owned(),
            indices: vec![0, 1, 2, 3],
            judged: false,
        }];
        scan.probe_checks = vec!["noauth", "sqli", "bola", "bola"];
        let no_session = || Err("no alternate-tenant session".to_owned());
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![
            Ok(r#"{"brokenAuth": false}"#.to_owned()),
            Err("the page is closed".to_owned()),
            no_session(),
            no_session(),
        ]);
        let path = scan.close_run_log(0, 0).expect("the scan had a log");
        let log = std::fs::read_to_string(path).unwrap();
        let probes: Value = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .find(|line: &Value| line["event"] == "probes")
            .expect("the checks are in the log");
        assert_eq!(probes["failed"], 3);
        assert_eq!(
            probes["why"],
            "sqli: the page is closed | bola (2 times): no alternate-tenant session"
        );
        assert_eq!(scan.missed, 3);
    }

    /// A jwt_probe result with one candidate row of `tag` for a token of `kind`.
    fn token_result(kind: &str, tag: &str) -> Result<String, String> {
        Ok(json!({
            "vulnerable": false,
            "issues": [tag],
            "findings": [{ "tag": tag, "severity": "medium", "status": "candidate", "title": tag, "kind": kind }],
        })
        .to_string())
    }

    #[test]
    fn a_kind_of_token_gets_one_session_whatever_addresses_carry_it() {
        let mut scan = ScanRun::new("http://a.test/", 4, "full");
        let endpoints = [
            "GET http://a.test/me",
            "GET http://a.test/orders",
            "GET http://a.test/admin",
        ];
        let plan = || -> Vec<ProbePlan> {
            let rows = endpoints.iter().enumerate();
            rows.map(|(at, endpoint)| ProbePlan {
                endpoint: (*endpoint).to_owned(),
                indices: vec![at],
                judged: false,
            })
            .collect()
        };
        scan.probe_plan = plan();
        scan.probe_checks = vec!["jwt"; 3];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![
            token_result("user", "jwt_exp_missing"),
            token_result("user", "jwt_exp_missing"),
            token_result("staff", "jwt_sensitive_claims"),
        ]);
        assert_eq!(
            queued(&scan),
            [(endpoints[0].to_owned(), 0), (endpoints[2].to_owned(), 0)]
        );
        // The store keeps one finding per kind, so it is given every address.
        let kinds: Vec<_> = scan
            .pending_machine_findings
            .iter()
            .map(|finding| finding.token_kind.as_deref())
            .collect();
        assert_eq!(kinds, [Some("user"), Some("user"), Some("staff")]);
        assert!(
            scan.pending_machine_findings[2]
                .tags
                .contains(&"jwt_sensitive_claims".to_owned())
        );

        // A later round of probes starts no second session for a token it knows.
        scan.queue.clear();
        scan.probe_plan = plan();
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![token_result("user", "jwt_kid_injection"); 3]);
        assert!(queued(&scan).is_empty());
        assert_eq!(scan.pending_machine_findings.len(), 6);
        assert!(scan.pending_machine_findings.iter().all(|f| !f.confirmed));

        // A recovered secret is proven: its record leads what a page worker guessed.
        scan.queue.clear();
        scan.probe_plan = plan();
        scan.phase = Phase::Probing;
        let secret = json!({
            "vulnerable": true,
            "findings": [{ "tag": "jwt_weak_secret", "severity": "critical", "status": "validated", "title": "secret recovered", "kind": "user" }],
        });
        scan.set_probe_outcomes(vec![Ok(secret.to_string())]);
        assert!(scan.pending_machine_findings[6].confirmed);
    }

    #[test]
    fn a_token_that_shows_no_weakness_is_no_finding_and_starts_no_session() {
        let mut scan = ScanRun::new("http://a.test/", 4, "full");
        scan.probe_plan = vec![ProbePlan {
            endpoint: "GET http://a.test/me".to_owned(),
            indices: vec![0],
            judged: false,
        }];
        scan.probe_checks = vec!["jwt"];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![Ok(
            r#"{"vulnerable": false, "issues": [], "findings": []}"#.to_owned(),
        )]);
        assert!(queued(&scan).is_empty() && scan.pending_machine_findings.is_empty());
    }

    #[test]
    fn two_kinds_of_token_in_one_result_are_two_findings_with_their_own_rank() {
        let result = json!({
            "vulnerable": true,
            "findings": [
                { "tag": "jwt_weak_secret", "severity": "critical", "status": "validated", "title": "secret recovered", "kind": "user" },
                { "tag": "jwt_exp_missing", "severity": "medium", "status": "candidate", "title": "no exp", "kind": "staff" },
                { "tag": "jwt_exp_missing", "severity": "medium", "status": "candidate", "title": "no exp", "kind": "user" }
            ]
        });
        let parts = by_token_kind(&result.to_string());
        let [(user, user_tags, proven), (staff, _, hint)] = parts.as_slice() else {
            panic!("{parts:?}");
        };
        assert_eq!((user.as_str(), staff.as_str()), ("user", "staff"));
        assert_eq!(user_tags, &["jwt_weak_secret", "jwt_exp_missing"]);
        assert_eq!(probe_fired(proven), Some(true));
        assert_eq!(probe_fired(hint), Some(false));
        assert!(probe_candidate(hint));
        // The record keeps the start of the evidence, and the issues are named there.
        let record = machine_finding("jwt", "GET", "http://a.test/me", None, proven, true, false);
        assert!(record.body.contains("secret recovered") && record.body.contains("no exp"));
    }

    #[test]
    fn a_follow_up_session_proves_a_result_or_records_nothing() {
        let mut scan = ScanRun::new("http://a.test/", 4, "full");
        let endpoint = "GET http://a.test/a?q=1";
        scan.probe_plan = vec![ProbePlan {
            endpoint: endpoint.to_owned(),
            indices: vec![0],
            judged: false,
        }];
        scan.probe_checks = vec!["idor"];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![Ok(r#"{"bola": true}"#.to_owned())]);
        let note = &scan.probe_notes[endpoint];
        assert!(note.contains("앱이 따로 기록한다") && note.contains("증명하지 못하면"));
        assert!(!note.contains("바로 finding_add"), "{note}");
        // What the machine found is recorded without the session.
        assert_eq!(scan.pending_machine_findings.len(), 1);
        // A guess is not recorded by a session that runs the probes itself either.
        assert!(!PROBE_PROMPT.contains("미확인 명시"));
    }

    /// A session tried it and says that the site refused it. Its word drops nothing: the sign
    /// is recorded with that note, and no session looks again. What it tried in another parameter,
    /// or named by a word that says less, is looked at.
    #[test]
    fn a_sign_that_a_session_saw_refused_is_recorded_with_that_note() {
        for (tried, field, check, param, held) in [
            ("idor", "id", "idor", None, Held::Here),
            ("access control", "id", "idor", None, Held::Near),
            ("sqli", "id", "idor", None, Held::No),
            ("sql injection", "sort", "sqli", Some("sort"), Held::Here),
            ("sqli", "q", "sqli", Some("sort"), Held::Near),
            ("sqli", "user.to", "sqli", Some("/user/to"), Held::Here),
        ] {
            let mut scan = ScanRun::new("http://a.test/", 4, "full");
            let call = format!(r#""call":"GET /a","fields":["{field}"],"held":["{tried}"]"#);
            scan.note_tried(1, &[], &format!("TRIED [{{{call}}}]"));
            scan.probe_plan = vec![ProbePlan {
                endpoint: "GET http://a.test/a?q=1".to_owned(),
                indices: vec![0],
                judged: false,
            }];
            scan.probe_checks = vec![check];
            scan.probe_params = vec![param.map(str::to_owned)];
            scan.phase = Phase::Probing;
            scan.set_probe_outcomes(vec![Ok(r#"{"bola": true}"#.to_owned())]);
            let [finding] = scan.pending_machine_findings.as_slice() else {
                panic!("{:?}", scan.pending_machine_findings);
            };
            let said = (finding.disputed.is_some(), finding.body.contains(HELD_NEAR));
            let expected = (held == Held::Here, held == Held::Near);
            assert_eq!(said, expected, "{tried} {field}");
            assert!(!finding.confirmed);
            assert_eq!(
                queued(&scan).is_empty(),
                held == Held::Here,
                "{tried} {field}"
            );
        }
    }

    #[test]
    fn a_fired_endpoint_keeps_its_model_session_when_the_judged_ones_fill_the_cap() {
        let mut scan = ScanRun::new("http://a.test/", 4, "full");
        scan.probe_plan = (0..=PROBE_CAP)
            .map(|at| ProbePlan {
                endpoint: format!("GET http://a.test/{at}"),
                indices: vec![at],
                judged: true,
            })
            .collect();
        let mut outcomes = vec![Ok(r#"{"sqli": false}"#.to_owned()); PROBE_CAP];
        outcomes.push(Ok(r#"{"sqli": true}"#.to_owned()));
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(outcomes);
        let queue = queued(&scan);
        assert_eq!(queue.len(), PROBE_CAP);
        assert_eq!(queue[0].0, format!("GET http://a.test/{PROBE_CAP}"));
        assert_eq!(
            scan.notes(Lang::En),
            ["Endpoints only the machine probed: 1. A model checks at most 30."]
        );
    }

    #[test]
    fn an_endpoint_with_a_judged_check_gets_a_model_probe_even_when_nothing_fired() {
        assert!(!needs_model_probe("GET", "http://a.test/api/orders?id=1"));
        // A file path and a stored write (any request with a body) are judged. A
        // URL-bearing param is no longer judged: ssrf_probe is a machine check now.
        assert!(needs_model_probe("POST", "http://a.test/api/login"));
        assert!(needs_model_probe(
            "GET",
            "http://a.test/download?file=manual.pdf"
        ));
        assert!(!needs_model_probe(
            "GET",
            "http://a.test/fetch?url=http://x.test"
        ));
        assert!(needs_model_probe("POST", "http://a.test/form?a=1&b=2"));

        let mut scan = ScanRun::new("http://a.test/", 4, "full");
        scan.probe_plan = vec![ProbePlan {
            endpoint: "GET http://a.test/download?file=manual.pdf".to_owned(),
            indices: vec![0, 1],
            judged: true,
        }];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![
            Ok(r#"{"brokenAuth": false}"#.to_owned()),
            Err("no tool named lfi_probe".to_owned()),
        ]);
        assert_eq!(
            queued(&scan),
            [("GET http://a.test/download?file=manual.pdf".to_owned(), 0)]
        );
        assert!(
            scan.probe_notes.is_empty(),
            "nothing fired, so there is nothing to tell"
        );
        assert_eq!(
            scan.probe_fired["GET http://a.test/download?file=manual.pdf"],
            Vec::<&str>::new()
        );
    }

    #[test]
    fn a_probe_candidate_row_is_recorded_as_a_candidate_finding() {
        // csrf_probe offline: no token on a cookie-bearing form POST but the
        // cross-site replay did not confirm. `vulnerable` is false and the row
        // is a candidate the probe says to record. csrf is a machine check so no
        // model would ever be asked for it: the scan has to record it itself.
        let result = r#"{
  "vulnerable": false,
  "verdict": "candidate",
  "findings": [
    {"tag": "csrf", "severity": "low", "status": "candidate", "title": "CSRF: state-changing POST with session cookies and no anti-CSRF token"}
  ],
  "findingsCount": 1
}"#;
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        let endpoint = "POST http://127.0.0.1:8099/account/update";
        scan.probe_plan = vec![ProbePlan {
            endpoint: endpoint.to_owned(),
            indices: vec![0],
            judged: false,
        }];
        scan.probe_checks = vec!["csrf"];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![Ok(result.to_owned())]);
        let [finding] = scan.pending_machine_findings.as_slice() else {
            panic!("{:?}", scan.pending_machine_findings);
        };
        assert_eq!(
            finding.title,
            "Machine probe candidate: csrf (POST /account/update)"
        );
        assert_eq!(finding.severity, "low");
        assert_eq!(finding.check, "csrf");
        // The endpoint still goes to a model probe and is told what the probe found.
        assert_eq!(queued(&scan), [(endpoint.to_owned(), 0)]);
        assert_eq!(scan.probe_fired[endpoint], ["csrf"]);
    }

    #[test]
    fn two_weak_parameters_of_one_address_are_two_findings_in_both_reports() {
        use rever_tools_api::tool::{NoBrowser, ToolContext};
        use rever_tools_redteam::findings::{
            export_findings, list_findings, persist_machine_findings,
        };
        let target = "http://127.0.0.1:8099/";
        let captured = [CapturedRequest::from(&StoredRequest {
            url: format!("{target}search?term=1&sort=2"),
            method: "GET".to_owned(),
            status: Some(200),
            resource_type: "XHR".to_owned(),
            ..StoredRequest::default()
        })];
        let mut scan = ScanRun::new(target, 4, "full");
        scan.aggressive = true;
        scan.phase = Phase::Workers;
        let (_, mut spawn) = asking();
        let actions = scan.pump(&mut spawn, &captured);
        let [ScanAction::RunProbes(probes)] = &actions[..] else {
            panic!("{actions:?}");
        };
        let outcome = |probe: &Probe| match probe.check {
            "sqli" => Ok(r#"{"sqli": true}"#.to_owned()),
            _ => Ok("{}".to_owned()),
        };
        scan.set_probe_outcomes(probes.iter().map(outcome).collect());

        let dir = Scratch::new("two-params");
        let ctx = ToolContext::new(
            Arc::default(),
            Arc::new(NoBrowser),
            dir.path().to_path_buf(),
        );
        let found = std::mem::take(&mut scan.pending_machine_findings);
        assert_eq!(persist_machine_findings(&ctx, found), 2);
        let markdown = export_findings(&ctx, Some(target), None, false).unwrap();
        let html = rever_scan_report::render(&rever_scan_report::ReportInput {
            findings: list_findings(&ctx),
            findings_markdown: markdown.clone(),
            ..Default::default()
        });
        for (report, fix) in [(markdown, "**Fix:** "), (html, "<strong>Fix:</strong> ")] {
            for param in ["term", "sort"] {
                let title = format!("Machine probe confirmed: sqli in {param} (GET /search)");
                assert_eq!(report.matches(&title).count(), 1, "{title}: {report}");
            }
            assert_eq!(report.matches(fix).count(), 2, "{report}");
        }
    }

    #[test]
    fn a_candidate_finding_is_handed_to_the_store_like_a_firing() {
        // cache_poison_probe: a cacheable response reflected the attacker marker
        // and the clean request did not serve it. The row is a candidate.
        let result = r#"{"vulnerable": false, "findingsCount": 1, "findings": [{"header": "X-Forwarded-Host", "severity": "medium", "status": "candidate", "note": "reflected"}]}"#;
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        scan.probe_plan = vec![ProbePlan {
            endpoint: "GET http://127.0.0.1:8099/page".to_owned(),
            indices: vec![0],
            judged: false,
        }];
        scan.probe_checks = vec!["cache_poison"];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![Ok(result.to_owned())]);
        let (_, mut spawn) = asking();
        let actions = scan.pump(&mut spawn, &[]);
        let [ScanAction::PersistFindings(items), ..] = actions.as_slice() else {
            panic!("{actions:?}");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].title,
            "Machine probe candidate: cache_poison (GET /page)"
        );
        assert_eq!(items[0].severity, "medium");
    }

    #[test]
    fn a_result_without_candidate_rows_and_without_a_firing_records_nothing() {
        // A probe that found nothing and one that only refused leave no machine
        // finding. So do rows of another shape (oauth's carry `confirmed` and
        // not `status`) and a candidate flag that sits outside `findings`.
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        scan.probe_plan = vec![ProbePlan {
            endpoint: "GET http://127.0.0.1:8099/orders".to_owned(),
            indices: vec![0, 1, 2],
            judged: false,
        }];
        scan.probe_checks = vec!["http_smuggling", "oauth", "csrf"];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![
            Ok(r#"{"vulnerable": false, "findingsCount": 0, "findings": [], "active": [{"technique": "CL.TE", "candidate": true}]}"#.to_owned()),
            Ok(r#"{"vulnerable": false, "findingsCount": 1, "findings": [{"issue": "x", "confirmed": false}]}"#.to_owned()),
            Err("no tool named csrf_probe".to_owned()),
        ]);
        assert!(scan.pending_machine_findings.is_empty());
        assert!(
            queued(&scan).is_empty(),
            "nothing to confirm so no model probe"
        );
    }

    #[test]
    fn a_candidate_is_a_candidate_row_of_a_probe_that_did_not_fire() {
        assert!(probe_candidate(
            r#"{"vulnerable": false, "findings": [{"status": "candidate"}]}"#
        ));
        assert!(!probe_candidate(
            r#"{"vulnerable": false, "findings": [{"status": "validated"}]}"#
        ));
        assert!(!probe_candidate(r#"{"vulnerable": false, "findings": []}"#));
        // A firing is handled as one and is never also a candidate.
        assert!(!probe_candidate(
            r#"{"vulnerable": true, "findings": [{"status": "candidate"}]}"#
        ));
        assert!(!probe_candidate("revb: no owner credential available"));
    }

    #[test]
    fn a_probe_is_confirmed_only_when_it_actively_proved_impact() {
        // csrf / ssrf / open_redirect fold an active send into a top-level verdict.
        assert!(probe_confirmed(
            r#"{"vulnerable": true, "verdict": "confirmed", "severity": "high"}"#
        ));
        assert!(probe_confirmed(
            r#"{"vulnerable": true, "verdict": "confirmed", "param": "url"}"#
        ));
        // noauth_probe / idor_probe prove over a raw socket (brokenAuth).
        assert!(probe_confirmed(
            r#"{"brokenAuth": true, "note": "Broken auth (API2) confirmed over a raw socket."}"#
        ));
        // Offline / weak signals stay candidate: a candidate verdict (production
        // capture-not-send), a firing with no confirmation, and vulnerable=false.
        assert!(!probe_confirmed(
            r#"{"vulnerable": false, "verdict": "candidate", "severity": "medium"}"#
        ));
        assert!(!probe_confirmed(
            r#"{"bola": true, "note": "cross-tenant"}"#
        ));
        // This check says yes only to what came each time it was asked.
        assert!(probe_confirmed(r#"{"sqli": true, "contexts": ["error"]}"#));
        assert!(!probe_confirmed(
            r#"{"vulnerable": false, "findings": [{"status": "candidate"}]}"#
        ));
        assert!(!probe_confirmed("revb: no owner credential available"));
    }

    #[test]
    fn a_proven_probe_persists_confirmed_and_an_offline_one_stays_candidate() {
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 2, "full");
        scan.probe_plan = vec![
            ProbePlan {
                endpoint: "POST http://127.0.0.1:8099/account/update".to_owned(),
                indices: vec![0],
                judged: false,
            },
            ProbePlan {
                endpoint: "GET http://127.0.0.1:8099/page".to_owned(),
                indices: vec![1],
                judged: false,
            },
        ];
        scan.probe_checks = vec!["csrf", "cache_poison"];
        scan.phase = Phase::Probing;
        scan.set_probe_outcomes(vec![
            // csrf confirmed its cross-site replay: actively proved -> confirmed.
            Ok(r#"{"vulnerable": true, "verdict": "confirmed", "findings": [{"tag": "csrf", "severity": "high", "status": "validated"}]}"#.to_owned()),
            // cache_poison reported an offline candidate: stays candidate.
            Ok(r#"{"vulnerable": false, "findings": [{"severity": "medium", "status": "candidate"}]}"#.to_owned()),
        ]);
        let csrf = scan
            .pending_machine_findings
            .iter()
            .find(|f| f.check == "csrf")
            .expect("csrf finding");
        assert!(csrf.confirmed, "{csrf:?}");
        assert!(
            csrf.title.starts_with("Machine probe confirmed:"),
            "{csrf:?}"
        );
        let cache = scan
            .pending_machine_findings
            .iter()
            .find(|f| f.check == "cache_poison")
            .expect("cache_poison finding");
        assert!(!cache.confirmed, "{cache:?}");
    }

    #[test]
    fn the_attach_gates_read_a_capture_the_way_the_loopback_lab_shaped_it() {
        use rever_core::traffic::{Headers, RequestPatch, StoredRequest, TrafficStore};
        fn stored(
            method: &str,
            url: &str,
            request: &[(&str, &str)],
            response: &[(&str, &str)],
        ) -> StoredRequest {
            let headers = |pairs: &[(&str, &str)]| {
                pairs
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect::<Headers>()
            };
            let mut store = TrafficStore::default();
            store.upsert(
                RequestPatch {
                    request_id: "r1".to_owned(),
                    url: Some(url.to_owned()),
                    method: Some(method.to_owned()),
                    status: Some(200),
                    request_headers: Some(headers(request)),
                    response_headers: Some(headers(response)),
                    ..RequestPatch::default()
                },
                0,
            );
            store.get("r1").cloned().expect("the stored request")
        }
        let cloudflare = [("Server", "cloudflare")];
        let form = [("Content-Type", "application/x-www-form-urlencoded")];
        // A form POST whose capture carries no Cookie header: nothing to ride
        // so csrf_probe does not attach.
        let cookieless = CapturedRequest::from(&stored(
            "POST",
            "http://127.0.0.1:8099/account/update",
            &form,
            &cloudflare,
        ));
        assert!(!cookieless.has_cookie);
        assert!(!rever_tools_probe::is_csrf_candidate(
            "POST",
            cookieless.content_type.as_deref(),
            cookieless.has_cookie
        ));
        // The same request with the session cookie attaches it.
        let cookie = [
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Cookie", "session=abc"),
        ];
        let cookied = CapturedRequest::from(&stored(
            "POST",
            "http://127.0.0.1:8099/account/update",
            &cookie,
            &cloudflare,
        ));
        assert!(rever_tools_probe::is_csrf_candidate(
            "POST",
            cookied.content_type.as_deref(),
            cookied.has_cookie
        ));
        // A cacheable GET attaches cache_poison_probe; the fronting Server header
        // on every lab response attaches http_smuggling_probe.
        let page = CapturedRequest::from(&stored(
            "GET",
            "http://127.0.0.1:8099/page",
            &[],
            &[
                ("Cache-Control", "public, max-age=300"),
                ("Server", "cloudflare"),
            ],
        ));
        assert!(page.cache_poison_relevant);
        assert!(page.response_proxy);
    }

    #[test]
    fn a_model_probe_after_machine_probes_is_asked_for_what_is_left() {
        let keep = |fired: &[&'static str]| {
            checklist_keeping("POST", "http://a.test/form?file=a.pdf&q=1", |check| {
                !MACHINE_CHECKS.contains(&check.id) || fired.contains(&check.id)
            })
        };
        // Nothing fired: only the checks the machine cannot run.
        let none = keep(&[]);
        assert!(
            none.contains("tags:[\"pathwrite\"]") && none.contains("tags:[\"lfi\"]"),
            "{none}"
        );
        assert!(!none.contains("ssti") && !none.contains("broken_auth") && !none.contains("sqli"));
        // What fired comes back, to be confirmed and recorded from the result.
        let some = keep(&["sqli"]);
        assert!(some.contains("tags:[\"sqli\"]") && some.contains("tags:[\"lfi\"]"));
        assert!(!some.contains("ssti"));
        // With every check kept it is the whole checklist.
        assert_eq!(
            checklist_keeping("POST", "http://a.test/form?file=a.pdf", |_| true),
            checklist_for("POST", "http://a.test/form?file=a.pdf")
        );
    }

    type Asked = std::rc::Rc<std::cell::RefCell<Vec<String>>>;
    type Recorder = Box<dyn FnMut(&str) -> Result<AgentSession, String>>;

    #[test]
    fn fenced_tracks_loopback_vs_external_host() {
        // External host: the fence holds the active probes off, so it is fenced.
        assert!(ScanRun::new("http://a.test/", 4, "full").fenced());
        // Loopback/lab host: the full probes run, so it is not fenced.
        assert!(!ScanRun::new("http://127.0.0.1:8780/", 4, "full").fenced());
    }

    /// A spawner that records what it is asked for and starts nothing.
    fn asking() -> (Asked, Recorder) {
        let asked: Asked = std::rc::Rc::default();
        let asked_again = asked.clone();
        let spawn = move |prompt: &str| {
            asked_again.borrow_mut().push(prompt.to_owned());
            Err(String::from("no CLI in a test"))
        };
        (asked, Box::new(spawn))
    }

    #[test]
    fn a_yes_sends_the_machine_checks_to_the_proven_host_only() {
        let _own = own_hosts_for_test(&["notes.own-site.test"]);
        let target = "https://notes.own-site.test/";
        let call = |url: &str| {
            CapturedRequest::from(&StoredRequest {
                url: url.to_owned(),
                method: "GET".to_owned(),
                status: Some(200),
                resource_type: "XHR".to_owned(),
                ..StoredRequest::default()
            })
        };
        let captured = [
            call("https://notes.own-site.test/api/notes?id=7"),
            call("https://api.own-site.test/v1/users?id=7"),
        ];
        // Nobody said yes: model workers get both, and the machine sends nothing.
        let mut scan = ScanRun::new(target, 4, "full");
        scan.phase = Phase::Workers;
        let (_, mut spawn) = asking();
        let actions = scan.pump(&mut spawn, &captured);
        assert!(actions.is_empty(), "{actions:?}");
        assert_eq!(scan.phase, Phase::ProbeWorkers);
        assert_eq!(scan.queue.len(), 2);

        let mut scan = ScanRun::new(target, 4, "full");
        scan.allow_own_site();
        scan.phase = Phase::Workers;
        let (asked, mut spawn) = asking();
        let actions = scan.pump(&mut spawn, &captured);
        let [ScanAction::RunProbes(probes)] = &actions[..] else {
            panic!("{actions:?}");
        };
        assert!(!probes.is_empty());
        assert!(
            probes
                .iter()
                .all(|probe| probe.endpoint == "GET https://notes.own-site.test/api/notes?id=7"),
            "{probes:?}"
        );
        // The other host of the domain gets the model worker of a scan without the yes.
        let outcomes = vec![Ok("{}".to_owned()); probes.len()];
        scan.set_probe_outcomes(outcomes);
        scan.pump(&mut spawn, &captured);
        scan.pump(&mut spawn, &captured);
        let asked = asked.borrow();
        let other = asked
            .iter()
            .find(|prompt| prompt.contains("대상: GET https://api.own-site.test/v1/users"))
            .unwrap_or_else(|| panic!("{asked:?}"));
        assert!(other.contains("변형 요청 최대 1개"), "{other}");
    }

    #[test]
    fn the_hidden_path_sweep_starts_once_whichever_way_ran_the_probes() {
        let url = "http://127.0.0.1:8780/";
        // A model runs every probe (off loopback): the sweep starts with them, once.
        let mut scan = ScanRun::new(url, 4, "full");
        scan.aggressive = false;
        scan.phase = Phase::Workers;
        let (asked, mut spawn) = asking();
        scan.queue.push_back(Job::new(format!("GET {url}x")));
        scan.start_probe_workers(&mut spawn);
        assert_eq!(
            asked
                .borrow()
                .iter()
                .filter(|prompt| prompt.starts_with("path_probe("))
                .count(),
            1,
            "{:?}",
            asked.borrow()
        );
        // The queued model probe starts with the next pump, after the sweep.
        scan.pump(&mut spawn, &[]);
        let asked = asked.borrow();
        assert_eq!(asked.len(), 2, "the sweep and the one model probe");
        assert!(asked[1].starts_with("Red Team 단일 엔드포인트"));

        // The machine runs them: the sweep waits for the outcomes, then starts once.
        let mut scan = ScanRun::new(url, 4, "full");
        scan.phase = Phase::Workers;
        scan.aggressive = true;
        let (asked, mut spawn) = asking();
        let actions = scan.pump(&mut spawn, &[]);
        assert!(
            matches!(actions[..], [ScanAction::RunProbes(_)]),
            "{actions:?}"
        );
        assert!(
            asked.borrow().is_empty(),
            "nothing starts while the machine runs"
        );
        scan.set_probe_outcomes(Vec::new());
        scan.pump(&mut spawn, &[]);
        assert!(
            asked.borrow()[0].starts_with("path_probe("),
            "the sweep is the first thing to start: {:?}",
            asked.borrow()
        );
        // With no model probe queued the scan goes straight on to its next phase,
        // so that is the second prompt; the sweep never starts twice.
        scan.pump(&mut spawn, &[]);
        assert_eq!(
            asked
                .borrow()
                .iter()
                .filter(|prompt| prompt.starts_with("path_probe("))
                .count(),
            1,
            "{:?}",
            asked.borrow()
        );
    }

    #[test]
    fn discovered_link_with_query_replaces_bare_get_on_same_path() {
        let endpoints = vec![
            "GET https://a.test/x".to_owned(),
            "POST https://a.test/y".to_owned(),
        ];
        let links = vec!["https://a.test/x?q=1".to_owned()];
        assert_eq!(
            merge_query_endpoints(endpoints, &links, 30),
            vec![
                "GET https://a.test/x?q=1".to_owned(),
                "POST https://a.test/y".to_owned()
            ]
        );
    }

    #[test]
    fn collects_only_same_site_connected_hosts() {
        let site = scope_key("https://app.test/").unwrap();
        let store = [
            api_call("1", "GET", "https://api.app.test/v1/x", Some(200)),
            api_call("2", "GET", "https://cdn.other.com/lib.js", Some(200)),
            api_call("3", "GET", "https://app.test:8080/ws", Some(200)),
        ];
        assert_eq!(
            connected_hosts(&store, &site),
            vec!["api.app.test".to_owned(), "app.test:8080".to_owned()]
        );
    }

    /// `localhost` as an entry of the scope opens every port of this computer.
    #[test]
    fn a_connected_host_on_its_default_port_is_named_with_it() {
        let site = scope_key("http://localhost:3000/").unwrap();
        let store = [
            called_from("1", "http://localhost/v1/x", "http://localhost:3000"),
            called_from("2", "https://127.0.0.1/v1/y", "http://localhost:3000"),
            called_from("3", "http://localhost:3000/z", "http://localhost:3000"),
        ];
        assert_eq!(
            connected_hosts(&store, &site),
            ["localhost:3000", "localhost:443", "localhost:80"]
        );
    }

    /// The app widens the limit of the scan by what this answers.
    #[test]
    fn the_other_default_port_of_a_host_is_another_app() {
        let row = |url: &str, from: &str, moved: Option<&str>| {
            let header = |name: &str, value: &str| {
                rever_core::traffic::Headers::from([(name.to_owned(), value.to_owned())])
            };
            CapturedRequest::from(&StoredRequest {
                url: url.to_owned(),
                method: "GET".to_owned(),
                resource_type: if moved.is_some() { "Document" } else { "XHR" }.to_owned(),
                status: Some(if moved.is_some() { 301 } else { 200 }),
                request_headers: Some(header("Referer", from)),
                response_headers: moved.map(|to| header("Location", to)),
                ..Default::default()
            })
        };
        let call = |url: &str, from: &str| row(url, from, None);
        for (target, captured, hosts, endpoints) in [
            (
                "https://localhost/",
                vec![
                    call("https://localhost/api/a", "https://localhost/"),
                    call("https://localhost:6000/api/b", "https://localhost/x"),
                    call("http://localhost/api/other", "http://localhost/"),
                    call("http://localhost:5000/api/other", "http://localhost/"),
                ],
                vec!["localhost:443", "localhost:6000"],
                2,
            ),
            (
                "http://10.0.0.5/",
                vec![
                    call("http://10.0.0.5/api/a", "http://10.0.0.5/"),
                    call("https://10.0.0.5/api/other", "https://10.0.0.5/"),
                ],
                vec!["10.0.0.5:80"],
                1,
            ),
            // The server of the target moved it there itself.
            (
                "http://localhost/",
                vec![
                    call("https://localhost/api/a", "https://localhost/"),
                    row("http://localhost/", "", Some("https://localhost/")),
                ],
                vec!["localhost:443"],
                1,
            ),
            // To another port is to another app, as with a port in the target.
            (
                "http://localhost/",
                vec![
                    call("http://localhost:5000/api/other", "http://localhost:5000/"),
                    row("http://localhost/", "", Some("http://localhost:5000/")),
                    call("http://localhost/api/a", "http://localhost/"),
                ],
                vec!["localhost:80"],
                1,
            ),
            // A public host is one site on both.
            (
                "http://shop.test/",
                vec![
                    call("http://shop.test/api/a", "http://shop.test/"),
                    call("https://shop.test/api/b", "https://shop.test/"),
                ],
                vec!["shop.test"],
                2,
            ),
        ] {
            let mut scan = ScanRun::new(target, 4, "full");
            scan.phase = Phase::Discovery;
            let mut turn = turn_with(None, Instant::now());
            turn.done = true;
            scan.turn = Some(turn);
            let mut spawn = |_: &str| Err(String::from("no CLI in a test"));
            let opened: Vec<String> = scan
                .pump(&mut spawn, &captured)
                .into_iter()
                .filter_map(|action| match action {
                    ScanAction::AddScopeHosts(hosts) => Some(hosts),
                    _ => None,
                })
                .flatten()
                .collect();
            assert_eq!(opened, hosts, "{target}");
            let found = api_endpoints(&captured, &scan.site(), 30);
            assert_eq!(found.len(), endpoints, "{target} {found:?}");
            assert!(!found.iter().any(|endpoint| endpoint.contains("other")));
        }
    }

    /// A call the page at `from` sent to `url`, as its `Origin` header names it.
    fn called_from(id: &str, url: &str, from: &str) -> CapturedRequest {
        CapturedRequest {
            initiator: port_key(from),
            ..api_call(id, "GET", url, Some(200))
        }
    }

    #[test]
    fn a_loopback_site_takes_in_the_api_its_pages_called_on_another_port() {
        let site = scope_key("http://localhost:8080/").unwrap();
        let store = [
            called_from(
                "1",
                "http://localhost:3000/v1/users/me",
                "http://localhost:8080",
            ),
            called_from(
                "2",
                "http://127.0.0.1:3000/v1/jobs?page=1",
                "http://localhost:8080/my",
            ),
            // Another loopback app no page of the site called.
            api_call("3", "GET", "http://localhost:5188/api/doc", Some(200)),
            // Called from another loopback app, not from the scanned one.
            called_from(
                "4",
                "http://localhost:3000/v1/admin",
                "http://localhost:8090",
            ),
            // The same path on the site itself stays its own endpoint.
            api_call("5", "GET", "http://localhost:8080/v1/users/me", Some(200)),
        ];
        assert_eq!(
            api_endpoints(&store, &site, 30),
            vec![
                "GET http://127.0.0.1:3000/v1/jobs?page=1".to_owned(),
                "GET http://localhost:3000/v1/users/me".to_owned(),
                "GET http://localhost:8080/v1/users/me".to_owned(),
            ]
        );
        assert_eq!(
            connected_hosts(&store, &site),
            vec![
                "127.0.0.1:3000".to_owned(),
                "localhost:3000".to_owned(),
                "localhost:8080".to_owned(),
            ]
        );
    }

    #[test]
    fn a_public_site_does_not_take_in_a_loopback_call_its_pages_made() {
        let site = scope_key("https://app.test/").unwrap();
        let store = [called_from(
            "1",
            "http://localhost:3000/v1/x",
            "https://app.test/",
        )];
        assert!(api_endpoints(&store, &site, 30).is_empty());
        assert!(connected_hosts(&store, &site).is_empty());
    }

    #[test]
    fn checklist_is_picked_by_reflectability_and_params() {
        // No params, GET: only the auth replay.
        assert!(checklist_for("GET", "https://a.test/health").contains("broken_auth"));
        assert!(!checklist_for("GET", "https://a.test/health").contains("ssti"));
        // Query param: reflection suite + crlf; id value: idor.
        let list = checklist_for(
            "GET",
            "https://a.test/i?uuid=00000000-0000-0000-0000-000000000000&q=x",
        );
        for marker in [
            "broken_auth",
            "idor",
            "xss",
            "ssti",
            "cmdi",
            "sqli",
            "nosqli",
            "crlf",
        ] {
            assert!(list.contains(marker), "{marker} missing:\n{list}");
        }
        // URL param: ssrf.
        assert!(checklist_for("GET", "https://a.test/r?url=x").contains("ssrf"));
        // POST body: reflection even without query.
        assert!(checklist_for("POST", "https://a.test/form").contains("ssti"));
    }

    #[test]
    fn log_tag_is_short_last_path_segment() {
        assert_eq!(short_tag("https://a.test/api/v3/items?page=1"), "items");
        assert_eq!(short_tag("https://a.test/"), "a.test");
        assert_eq!(
            short_tag("https://a.test/경로이름이열여덟글자정도는됩니다"),
            "경로이름이열여덟글자정도는됩니…"
        );
    }

    #[test]
    fn level_line_follows_mode_and_one_shot_flag() {
        use super::prompts::level_line;
        assert!(level_line("probe", true).contains("payload_probe/path_probe/crlf_test 금지"));
        assert!(level_line("full", true).contains("적응 재시도"));
        assert!(level_line("full", false).contains("변형 요청 최대 1개"));
    }

    #[test]
    fn dialog_redteam_maps_to_orchestrator_full() {
        assert_eq!(orchestrator_intensity("redteam"), "full");
        assert_eq!(orchestrator_intensity("full"), "full");
        assert_eq!(orchestrator_intensity("probe"), "probe");
        assert_eq!(orchestrator_intensity("readonly"), "readonly");
        assert_eq!(orchestrator_intensity("nonsense"), "readonly");
    }

    #[test]
    fn tab_tile_is_found_by_url_and_updates_status_and_finding_count() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.tabs = vec![
            ScanTab {
                url: "http://a.test/items".into(),
                status: TabStatus::Opening,
                findings: 0,
            },
            ScanTab {
                url: "http://a.test/about".into(),
                status: TabStatus::Inspecting,
                findings: 0,
            },
        ];
        scan.mark_tile("http://a.test/items", TabStatus::Inspecting, 0);
        scan.mark_tile("http://a.test/about", TabStatus::Done, 3);
        scan.mark_tile("http://unknown/", TabStatus::Failed, 9);
        assert_eq!(scan.tabs[0].status, TabStatus::Inspecting);
        assert_eq!(scan.tabs[1].status, TabStatus::Done);
        assert_eq!(scan.tabs[1].findings, 3);
        // Inspecting calls must not clobber a finished count with 0.
        scan.mark_tile("http://a.test/about", TabStatus::Inspecting, 0);
        assert_eq!(scan.tabs[1].findings, 3);
    }

    /// A Bash tool call carrying a `finding_add` command for `title`.
    fn finding_add_call(title: &str) -> AgentEvent {
        AgentEvent::ToolCall(
            "Bash".to_owned(),
            json!({ "command": format!("revb call finding_add '{{\"title\":\"{title}\"}}'") }),
        )
    }

    #[test]
    fn finding_saved_tells_a_real_save_from_a_gate_refusal() {
        assert!(finding_saved(
            "{\n  \"id\": \"abc\",\n  \"title\": \"XSS in q\"\n}"
        ));
        assert!(!finding_saved(
            "not saved: an endpoint finding for the same host+path already exists — #7 \"old\""
        ));
        assert!(!finding_saved(
            "not saved: negative / false-positive results aren't recorded (scan-noise policy)"
        ));
        assert!(!finding_saved(
            "Input validation error: Invalid arguments for tool finding_add"
        ));
        assert!(!finding_saved(""));
    }

    #[test]
    fn a_finding_is_tallied_only_when_its_result_confirms_the_save() {
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        let mut turn = turn_with(None, Instant::now());
        scan.apply_events(
            &mut turn,
            vec![
                finding_add_call("XSS in q"),
                AgentEvent::ToolResult("Bash".to_owned(), "{\n  \"id\": \"abc\"\n}".to_owned()),
            ],
        );
        assert_eq!(turn.outcome.finding_adds, 1);
    }

    #[test]
    fn a_finding_add_cut_off_before_its_result_is_not_tallied() {
        // H1: the command fired, so the count used to rise, but the session was
        // dropped at its deadline before the result came back — nothing persisted.
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        let mut turn = turn_with(None, Instant::now());
        scan.apply_events(&mut turn, vec![finding_add_call("XSS in q")]);
        assert_eq!(turn.outcome.finding_adds, 0);
    }

    #[test]
    fn a_finding_add_refused_by_a_gate_is_not_tallied() {
        // H2: the command ran but the dedup/noise gate refused it, so the store
        // never changed and the report never holds it.
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 1, "full");
        let mut turn = turn_with(None, Instant::now());
        scan.apply_events(
            &mut turn,
            vec![
                finding_add_call("dupe"),
                AgentEvent::ToolResult(
                    "Bash".to_owned(),
                    "not saved: an endpoint finding already exists".to_owned(),
                ),
            ],
        );
        assert_eq!(turn.outcome.finding_adds, 0);
    }

    #[test]
    fn a_revb_call_that_cannot_start_marks_the_report_incomplete() {
        let mut scan = ScanRun::new("http://localhost:8080/", 1, "full");
        let mut turn = turn_with(None, Instant::now());
        scan.apply_events(
            &mut turn,
            vec![
                finding_add_call("XSS in q"),
                AgentEvent::ToolResult("Bash".to_owned(), "revb: command not found".to_owned()),
            ],
        );
        scan.set_report(
            Ok("No findings recorded yet for localhost:8080.".to_owned()),
            Lang::En,
        );
        assert!(
            scan.report.starts_with("> ")
                && scan.report.contains("No findings recorded yet")
                && scan.report.lines().next()
                    != Some("No findings recorded yet for localhost:8080."),
            "{}",
            scan.report
        );
        assert_eq!(scan.warnings, 1);
    }

    #[test]
    fn a_failing_command_that_is_not_a_revb_call_leaves_the_report_alone() {
        let mut scan = ScanRun::new("http://localhost:8080/", 1, "full");
        let mut turn = turn_with(None, Instant::now());
        scan.apply_events(
            &mut turn,
            vec![
                AgentEvent::ToolCall("Bash".to_owned(), json!({ "command": "which foo" })),
                AgentEvent::ToolResult("Bash".to_owned(), "Exit code 127".to_owned()),
            ],
        );
        scan.set_report(Ok("report".to_owned()), Lang::En);
        assert_eq!(scan.report, "report");
    }

    #[test]
    fn the_end_of_a_scan_counts_the_findings_its_report_lists() {
        let record = |id: &str, url: &str, status: &str| {
            let fields = json!({
                "id": id, "title": format!("SQL injection: GET {url}"), "severity": "high",
                "category": "vuln", "status": status, "requestId": url,
                "url": format!("http://127.0.0.1:8099{url}"),
            });
            Finding(fields.as_object().cloned().unwrap())
        };
        // A session and a check recorded the same one, and one turned out to be nothing.
        let stored = [
            record("a", "/api/cart", "validated"),
            record("b", "/api/cart", "candidate"),
            record("c", "/api/orders", "candidate"),
            record("d", "/api/me", "false_positive"),
        ];
        let mut scan = ScanRun::new("http://127.0.0.1:8099/", 5, "full");
        // One more was removed again while it ran.
        scan.machine_findings_saved(5);
        scan.findings_stored(&stored);
        scan.set_report(Ok("report".to_owned()), Lang::En);
        assert_eq!(scan.findings, 2);
        assert_eq!(scan.log.last().unwrap().text, "Done: 2 finding(s)");
        let html = rever_scan_report::render(&crate::scan_report::report_input(
            Default::default(),
            scan.target(),
            &[],
            &[],
            &[],
            stored.to_vec(),
            scan.report.clone(),
        ));
        assert!(html.contains("<b>1</b><span>Confirmed</span>"), "{html}");
        assert!(html.contains("<b>1</b><span>To verify</span>"), "{html}");
    }

    #[test]
    fn saved_machine_findings_count_toward_the_panel_total() {
        let mut scan = ScanRun::new("http://localhost:8080/", 1, "full");
        scan.machine_findings_saved(2);
        assert_eq!(scan.findings, 2);
    }

    fn turn_with(limit: Option<Duration>, started: Instant) -> Turn {
        Turn {
            session: None,
            presser: None,
            changes: 0,
            news_before: 0,
            label: None,
            url: None,
            outcome: TurnOutcome::default(),
            failed: None,
            done: false,
            started,
            limit,
            job: None,
            stopped: false,
            actions: 0,
            calls: 0,
            id: 0,
            tokens: 0,
            pending_calls: Vec::new(),
            text_seen: 0,
            pace: Pace::default(),
        }
    }

    /// The first `revb call` on a command line.
    fn one_call(command: &str) -> Option<(String, Option<Value>)> {
        own_cli_calls(command).into_iter().next()
    }

    /// A pooled worker that ended with `error` after `attempts` earlier workers.
    fn failed_turn(url: &str, attempts: u8, error: &str) -> Turn {
        let mut turn = turn_with(Some(WORKER_DEADLINE), Instant::now());
        turn.url = Some(url.to_owned());
        turn.job = Some(Job {
            attempts,
            ..Job::new(url.to_owned())
        });
        turn.failed = Some(error.to_owned());
        turn.done = true;
        turn
    }

    fn queued(scan: &ScanRun) -> Vec<(String, u8)> {
        scan.queue
            .iter()
            .map(|job| (job.url.clone(), job.attempts))
            .collect()
    }

    fn run_with_workers(urls: &[&str]) -> ScanRun {
        let mut run = ScanRun::new("http://a.test/", 4, "readonly");
        for url in urls {
            let mut turn = turn_with(None, Instant::now());
            turn.url = Some((*url).to_owned());
            run.pool.push(turn);
        }
        run
    }

    #[test]
    fn worker_on_is_true_only_for_unfinished_worker_url() {
        let mut run = run_with_workers(&["http://a.test/one", "http://a.test/two"]);
        run.pool[1].done = true;
        assert!(run.worker_on("http://a.test/one"));
        assert!(!run.worker_on("http://a.test/two"));
        assert!(!run.worker_on("http://a.test/other"));
    }

    #[test]
    fn worker_deadline_is_6_minutes_and_probe_is_4_minutes() {
        assert_eq!(WORKER_DEADLINE, Duration::from_secs(360));
        assert_eq!(PROBE_DEADLINE, Duration::from_secs(240));
    }

    #[test]
    fn phases_before_the_workers_have_time_caps_too() {
        // They run one after another and hold everything up.
        assert_eq!(AUTH_DEADLINE, Duration::from_secs(3 * 60));
        assert_eq!(ALT_TENANT_DEADLINE, Duration::from_secs(3 * 60));
        assert_eq!(DISCOVERY_DEADLINE, Duration::from_secs(5 * 60));
        assert_eq!(ESCALATE_DEADLINE, Duration::from_secs(4 * 60));
    }

    #[test]
    fn a_turn_the_scan_stopped_is_told_from_one_that_failed() {
        let mut scan = ScanRun::new("http://a.test/", 4, "full");
        assert!(!scan.turn_was_stopped());
        let mut turn = turn_with(
            Some(Duration::from_secs(60)),
            Instant::now() - Duration::from_secs(61),
        );
        turn.enforce_deadline();
        scan.turn = Some(turn);
        assert!(scan.turn_was_stopped());
        assert!(scan.turn_failure().is_some());
    }

    #[test]
    fn a_phase_at_its_cap_and_a_session_that_does_not_start_are_missed_checks() {
        let mut scan = ScanRun::new("http://localhost:8099/", 4, "full");
        scan.phase = Phase::AltTenant;
        scan.turn = Some(turn_with(
            Some(Duration::from_secs(60)),
            Instant::now() - Duration::from_secs(61),
        ));
        // The next phase asks for a session.
        scan.pump(&mut |_: &str| Err("no session".to_owned()), &[]);
        assert_eq!((scan.missed, scan.warnings), (2, 0));
    }

    #[test]
    fn turn_over_deadline_drops_session_and_records_reason() {
        let started = Instant::now() - Duration::from_secs(61);
        let mut turn = turn_with(Some(Duration::from_secs(60)), started);
        assert!(turn.over_deadline());
        turn.enforce_deadline();
        assert!(turn.done);
        assert!(turn.session.is_none());
        assert_eq!(
            turn.failed.as_deref(),
            Some("The worker was stopped at its 60s time cap")
        );
    }

    #[test]
    fn leaves_turns_within_deadline_or_without_deadline_alone() {
        let mut inside = turn_with(Some(Duration::from_secs(60)), Instant::now());
        assert!(!inside.over_deadline());
        inside.enforce_deadline();
        assert!(!inside.done);
        assert!(inside.failed.is_none());

        // The sequential phases (auth, discovery, report) are not capped.
        let mut sequential = turn_with(None, Instant::now() - Duration::from_secs(3600));
        assert!(!sequential.over_deadline());
        sequential.enforce_deadline();
        assert!(!sequential.done);
    }

    #[test]
    fn leaves_finished_turn_alone_even_past_deadline() {
        let mut turn = turn_with(Some(Duration::from_secs(60)), Instant::now());
        turn.done = true;
        let started = Instant::now() - Duration::from_secs(120);
        turn.started = started;
        assert!(!turn.over_deadline());
        turn.enforce_deadline();
        assert!(turn.failed.is_none());
    }

    #[test]
    fn a_finding_added_through_the_cli_is_recognized_and_titled() {
        let finding =
            one_call("cd /repo && revb call finding_add '{\"title\":\"XSS in q\"}' 2>&1 | head");
        assert_eq!(
            finding.as_ref().map(|(tool, _)| tool.as_str()),
            Some("finding_add")
        );
        assert_eq!(
            finding.and_then(|(_, args)| finding_title(args.as_ref())),
            Some("XSS in q".to_owned())
        );
    }

    #[test]
    fn a_finding_without_a_title_is_counted_but_not_shown() {
        let finding = one_call("revb call finding_add '{}' | head");
        assert_eq!(
            finding.and_then(|(_, args)| finding_title(args.as_ref())),
            None
        );
    }

    #[test]
    fn an_api_scan_says_its_count_is_of_this_scan() {
        let mut scan = ScanRun::api_scan("http://a.test/", 4);
        scan.phase = Phase::Report;
        scan.set_report(Ok("# report".to_owned()), Lang::En);
        assert_eq!(
            scan.log.last().unwrap().text,
            "Done: 0 endpoint(s) seen in this scan"
        );
    }

    #[test]
    fn the_report_the_app_writes_ends_the_scan_and_closes_its_tabs() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.phase = Phase::Report;
        scan.findings = 3;
        scan.warnings = 2;
        let actions = scan.set_report(Ok("# report".to_owned()), Lang::En);
        // A scan with warnings does not end on a clean "done".
        assert_eq!(
            scan.log.last().unwrap().text,
            "Done: 3 finding(s) (2 warning(s))"
        );
        assert_eq!(
            (scan.report.as_str(), scan.running(), scan.phase),
            ("# report", false, Phase::Done)
        );
        assert_eq!(actions, [ScanAction::CloseScanTabs]);
    }

    /// A worker's session whose CLI is the shell script `body`. The folder that holds the
    /// script goes with the first half.
    fn stand_in(name: &str, body: &str) -> (Scratch, AgentSession) {
        use std::os::unix::fs::PermissionsExt;
        let bin = Scratch::new(name);
        let cli = bin.path().join("claude");
        std::fs::write(&cli, format!("#!/bin/sh\n{body}")).unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:/usr/bin:/bin", bin.path().display());
        let session =
            AgentSession::spawn_scan_worker(bin.path(), None, &[("PATH", path)], || ()).unwrap();
        (bin, session)
    }

    /// Run the escalation of a scan with `session` until the scan writes its report.
    fn escalate_with(session: AgentSession, elapsed: Duration) -> ScanRun {
        let mut scan = ScanRun::new("http://localhost:8099/", 1, "full");
        let mut session = Some(session);
        let mut spawn = move |_: &str| session.take().ok_or_else(|| "one session".to_owned());
        scan.start_turn(&mut spawn, "go", Some(ESCALATE_DEADLINE), "escalate");
        scan.phase = Phase::Escalate;
        scan.turn.as_mut().unwrap().started -= elapsed;
        let until = Instant::now() + Duration::from_secs(20);
        while scan.phase != Phase::Report {
            assert!(Instant::now() < until, "the escalation did not end");
            scan.pump(&mut spawn, &[]);
            std::thread::sleep(Duration::from_millis(10));
        }
        scan
    }

    #[test]
    fn a_refusal_and_the_model_that_went_on_are_in_the_log_the_report_and_the_end_line() {
        // What the CLI of the lab scan of 2026-12-23 said, without its session.
        let (_bin, session) = stand_in(
            "refusal",
            r#"read -r prompt
cat <<'END'
{"type":"system","subtype":"informational","content":"Opus 5.6's safeguards stopped the response above"}
{"type":"system","subtype":"model_refusal_fallback","trigger":"refusal","original_model":"claude-opus-5-6","fallback_model":"claude-opus-4-8","api_refusal_category":"cyber"}
{"type":"result","subtype":"success"}
END
cat > /dev/null
"#,
        );
        let mut scan = escalate_with(session, Duration::ZERO);
        scan.set_report(Ok("# report".to_owned()), Lang::En);

        let log: Vec<&str> = scan.log.iter().map(|line| line.text.as_str()).collect();
        let named = |text: &str| text.contains("cyber") && text.contains("claude-opus-4-8");
        assert!(
            log.iter().any(|line| line.contains("escalation step")),
            "{log:?}"
        );
        assert!(log.iter().any(|line| named(line)), "{log:?}");
        assert!(named(&scan.report), "{}", scan.report);
        assert_eq!(scan.warnings, 1, "one refusal is one warning");
        assert_eq!(
            log[log.len() - 2..],
            [
                "Done: 0 finding(s) (1 warning(s))",
                "Claude refused 1 message(s) in the escalation step. The reason was cyber. \
                 claude-opus-4-8 answered from then on."
            ]
        );
    }

    #[test]
    fn the_report_names_the_models_that_answered() {
        // A CLI that only says that a message was refused, and then goes on.
        let (_bin, session) = stand_in(
            "models",
            r#"read -r prompt
cat <<'END'
{"type":"stream_event","event":{"type":"message_start","message":{"model":"claude-opus-5-6"}}}
{"type":"assistant","message":{"model":"claude-opus-5-6","content":[{"type":"text","text":"Looking"}]}}
{"type":"assistant","message":{"model":"<synthetic>","content":[{"type":"text","text":"Notice"}]}}
{"type":"system","subtype":"informational","content":"Opus 5.6's safeguards stopped the response above"}
{"type":"stream_event","event":{"type":"message_start","message":{"model":"claude-opus-4-8"}}}
{"type":"assistant","message":{"model":"claude-opus-4-8","content":[{"type":"text","text":"Going on"}]}}
{"type":"result","subtype":"success"}
END
cat > /dev/null
"#,
        );
        assert_eq!(
            ScanRun::new("http://a.test/", 1, "full").answered_by(),
            None
        );
        let mut scan = escalate_with(session, Duration::ZERO);
        assert_eq!(
            scan.answered_by().as_deref(),
            Some("claude-opus-5-6 and claude-opus-4-8 after a refusal")
        );
        scan.set_report(Ok("# report".to_owned()), Lang::En);
        assert_eq!(
            scan.log.last().unwrap().text,
            "Claude refused 1 message(s) in the escalation step. claude-opus-4-8 answered from \
             then on."
        );
    }

    #[test]
    fn an_escalation_that_runs_out_of_time_stores_what_it_proved() {
        // Works on without an end. Interrupted, it ends that answer, and it stores its
        // proof when the next message asks for it.
        let (_bin, session) = stand_in(
            "save-turn",
            r#"while read -r line; do
  case "$line" in
    *'"interrupt"'*) echo '{"type":"result","subtype":"error_during_execution"}' ;;
    *finding_add*) cat <<'END' ;;
{"type":"assistant","message":{"content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"revb call finding_add '{\"title\":\"SSTI reads a file\"}'"}}]}}
{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t1","content":"{\"id\":\"f1\"}"}]}}
{"type":"result","subtype":"success"}
END
  esac
done
"#,
        );
        let scan = escalate_with(session, ESCALATE_DEADLINE - SAVE_TIME);
        assert_eq!((scan.findings, scan.warnings), (1, 0));
    }

    #[test]
    fn a_refusal_after_the_worker_went_on_is_a_new_one() {
        let named = Refusal {
            category: Some("cyber".to_owned()),
            model: Some("claude-opus-4-8".to_owned()),
        };
        let call = json!({ "command": "revb call list_requests '{}'" });
        for went_on in [
            AgentEvent::ToolCall("Bash".to_owned(), call),
            AgentEvent::Text("The next check".to_owned()),
        ] {
            let mut scan = ScanRun::new("http://localhost:8099/", 1, "full");
            scan.missions = vec!["probe"];
            let mut turn = turn_with(None, Instant::now());
            turn.id = 1;
            // One refusal in the three lines of the CLI.
            let first = [Refusal::default(), named.clone(), Refusal::default()];
            scan.apply_events(&mut turn, first.map(AgentEvent::Refusal).into());
            assert_eq!((scan.refusals.len(), scan.warnings), (1, 1));
            // The next one names nothing at all.
            scan.apply_events(&mut turn, vec![went_on]);
            let second = [Refusal::default(), Refusal::default()];
            scan.apply_events(&mut turn, second.map(AgentEvent::Refusal).into());
            assert_eq!((scan.refusals.len(), scan.warnings), (2, 2));
            assert_eq!(
                scan.notes(Lang::En)[1],
                "Claude refused 1 message(s) in the endpoint step."
            );
        }
    }

    #[test]
    fn a_refusal_of_the_model_that_took_over_is_a_new_one() {
        let of = |category: Option<&str>, model: Option<&str>| Refusal {
            category: category.map(str::to_owned),
            model: model.map(str::to_owned),
        };
        let mut scan = ScanRun::new("http://localhost:8099/", 1, "full");
        scan.missions = vec!["probe"];
        let mut turn = turn_with(None, Instant::now());
        turn.id = 1;
        let lines = [
            of(None, Some("model-b")),
            of(Some("cyber"), None),
            of(Some("cyber"), Some("model-c")),
        ];
        scan.apply_events(&mut turn, lines.map(AgentEvent::Refusal).into());
        let refusals: Vec<&Refusal> = scan.refusals.iter().map(|one| &one.refusal).collect();
        assert_eq!(
            refusals,
            [
                &of(Some("cyber"), Some("model-b")),
                &of(Some("cyber"), Some("model-c")),
            ]
        );
    }

    #[test]
    fn a_scan_knows_its_workers_by_their_process() {
        let (bin, session) = stand_in(
            "worker-pid",
            "sleep 20 &\necho $! > child\ncat > /dev/null\n",
        );
        let cli = session.pid();
        let mut scan = ScanRun::new("http://localhost:8099/", 1, "full");
        let mut turn = turn_with(None, Instant::now());
        turn.session = Some(session);
        scan.pool.push(turn);
        let until = Instant::now() + Duration::from_secs(20);
        let child: u32 = loop {
            let text = std::fs::read_to_string(bin.path().join("child")).unwrap_or_default();
            if let Ok(pid) = text.trim().parse() {
                break pid;
            }
            assert!(Instant::now() < until, "the stand-in did not start");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(scan.is_worker(cli));
        assert!(scan.is_worker(child), "a CLI behind its launcher");
        // The app itself, as an agent outside every scan would be.
        assert!(!scan.is_worker(std::process::id()));
        scan.pool.clear();
        assert!(!scan.is_worker(cli));
    }

    #[test]
    fn the_notes_of_a_report_count_what_one_step_was_refused_and_what_a_cap_left_out() {
        let mut scan = ScanRun::new("http://localhost:8099/", 1, "full");
        scan.missions = vec!["probe", "probe", "escalate"];
        let cyber = Refusal {
            category: Some("cyber".to_owned()),
            model: None,
        };
        for id in 1..=3 {
            let mut turn = turn_with(None, Instant::now());
            turn.id = id;
            // The end of the refused turn repeats the refusal without a name.
            for refusal in [cyber.clone(), Refusal::default()] {
                scan.apply_events(&mut turn, vec![AgentEvent::Refusal(refusal)]);
            }
        }
        scan.cut("scan.cut.endpoints", 104, 100);
        scan.cut("scan.cut.endpoints", 100, 100);
        assert_eq!(
            scan.notes(Lang::En),
            [
                "Claude refused 2 message(s) in the endpoint step. The reason was cyber.",
                "Claude refused 1 message(s) in the escalation step. The reason was cyber.",
                "Endpoints not probed: 4. One scan probes at most 100.",
            ]
        );
        assert_eq!(
            scan.notes(Lang::Ko)[2],
            "점검하지 못한 엔드포인트가 4개 있습니다. 한 번에 최대 100개까지 점검합니다."
        );
    }

    #[test]
    fn the_report_of_a_red_team_scan_that_was_stopped_says_so_once() {
        let report = |mut scan: ScanRun, stops: bool, lang: Lang| {
            if stops {
                scan.stop();
                scan.pump(&mut |_| Err("no session".to_owned()), &[]);
            } else {
                scan.start_report();
                // Pressed while the report is written: nothing is missing then.
                scan.stop();
            }
            assert_eq!(scan.phase, Phase::Report);
            scan.set_report(Ok("# Findings".to_owned()), lang);
            scan.report
        };
        let red_team = || {
            let mut scan = ScanRun::new("http://localhost:8099/", 1, "full");
            scan.phase = Phase::ProbeWorkers;
            scan
        };
        for (lang, said) in [
            (
                Lang::En,
                "The scan was stopped before its end. What is not listed here may not have been checked.",
            ),
            (
                Lang::Ko,
                "스캔이 끝나기 전에 멈췄습니다. 여기에 없는 것은 점검하지 않은 것일 수 있습니다.",
            ),
        ] {
            let times = |report: String| report.matches(said).count();
            assert_eq!(times(report(red_team(), true, lang)), 1);
            assert_eq!(times(report(red_team(), false, lang)), 0);
            // An API Scan has no checks.
            let api = ScanRun::api_scan("http://localhost:8099/", None);
            assert_eq!(times(report(api, true, lang)), 0);
        }
    }

    /// An empty list would read like a safe site.
    #[test]
    fn a_red_team_scan_that_was_stopped_before_its_checks_says_that_none_ran() {
        let stop = |mut scan: ScanRun| {
            scan.stop();
            scan.start_report();
            scan
        };
        let run = |phase: Phase, early: Option<Early>, findings: u32| {
            let mut scan = ScanRun::new("http://localhost:8099/", 1, "full");
            (scan.phase, scan.early, scan.findings) = (phase, early, findings);
            scan
        };
        let stopped = |phase, early, findings| stop(run(phase, early, findings));
        let probe = probes::refused_paths("http://localhost:8099");
        let early = |probes: Vec<Probe>| Early {
            running: false,
            outcomes: vec![Ok("{}".to_owned()); probes.len()],
            probes,
            sources: Vec::new(),
            asked_again: Default::default(),
        };
        for (lang, said) in [
            (
                Lang::En,
                "The scan was stopped before its checks ran. No finding here does not mean that the site is safe.",
            ),
            (
                Lang::Ko,
                "점검을 시작하기 전에 스캔을 멈췄습니다. 발견 항목이 없어도 안전하다는 뜻은 아닙니다.",
            ),
        ] {
            for phase in [Phase::Auth, Phase::Workers] {
                let mut scan = stopped(phase, Some(early(Vec::new())), 0);
                scan.set_report(Ok("No findings recorded yet for a.test.".to_owned()), lang);
                assert!(scan.report.starts_with(&format!("> {said}\n\nNo findings")));
            }
            let some = lang.t("scan.stoppedEarly");
            let mut with_calls = run(Phase::Workers, None, 0);
            with_calls.book.sessions = 1;
            let mut with_paths = run(Phase::Workers, Some(early(Vec::new())), 0);
            with_paths.swept = true;
            for scan in [
                stopped(Phase::Probing, None, 0),
                stopped(Phase::Workers, Some(early(vec![probe.clone()])), 0),
                // A session found it.
                stopped(Phase::Workers, None, 1),
                // A session is at work on its calls, or looks for hidden paths.
                stop(with_calls),
                stop(with_paths),
            ] {
                assert_eq!(scan.unchecked_note(lang), None);
                assert_eq!(scan.notes(lang), [some]);
            }
        }
        let mut ends = ScanRun::new("http://localhost:8099/", 1, "full");
        ends.start_report();
        assert_eq!(ends.unchecked_note(Lang::En), None);
    }

    #[test]
    fn a_red_team_report_says_how_many_checks_or_steps_did_not_run() {
        let mut scan = ScanRun::new("http://localhost:8099/", 1, "full");
        assert!(scan.notes(Lang::En).is_empty());
        for (missed, said, ko) in [
            (1, "1 check or step did not run.", "단계가 1개"),
            (31, "31 checks or steps did not run.", "단계가 31개"),
        ] {
            scan.missed = missed;
            let safe = "No finding there does not mean that the place is safe.";
            assert_eq!(scan.notes(Lang::En), [format!("{said} {safe}")]);
            assert!(scan.notes(Lang::Ko)[0].contains(ko));
        }
        scan.set_report(Ok("# Findings".to_owned()), Lang::En);
        let report = &scan.report;
        assert_eq!(report.matches("31 checks or steps").count(), 1, "{report}");
        // An API Scan runs no checks.
        let mut api = ScanRun::api_scan("http://localhost:8099/", None);
        api.missed = 2;
        assert!(api.notes(Lang::En).is_empty());
    }

    /// The site picks the names of its parameters.
    #[test]
    fn the_name_of_a_parameter_is_no_link_in_the_report() {
        let mut scan = ScanRun::new("http://localhost:8099/", 1, "full");
        let name = "[x](http://a.test) ~~b~~";
        let name = check_name("xss", "GET http://a.test/s", Some(name), None);
        let away = "Could not tell: 1 of 1 requests had no answer (connection refused).";
        scan.silent.push((name, away.to_owned()));
        scan.set_report(Ok("# Findings".to_owned()), Lang::En);
        let text = r"(xss GET /s \[x\]\(http\://a.test) \~\~b\~\~)";
        assert!(scan.report.contains(text), "{}", scan.report);
        let html = rever_scan_report::render(&crate::scan_report::report_input(
            Default::default(),
            scan.target(),
            &[],
            &[],
            &[],
            Vec::new(),
            scan.report.clone(),
        ));
        assert!(
            html.contains("(xss GET /s [x](http://a.test) ~~b~~)"),
            "{html}"
        );
    }

    #[test]
    fn the_clock_of_a_scan_stands_once_the_scan_ended() {
        for report in [
            Ok("# report".to_owned()),
            Err("no space on the disk".to_owned()),
        ] {
            let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
            scan.started -= Duration::from_secs(90);
            let clock = |scan: &ScanRun| {
                std::thread::sleep(Duration::from_millis(2));
                scan.display_elapsed()
            };
            assert_ne!(clock(&scan), clock(&scan), "a scan that runs");
            scan.set_report(report, Lang::En);
            assert_eq!(clock(&scan), clock(&scan), "{:?}", scan.phase);
            assert_eq!(scan.elapsed_secs(), 90);
            scan.phase = Phase::Escalate;
            assert_ne!(clock(&scan), clock(&scan), "a scan that went on");
        }
    }

    #[test]
    fn a_report_that_could_not_be_written_fails_the_scan() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.phase = Phase::Report;
        scan.set_report(Err("the store is unreadable".to_owned()), Lang::En);
        assert_eq!(
            scan.phase,
            Phase::Failed("the store is unreadable".to_owned())
        );
    }

    #[test]
    fn tool_cards_list_the_scan_tools_with_their_arguments_in_order() {
        let defs = [
            ToolDef::new("other", "", serde_json::json!({})),
            ToolDef::new(
                "finding_add",
                "",
                serde_json::json!({
                    "properties": { "title": { "type": "string" } }, "required": ["title"]
                }),
            ),
            ToolDef::new("list_requests", "", serde_json::json!({ "properties": {} })),
        ];
        let cards = tool_cards(&defs);
        // Only the scan's tools, in the scan's order; a missing one is left out.
        assert!(cards.ends_with("- list_requests({})\n- finding_add({ title: string })"));
        assert!(!cards.contains("other"));
        assert!(cards.starts_with("도구 인자 형태"));
    }

    #[test]
    fn tool_cards_go_under_a_prompt_once_the_app_set_them() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        assert_eq!(scan.with_cards("prompt"), "prompt");
        scan.set_tool_cards("- cards".to_owned());
        assert_eq!(scan.with_cards("prompt"), "prompt\n\n- cards");
    }

    #[test]
    fn an_unanswered_phase_is_a_warning() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.unanswered("auth", None);
        scan.unanswered("discovery", Some("API Error: 429".to_owned()));
        assert_eq!(scan.warnings, 2);
    }

    #[test]
    fn a_worker_the_api_cut_off_gets_another_and_the_pool_slows_down() {
        let mut scan = run_with_workers(&[]);
        scan.tabs = vec![ScanTab {
            url: "http://a.test/one".into(),
            status: TabStatus::Inspecting,
            findings: 0,
        }];
        scan.pool = vec![failed_turn(
            "http://a.test/one",
            0,
            "API Error: Request rejected (429) · [1302][Rate limit reached]",
        )];
        scan.reap_pool();
        assert_eq!(
            queued(&scan),
            [("http://a.test/one".to_owned(), 1)],
            "the page is queued for one more worker"
        );
        assert_eq!(scan.tabs[0].status, TabStatus::Opening);
        assert_eq!(scan.warnings, 1);
        assert_eq!(scan.parallel, MAX_PARALLEL / 2);
        assert!(scan.pause_until.is_some());
    }

    #[test]
    fn a_second_cut_off_worker_is_the_last_one() {
        let mut scan = run_with_workers(&[]);
        scan.tabs = vec![ScanTab {
            url: "http://a.test/one".into(),
            status: TabStatus::Inspecting,
            findings: 0,
        }];
        scan.pool = vec![failed_turn("http://a.test/one", 1, "API Error: 429")];
        scan.reap_pool();
        assert!(scan.queue.is_empty());
        assert_eq!(scan.tabs[0].status, TabStatus::Failed);
        assert_eq!(scan.warnings, 1);
    }

    #[test]
    fn a_worker_the_scan_stopped_is_not_started_again_and_is_not_a_warning() {
        let mut scan = run_with_workers(&[]);
        scan.tabs = vec![ScanTab {
            url: "http://a.test/one".into(),
            status: TabStatus::Inspecting,
            findings: 0,
        }];
        let mut stopped = failed_turn(
            "http://a.test/one",
            0,
            "The worker was stopped at its 360s time cap",
        );
        stopped.stopped = true;
        scan.pool = vec![stopped];
        scan.reap_pool();
        assert!(scan.queue.is_empty());
        assert_eq!(scan.tabs[0].status, TabStatus::Failed);
        assert_eq!(scan.warnings, 0);
    }

    #[test]
    fn a_message_the_model_refused_gets_no_second_worker() {
        let refusal = || AgentEvent::Refusal(Refusal::default());
        let failed = |why: &str| AgentEvent::Unfinished(why.to_owned());
        let busy = "API Error: 529";
        for (events, tries) in [
            (vec![failed(busy)], 1),
            (vec![failed("the model declined this request")], 0),
            (vec![refusal(), failed("Claude Code gave no reason")], 0),
            // Another model went on, and its server failed later.
            (
                vec![refusal(), AgentEvent::Text("I look".into()), failed(busy)],
                1,
            ),
        ] {
            let mut scan = run_with_workers(&[]);
            let mut turn = failed_turn("http://a.test/one", 0, "");
            let told = format!("{events:?}");
            scan.apply_events(&mut turn, events);
            scan.pool = vec![turn];
            scan.reap_pool();
            assert_eq!(queued(&scan).len(), tries, "{told}");
        }
    }

    #[test]
    fn a_cut_off_worker_with_another_cause_keeps_the_pool_size() {
        let mut scan = run_with_workers(&[]);
        scan.pool = vec![failed_turn(
            "http://a.test/one",
            0,
            "Claude Code turn failed: max_turns",
        )];
        scan.reap_pool();
        assert_eq!(scan.parallel, MAX_PARALLEL);
        assert_eq!(queued(&scan).len(), 1);
    }

    #[test]
    fn rate_limits_are_recognized_by_their_status_and_words() {
        assert!(is_rate_limited(
            "API Error: Request rejected (429) · [1302][Rate limit reached for requests]"
        ));
        assert!(is_rate_limited(
            "API Error: 529 [1305][The service may be temporarily overloaded"
        ));

        assert!(!is_rate_limited("Claude Code turn failed: max_turns"));
    }

    fn captured(id: &str, method: &str, url: &str, status: Option<u16>) -> CapturedRequest {
        CapturedRequest {
            url: url.to_owned(),
            method: method.to_owned(),
            status,
            request_id: id.to_owned(),
            resource_type: "XHR".to_owned(),
            is_call: true,
            body: None,
            response_acao: None,
            authorization: None,
            has_cookie: false,
            content_type: None,
            request_content_type: None,
            cache_poison_relevant: false,
            response_proxy: false,
            initiator: None,
            moved_to: None,
            endless: false,
            tab_id: None,
            server_action: false,
            let_go: Default::default(),
        }
    }

    #[test]
    fn a_probe_is_told_the_ids_of_its_endpoint_with_a_successful_one_first() {
        let store = [
            captured("r1", "GET", "http://a.test/api/orders?id=1", Some(403)),
            captured("r2", "POST", "http://a.test/api/orders", Some(401)),
            captured("r3", "GET", "http://a.test/api/orders?id=2", Some(200)),
            captured("r4", "GET", "http://a.test/other", Some(200)),
        ];
        // The same URL wins over the same path.
        assert_eq!(
            captures_of("GET", "http://a.test/api/orders?id=1", &store)
                .iter()
                .map(|request| request.request_id.as_str())
                .collect::<Vec<_>>(),
            ["r1"]
        );
        // No capture has that query, so the path's captures stand in, successful first.
        let note = capture_note("get", "http://a.test/api/orders?id=9", &store);
        assert!(note.contains("r3 (HTTP 200), r1 (HTTP 403)"), "{note}");
        assert!(!note.contains("r2"), "another method: {note}");
        assert!(!note.contains("r4"), "another path: {note}");
    }

    #[test]
    fn a_probe_of_an_endpoint_nothing_captured_is_told_to_look() {
        let note = capture_note("GET", "http://a.test/none", &[]);
        assert!(note.starts_with("이 요청은 아직 캡처되지 않았다."));
    }

    #[test]
    fn a_worker_told_its_tab_does_not_look_for_it_and_makes_no_refused_calls() {
        let told = worker_prompt(Some(3), "http://a.test/x", false);
        assert!(
            told.starts_with("탭 t3 이 이 페이지다(URL http://a.test/x)."),
            "{told}"
        );
        assert!(told.contains(r#"list_requests({tab:"t3"})"#), "{told}");
        assert!(!told.contains("browser_tabs("));
        assert!(!told.contains("ui_crawl({"));
        let untold = worker_prompt(None, "http://a.test/x", false);
        assert!(untold.contains("browser_tabs("));
    }

    #[test]
    fn the_scope_of_the_discovery_prompt_is_the_one_the_app_set() {
        for (target, scope) in [
            ("http://127.0.0.1:8099/shop", "localhost:8099"),
            ("http://localhost/shop", "localhost:80"),
            ("localhost", "localhost:80"),
            ("https://shop.a.test/x", "a.test"),
        ] {
            let mut scan = ScanRun::new(target, 4, "full");
            let mut asked = String::new();
            scan.start_discovery(&mut |prompt: &str| {
                asked = prompt.to_owned();
                Err(String::from("no CLI in a test"))
            });
            let hosts = asked.split_once("scope_set({ hosts: [\"").unwrap().1;
            let host = hosts.split('"').next().unwrap();
            assert_eq!(host, scope, "{target}");
        }
    }

    #[test]
    fn a_red_team_scan_asks_for_every_page_and_says_how_many_the_limit_kept_out() {
        // A number in the pages field, and `all`.
        for (typed, limit) in [(Some(3), 3), (None, 200)] {
            let mut scan = ScanRun::new("http://a.test/", typed, "full");
            let mut asked = String::new();
            scan.start_discovery(&mut |prompt: &str| {
                asked = prompt.to_owned();
                Err(String::from("no CLI in a test"))
            });
            assert!(asked.contains("최대 200개"), "{asked}");
            let mut turn = turn_with(None, Instant::now());
            turn.done = true;
            let pages: Vec<String> = (0..250).map(|n| format!("http://a.test/p/{n}")).collect();
            turn.outcome.final_text = json!(pages).to_string();
            scan.turn = Some(turn);
            scan.phase = Phase::Discovery;
            scan.pump(&mut |_: &str| Err(String::from("no CLI in a test")), &[]);
            assert_eq!(scan.links.len(), limit);
            scan.start_report();
            // The other note is about the session that did not start.
            let left = 250 - limit;
            assert_eq!(
                scan.notes(Lang::En)[0],
                format!(
                    "Pages found and not opened: {left}. The page limit is {limit}. You can change it in the pages field."
                )
            );
        }
    }

    #[test]
    fn a_page_worker_starts_once_the_app_opened_its_tab() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.phase = Phase::Workers;
        scan.tabs = vec![ScanTab {
            url: "http://a.test/one".into(),
            status: TabStatus::Opening,
            findings: 0,
        }];
        scan.queue.push_back(Job::new("http://a.test/one".into()));
        let asked = std::cell::RefCell::new(Vec::new());
        let mut spawn = |prompt: &str| {
            asked.borrow_mut().push(prompt.to_owned());
            Err(String::from("no CLI in a test"))
        };
        scan.pump_pool(&mut spawn, &|| &[]);
        assert!(asked.borrow().is_empty(), "the tab is not open yet");
        scan.tab_opened("http://a.test/one", Some(4));
        scan.pump_pool(&mut spawn, &|| &[]);
        assert!(asked.borrow()[0].starts_with("탭 t4 이 이 페이지다"));
    }

    #[test]
    fn a_page_whose_tab_did_not_open_is_dropped_with_a_warning() {
        let mut scan = ScanRun::new("http://a.test/", 4, "readonly");
        scan.tabs = vec![ScanTab {
            url: "http://a.test/one".into(),
            status: TabStatus::Opening,
            findings: 0,
        }];
        scan.queue.push_back(Job::new("http://a.test/one".into()));
        scan.tab_opened("http://a.test/one", None);
        assert!(scan.queue.is_empty());
        assert_eq!(scan.tabs[0].status, TabStatus::Failed);
        assert_eq!(scan.warnings, 1);
    }
}

#[cfg(test)]
mod api_scan_tests {
    use rstest::rstest;

    use super::*;

    #[test]
    fn a_start_that_cannot_ask_does_not_explore_a_lab_host_off_loopback() {
        let _lab = lab_hosts_for_test(&[LAB_OFF_LOOPBACK]);
        let mut scan = ScanRun::api_scan(LAB_OFF_LOOPBACK, 3);
        scan.set_explore(true, false);
        assert!(!scan.explores());
    }

    #[test]
    fn a_yes_explores_a_lab_host_off_loopback() {
        let _lab = lab_hosts_for_test(&[LAB_OFF_LOOPBACK]);
        let mut scan = ScanRun::api_scan(LAB_OFF_LOOPBACK, 3);
        scan.set_explore(true, true);
        assert!(scan.explores());
    }

    const TARGET: &str = "https://shop.example.test/";

    #[test]
    fn red_team_watch_follows_only_the_live_page_worker_without_exploring() {
        let mut scan = ScanRun::new(TARGET, 1, "readonly");
        scan.tab_opened(TARGET, Some(7));
        scan.phase = Phase::Workers;
        assert!(!scan.watch_running(7));
        scan.pool.push(live_turn(TARGET));
        assert!(scan.watch_running(7));
        assert!(!scan.watch_running(8));
        assert!(!scan.explores() && !scan.share.active());
        scan.phase = Phase::ProbeWorkers;
        assert!(!scan.watch_running(7));
        scan.phase = Phase::Workers;
        scan.pool[0].stopped = true;
        assert!(!scan.watch_running(7));
    }

    #[test]
    fn cursor_shots_keep_the_watched_worker_live_without_spawning_a_session() {
        let mut scan = ScanRun::ui_shot_agents(TARGET, &[(1, 0), (0, 0)], 7);
        let now = Instant::now();
        let mut spawned = 0;
        for action in [Some("clicking"), None, Some("typing")] {
            scan.ui_shot_cursor(now, action);
            assert!(pump(&mut scan, &mut spawned).is_empty());
            assert!(scan.running() && scan.watch_running(7));
            assert!(!scan.watch_running(8));
            assert_eq!(scan.ui_shot_time, Some(now));
            assert_eq!(shown_agent(&scan.agents(), None).unwrap().tab, 7);
            assert_eq!(scan.thinking(7), action.is_none().then_some("thinking"));
        }
        assert_eq!(spawned, 0);
    }

    /// Pumps `scan` with a spawner that counts the sessions it was asked for and
    /// starts none.
    fn pump(scan: &mut ScanRun, spawned: &mut usize) -> Vec<ScanAction> {
        let mut spawn = |_: &str| -> Result<AgentSession, String> {
            *spawned += 1;
            Err("no session in a test".to_owned())
        };
        scan.pump(&mut spawn, &[])
    }

    /// An API scan whose target tab is open at index 3 and whose links were asked for.
    fn asked_for_links() -> ScanRun {
        let mut scan = ScanRun::api_scan(TARGET, 4);
        let mut spawned = 0;
        pump(&mut scan, &mut spawned);
        scan.tab_opened(TARGET, Some(3));
        pump(&mut scan, &mut spawned);
        scan
    }

    #[test]
    fn a_red_team_scan_keeps_its_purpose() {
        assert_eq!(
            ScanRun::new(TARGET, 5, "full").purpose(),
            ScanPurpose::RedTeam
        );
    }

    #[test]
    fn an_api_scan_is_read_only() {
        let scan = ScanRun::api_scan(TARGET, 5);
        assert_eq!(
            (scan.purpose(), scan.intensity()),
            (ScanPurpose::ApiScan, "readonly")
        );
    }

    #[test]
    fn an_api_scan_starts_by_opening_the_target_tab() {
        let mut scan = ScanRun::api_scan(TARGET, 5);
        let mut spawned = 0;
        assert_eq!(
            pump(&mut scan, &mut spawned),
            [ScanAction::OpenTab(TARGET.to_owned())]
        );
    }

    #[test]
    fn an_api_scan_asks_for_the_links_once_the_target_tab_is_open() {
        let mut scan = ScanRun::api_scan(TARGET, 5);
        let mut spawned = 0;
        pump(&mut scan, &mut spawned);
        let before = pump(&mut scan, &mut spawned);
        scan.tab_opened(TARGET, Some(3));
        scan.start_page_loaded();
        let asked = pump(&mut scan, &mut spawned);
        let again = pump(&mut scan, &mut spawned);
        assert_eq!(
            (before, asked, again),
            (vec![], vec![ScanAction::CollectLinks(3)], vec![])
        );
    }

    fn hangul(text: &str) -> bool {
        text.chars().any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c))
    }

    #[rstest]
    #[case::public("https://shop.example.test/", "Writes are held while the scan runs.")]
    #[case::local("http://127.0.0.1:8120/", "Local target. Writes go through.")]
    fn the_fence_line_of_an_api_scan_is_english(#[case] target: &str, #[case] line: &str) {
        let mut scan = ScanRun::api_scan(target, 3);
        let mut spawned = 0;
        pump(&mut scan, &mut spawned);
        assert_eq!(
            scan.log.first().map(|first| first.text.as_str()),
            Some(line)
        );
    }

    #[test]
    fn the_fence_line_of_a_red_team_scan_is_english() {
        let mut scan = ScanRun::new(TARGET, 3, "probe");
        let mut spawned = 0;
        pump(&mut scan, &mut spawned);
        let lines: Vec<&str> = scan.log.iter().map(|line| line.text.as_str()).collect();
        assert!(
            scan.fenced() && !lines.is_empty() && !lines.iter().any(|line| hangul(line)),
            "{lines:?}"
        );
    }

    #[test]
    fn links_open_the_pages_of_the_site_but_not_the_target_again() {
        let mut scan = asked_for_links();
        scan.set_links(
            r#"["https://shop.example.test/","https://shop.example.test/cart","https://other.test/x","https://shop.example.test/logo.png","https://shop.example.test/me"]"#,
        );
        let mut spawned = 0;
        assert_eq!(
            pump(&mut scan, &mut spawned),
            [
                ScanAction::OpenTab("https://shop.example.test/cart".to_owned()),
                ScanAction::OpenTab("https://shop.example.test/me".to_owned()),
            ]
        );
    }

    /// The tabs that a scan of `target` without a worker opens when its page has links that read
    /// like they take something away among others, and what it says of those.
    fn watched(target: &str) -> (Vec<String>, Vec<String>) {
        let mut scan = ScanRun::api_scan(target, 9);
        let paths = [
            "cart",
            "cart/clear",
            "list.php?mode=del&id=7",
            "list.php?mode=del&id=8",
            "list.php?mode=cancel&id=7",
            "orders?status=cancelled",
            "me",
        ];
        let links: Vec<String> = paths.map(|path| format!("{target}{path}")).to_vec();
        let links = serde_json::to_string(&links).unwrap();
        let mut spawned = 0;
        let mut actions = pump(&mut scan, &mut spawned);
        scan.tab_opened(target, Some(3));
        scan.links_collected(3, &links);
        actions.extend(pump(&mut scan, &mut spawned));
        let opened = actions.into_iter().map(|action| match action {
            ScanAction::OpenTab(url) => url,
            other => panic!("{other:?}"),
        });
        let opened = opened.collect();
        assert!(!scan.explores());
        let told = scan.takes().map(|(url, page)| format!("{url} on {page}"));
        let told = told.collect();
        (opened, told)
    }

    #[test]
    fn a_scan_that_only_watches_opens_no_link_that_takes_something_away() {
        let on = |paths: &[&str]| -> Vec<String> {
            paths.iter().map(|path| format!("{TARGET}{path}")).collect()
        };
        let (opened, told) = watched(TARGET);
        assert_eq!(opened, on(&["", "cart", "orders?status=cancelled", "me"]));
        // One for each row of the report: the second `mode=del` has the same.
        let left_out = on(&[
            "cart/clear",
            "list.php?mode=cancel&id=7",
            "list.php?mode=del&id=7",
        ]);
        let told_of = |url: &String| format!("{url} on {TARGET}");
        assert_eq!(told, left_out.iter().map(told_of).collect::<Vec<_>>());
        // On this computer such a page is one of those to look at.
        let (opened, told) = watched("http://127.0.0.1:8099/");
        assert_eq!(told, [""; 0]);
        let clears = |url: &String| url.ends_with("/cart/clear");
        assert!(opened.iter().any(clears), "{opened:?}");
        // On the user's own site a filter is a page too, also for a scan that explores it.
        let _own = own_hosts_for_test(&["notes.own-site.test"]);
        let site = "https://notes.own-site.test/";
        let (opened, told) = watched(site);
        let pages = ["", "cart", "orders?status=cancelled", "me"];
        assert_eq!(opened, pages.map(|path| format!("{site}{path}")));
        assert_eq!(told.len(), left_out.len(), "{told:?}");
        for (target, wide) in [(site, false), (TARGET, true)] {
            let mut scan = ScanRun::api_scan(target, 9);
            scan.explore = true;
            assert_eq!(scan.holds_wide(), wide, "{target}");
        }
    }

    #[test]
    fn links_are_cut_to_the_page_budget_with_the_target_first() {
        let mut scan = ScanRun::api_scan(TARGET, 2);
        scan.set_links(r#"["https://shop.example.test/a","https://shop.example.test/b"]"#);
        assert_eq!(
            scan.links,
            [TARGET.to_owned(), "https://shop.example.test/a".to_owned()]
        );
    }

    #[rstest]
    #[case::typed_with_a_slash("http://127.0.0.1:8120/")]
    #[case::typed_without_a_slash("http://127.0.0.1:8120")]
    #[case::typed_without_a_scheme("127.0.0.1:8120")]
    fn an_anchor_on_the_target_is_not_a_second_page(#[case] target: &str) {
        let mut scan = ScanRun::api_scan(target, 8);
        scan.set_links(r##"["http://127.0.0.1:8120/#archive","http://127.0.0.1:8120/#/cart"]"##);
        let start = scan.target().to_owned();
        assert_eq!(
            scan.links,
            [start, "http://127.0.0.1:8120/#/cart".to_owned()]
        );
    }

    #[test]
    fn a_page_with_no_links_leaves_the_target_alone() {
        let mut scan = asked_for_links();
        scan.set_links("");
        let mut spawned = 0;
        let opened = pump(&mut scan, &mut spawned);
        assert_eq!(
            (opened, scan.links.clone()),
            (vec![], vec![TARGET.to_owned()])
        );
    }

    #[test]
    fn an_api_scan_never_starts_a_session() {
        let mut scan = asked_for_links();
        scan.set_links(r#"["https://shop.example.test/cart"]"#);
        let mut spawned = 0;
        pump(&mut scan, &mut spawned);
        scan.tab_opened("https://shop.example.test/cart", Some(4));
        for _ in 0..3 {
            pump(&mut scan, &mut spawned);
        }
        assert_eq!(spawned, 0);
    }

    #[test]
    fn an_api_scan_goes_to_its_report_when_the_traffic_settles() {
        let mut scan = asked_for_links();
        scan.set_links("");
        let mut spawned = 0;
        pump(&mut scan, &mut spawned);
        let settled = scan.api_settled(Instant::now() + QUIET_CAP, 0);
        scan.start_report();
        assert_eq!(
            (settled, pump(&mut scan, &mut spawned), scan.tabs[0].status),
            (true, vec![ScanAction::ExportReport], TabStatus::Done)
        );
    }

    #[test]
    fn an_api_scan_whose_target_tab_fails_goes_to_its_report() {
        let mut scan = ScanRun::api_scan(TARGET, 5);
        let mut spawned = 0;
        pump(&mut scan, &mut spawned);
        scan.tab_opened(TARGET, None);
        assert_eq!(pump(&mut scan, &mut spawned), [ScanAction::ExportReport]);
    }

    #[test]
    fn a_stopped_api_scan_writes_its_report() {
        let mut scan = asked_for_links();
        scan.stop();
        let mut spawned = 0;
        pump(&mut scan, &mut spawned);
        assert_eq!(pump(&mut scan, &mut spawned), [ScanAction::ExportReport]);
    }

    mod quiet {
        use super::*;

        fn after(start: Instant, millis: u64) -> Instant {
            start + Duration::from_millis(millis)
        }

        #[test]
        fn is_not_settled_before_three_seconds() {
            let start = Instant::now();
            let mut quiet = Quiet::new(start);
            assert!(!quiet.settled(after(start, 2_900), 0, false));
        }

        #[test]
        fn is_settled_after_three_seconds_of_still_traffic() {
            let start = Instant::now();
            let mut quiet = Quiet::new(start);
            quiet.settled(after(start, 500), 4, false);
            assert!(quiet.settled(after(start, 3_000), 4, false));
        }

        #[test]
        fn new_calls_start_the_two_quiet_seconds_again() {
            let start = Instant::now();
            let mut quiet = Quiet::new(start);
            quiet.settled(after(start, 2_500), 4, false);
            let early = quiet.settled(after(start, 4_000), 4, false);
            let late = quiet.settled(after(start, 4_500), 4, false);
            assert_eq!((early, late), (false, true));
        }

        #[test]
        fn a_tab_that_has_not_opened_holds_it_until_the_cap() {
            let start = Instant::now();
            let mut quiet = Quiet::new(start);
            let held = quiet.settled(after(start, 10_000), 0, true);
            let capped = quiet.settled(after(start, 30_000), 0, true);
            assert_eq!((held, capped), (false, true));
        }

        #[test]
        fn traffic_that_never_stops_ends_at_the_cap() {
            let start = Instant::now();
            let mut quiet = Quiet::new(start);
            let mut settled = Vec::new();
            for (step, millis) in [(1, 29_000), (2, 29_900), (3, 30_000)] {
                settled.push(quiet.settled(after(start, millis), step, false));
            }
            assert_eq!(settled, [false, false, true]);
        }

        #[test]
        fn a_tab_that_opens_later_starts_the_cap_again() {
            let start = Instant::now();
            let mut quiet = Quiet::new(start);
            quiet.restart(after(start, 20_000));
            let held = quiet.settled(after(start, 31_000), 0, true);
            let capped = quiet.settled(after(start, 50_000), 0, true);
            assert_eq!((held, capped), (false, true));
        }
    }

    #[rstest]
    #[case::public_host("https://shop.example.com/", true)]
    #[case::public_ip("http://93.184.216.34/", true)]
    #[case::no_scheme("shop.example.com", true)]
    #[case::loopback_ip("http://127.0.0.1:8080/", false)]
    #[case::localhost("http://localhost:3000/", false)]
    #[case::lan_ip("http://192.168.0.5:3000/", false)]
    #[case::private_ten("http://10.1.2.3/", false)]
    #[case::single_label("http://intranet/", false)]
    #[case::mdns_name("http://printer.local/", false)]
    fn the_write_fence_is_held_for_a_public_host_only(#[case] target: &str, #[case] held: bool) {
        assert_eq!(holds_write_fence(target), held);
    }

    #[test]
    fn a_red_team_scan_never_holds_the_write_fence() {
        assert!(!ScanRun::new("https://shop.example.com/", 5, "full").holds_fence());
    }

    mod explore {
        use serde_json::json;

        use super::*;
        use crate::agent::PermissionAsk;

        const LAB: &str = "http://127.0.0.1:8099/";

        fn lab_page(n: usize) -> String {
            format!("{LAB}p{n}")
        }

        /// An exploring API scan of the lab whose target tab is open at index 0 and
        /// whose links were asked for.
        fn exploring(pages: impl Into<Option<u32>>) -> ScanRun {
            let mut scan = ScanRun::api_scan(LAB, pages);
            scan.set_explore(true, false);
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(LAB, Some(0));
            pump(&mut scan, &mut spawned);
            scan
        }

        /// The app's answer to [`ScanAction::ReadSource`] when the scripts name no call.
        fn nothing_in_the_scripts(scan: &mut ScanRun) {
            scan.analysts_ended("Source analyst", Default::default());
        }

        #[test]
        fn a_script_that_a_page_loaded_after_the_analyst_read_it_has_no_mark() {
            let mut scan = exploring(2);
            // The report masks the second name: it looks like an address of e-mail.
            let urls = ["admin.js", "admin@2.1.min.js"].map(|name| format!("{LAB}js/{name}"));
            scan.pieces.extend(urls.clone());
            scan.site_calls.fetched(&urls);
            let load = |id: &str, url: &str, kind: &str| StoredRequest {
                request_id: id.to_owned(),
                url: url.to_owned(),
                method: "GET".to_owned(),
                resource_type: kind.to_owned(),
                mime_type: Some("text/javascript".to_owned()),
                status: Some(200),
                completed_at: Some(9),
                response_body: Some("a()".to_owned()),
                ..StoredRequest::default()
            };
            let none = std::collections::HashSet::new();
            let fetched = [load("1", &urls[0], "Fetch"), load("2", &urls[1], "Fetch")];
            scan.site_calls.read(&fetched, LAB, 0, &none);
            let call = |path: &str, script: &str| SourceEndpoint {
                method: "GET".to_owned(),
                url: format!("{LAB}{path}"),
                script: script.to_owned(),
                ..SourceEndpoint::default()
            };
            let answers = Answers {
                calls: vec![call("api/admin", &urls[0]), call("api/roles", &urls[1])],
                ..Answers::default()
            };
            let marks = |scan: &ScanRun| -> Vec<bool> {
                let calls = scan.analysis.calls.iter();
                calls.map(|call| call.unloaded).collect()
            };
            scan.analysts_ended("Source analyst", answers);
            assert_eq!(marks(&scan), [true, true]);
            assert!(!scan.analysis.calls[1].script.contains("admin@2.1"));
            let loaded = load("3", &urls[0], "Script");
            scan.site_calls.read(&[loaded], LAB, 0, &none);
            scan.start_report();
            assert_eq!(marks(&scan), [false, true]);
        }

        /// What one model call reports before its tool call: `input` tokens in.
        fn usage(input: u64, output: u64) -> AgentEvent {
            AgentEvent::Usage(Usage {
                input,
                output,
                ..Usage::default()
            })
        }

        fn action(tool: &str, url: &str) -> Vec<AgentEvent> {
            vec![
                usage(1_000, 50),
                AgentEvent::ToolCall(
                    "Bash".to_owned(),
                    json!({ "command": format!("revb call {tool} '{{\"tab\":\"t0\",\"ref\":\"r1\"}}'") }),
                ),
                AgentEvent::ToolResult(
                    "Bash".to_owned(),
                    format!("clicked r1\n\n--- snapshot ---\nurl: {url}\ntitle: x\n"),
                ),
            ]
        }

        #[test]
        fn the_explore_queue_takes_the_pages_value_with_the_target_first() {
            let mut scan = exploring(8);
            let links: Vec<String> = (1..10).map(lab_page).collect();
            scan.set_links(&serde_json::to_string(&links).unwrap());
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            let mut expected = vec![LAB.to_owned()];
            expected.extend((1..8).map(lab_page));
            assert_eq!(queued(&scan), expected);
        }

        /// [`exploring`] with a share of its own running, as the app starts one.
        fn sharing(pages: impl Into<Option<u32>>) -> ScanRun {
            let scan = exploring(pages);
            scan.share.start();
            scan
        }

        fn queued(scan: &ScanRun) -> Vec<String> {
            scan.queue.iter().map(|job| job.url.clone()).collect()
        }

        fn links(pages: &[String]) -> String {
            serde_json::to_string(pages).unwrap()
        }

        fn shape(url: &str) -> String {
            shape_of(url).unwrap()
        }

        /// The overlap of 2026-12-11: the target and its `#archive` anchor were two
        /// pages, so two workers pressed the same four buttons in the same second.
        #[test]
        fn the_replayed_overlap_gives_the_target_one_worker() {
            let mut scan = sharing(8);
            scan.set_links(&links(&[format!("{LAB}#archive")]));
            let mut spawned = 0;
            let opened = pump(&mut scan, &mut spawned);
            pump(&mut scan, &mut spawned);
            assert_eq!((opened, spawned), (Vec::new(), 1));
        }

        #[test]
        fn an_exploring_scan_opens_tabs_only_for_its_workers() {
            let mut scan = sharing(8);
            scan.set_links(&links(&(1..8).map(lab_page).collect::<Vec<_>>()));
            let mut spawned = 0;
            assert_eq!(
                pump(&mut scan, &mut spawned),
                (1..5)
                    .map(|n| ScanAction::OpenTab(lab_page(n)))
                    .collect::<Vec<_>>()
            );
        }

        #[test]
        fn a_tab_whose_worker_ended_reads_its_links_then_loads_the_next_page() {
            let mut scan = sharing(8);
            scan.set_links(&links(&[lab_page(1)]));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            // The target's worker ran and ended. Page 1's tab is still opening.
            scan.queue.retain(|job| job.url != LAB);
            let mut turn = live_turn(LAB);
            turn.done = true;
            scan.pool.push(turn);
            let collect = pump(&mut scan, &mut spawned);
            scan.links_collected(0, &links(&[lab_page(2), format!("{}#top", lab_page(2))]));
            let load = pump(&mut scan, &mut spawned);
            assert_eq!(
                (collect, load),
                (
                    vec![ScanAction::CollectLinks(0)],
                    vec![ScanAction::LoadInTab(0, lab_page(2))]
                )
            );
        }

        #[test]
        fn found_links_grow_the_queue_once_per_page_shape() {
            let mut scan = sharing(8);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.collecting.insert(0);
            let found = [
                format!("{LAB}item/1"),
                format!("{LAB}item/2"),
                LAB.to_owned(),
                "https://elsewhere.test/".to_owned(),
            ];
            scan.links_collected(0, &links(&found));
            assert_eq!(queued(&scan), [LAB.to_owned(), format!("{LAB}item/1")]);
        }

        #[test]
        fn the_queue_stops_at_the_pages_value() {
            let mut scan = sharing(3);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.collecting.insert(0);
            scan.links_collected(0, &links(&(1..6).map(lab_page).collect::<Vec<_>>()));
            assert_eq!(scan.queue.len(), 3);
        }

        #[test]
        fn links_of_a_tab_the_scan_did_not_ask_change_nothing() {
            let mut scan = sharing(8);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.links_collected(2, &links(&[lab_page(1)]));
            assert_eq!(queued(&scan), [LAB.to_owned()]);
        }

        #[test]
        fn a_page_another_worker_reached_first_is_skipped() {
            let mut scan = sharing(8);
            scan.set_links(&links(&[lab_page(1)]));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(&lab_page(1), Some(1));
            // The worker of tab 2 pressed its way to page 1 first.
            scan.share
                .with(|ledger| ledger.claim_page(&shape(&lab_page(1)), 2));
            scan.queue.retain(|job| job.url != LAB);
            pump(&mut scan, &mut spawned);
            assert_eq!(
                (spawned, logged(&scan, "another worker has the page")),
                (0, true)
            );
        }

        #[test]
        fn a_press_that_lands_on_another_page_makes_it_the_worker_page() {
            use rever_tools_browser::explore_ledger::PageState;
            let mut scan = sharing(8);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            let mut turn = live_turn(LAB);
            scan.apply_events(&mut turn, action("browser_click", &lab_page(4)));
            assert_eq!(
                scan.share.with(|ledger| ledger.page(&shape(&lab_page(4)))),
                Some(Some(PageState::Exploring(0)))
            );
        }

        #[test]
        fn the_scan_does_not_end_while_links_are_read() {
            let mut scan = sharing(8);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.queue.clear();
            scan.collecting.insert(0);
            let old = Instant::now().checked_sub(QUIET_CAP).unwrap();
            scan.quiet = Some(Quiet::new(old));
            pump(&mut scan, &mut spawned);
            let waiting = scan.phase == Phase::Workers;
            scan.links_collected(0, "");
            pump(&mut scan, &mut spawned);
            nothing_in_the_scripts(&mut scan);
            pump(&mut scan, &mut spawned);
            assert_eq!((waiting, &scan.phase), (true, &Phase::Report));
        }

        /// A sharing scan whose target worker (tab 0) pressed its way to page 1 while
        /// page 1 waited in its own tab (1), which then skipped it.
        fn passed_through_page_one() -> ScanRun {
            let mut scan = sharing(8);
            scan.set_links(&links(&[lab_page(1)]));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            let mut turn = live_turn(LAB);
            scan.apply_events(&mut turn, action("browser_click", &lab_page(1)));
            scan.tab_opened(&lab_page(1), Some(1));
            scan.queue.retain(|job| job.url != LAB);
            pump(&mut scan, &mut spawned);
            turn.done = true;
            scan.pool.push(turn);
            scan
        }

        fn page_state(
            scan: &ScanRun,
            url: &str,
        ) -> Option<rever_tools_browser::explore_ledger::PageState> {
            scan.share.with(|ledger| ledger.page(&shape(url))).flatten()
        }

        #[test]
        fn a_page_a_worker_only_passed_through_waits_again_when_it_ends() {
            use rever_tools_browser::explore_ledger::PageState;
            let mut scan = passed_through_page_one();
            let mut spawned = 0;
            let next = pump(&mut scan, &mut spawned);
            assert_eq!(
                (
                    page_state(&scan, &lab_page(1)),
                    next.contains(&ScanAction::LoadInTab(1, lab_page(1)))
                ),
                (Some(PageState::Waiting), true)
            );
        }

        #[test]
        fn a_page_a_worker_pressed_on_while_passing_is_done_when_it_ends() {
            use rever_tools_browser::explore_ledger::{Outcome, PageState};
            let mut scan = passed_through_page_one();
            let page = shape(&lab_page(1));
            scan.share.with(|ledger| {
                ledger.claim_action(&page, "button \"Go\"", 0, Instant::now());
                ledger.record_action(&page, "button \"Go\"", 0, Outcome::Pressed, &[]);
            });
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            assert_eq!(
                (page_state(&scan, &lab_page(1)), queued(&scan)),
                (Some(PageState::Done(0)), Vec::<String>::new())
            );
        }

        #[test]
        fn the_first_queue_takes_each_page_shape_once() {
            let mut scan = sharing(8);
            scan.set_links(&links(&[format!("{LAB}item/1"), format!("{LAB}item/2")]));
            let mut spawned = 0;
            let opened = pump(&mut scan, &mut spawned);
            assert_eq!(
                (queued(&scan), opened),
                (
                    vec![LAB.to_owned(), format!("{LAB}item/1")],
                    vec![ScanAction::OpenTab(format!("{LAB}item/1"))]
                )
            );
        }

        /// A page of the lab by name: names, not numbers, so no two share a template.
        fn named(name: &str) -> String {
            format!("{LAB}{name}")
        }

        /// A sharing scan whose first link read found no page, whose target worker
        /// ended and whose tab 0 then found `found`. The next pump places them.
        fn found_late(found: &[&str]) -> ScanRun {
            let mut scan = sharing(8);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.queue.retain(|job| job.url != LAB);
            let mut turn = live_turn(LAB);
            turn.done = true;
            scan.pool.push(turn);
            pump(&mut scan, &mut spawned);
            let found: Vec<String> = found.iter().map(|name| named(name)).collect();
            scan.links_collected(0, &links(&found));
            scan
        }

        fn opened(actions: &[ScanAction]) -> Vec<String> {
            actions
                .iter()
                .filter_map(|action| match action {
                    ScanAction::OpenTab(url) => Some(url.clone()),
                    _ => None,
                })
                .collect()
        }

        #[test]
        fn pages_found_after_the_first_read_get_new_tabs_up_to_three() {
            let mut scan = found_late(&["orders", "users", "billing"]);
            let mut spawned = 0;
            let first = pump(&mut scan, &mut spawned);
            let second = pump(&mut scan, &mut spawned);
            assert_eq!(
                (first, second),
                (
                    vec![
                        ScanAction::LoadInTab(0, named("orders")),
                        ScanAction::OpenTab(named("users"))
                    ],
                    vec![ScanAction::OpenTab(named("billing"))]
                )
            );
        }

        #[test]
        fn tabs_still_opening_count_toward_the_cap() {
            let mut scan = found_late(&[
                "orders", "users", "billing", "reports", "team", "admin", "audit",
            ]);
            let mut spawned = 0;
            let opened: Vec<String> = (0..7)
                .flat_map(|_| opened(&pump(&mut scan, &mut spawned)))
                .collect();
            assert_eq!(opened, ["users", "billing", "reports", "team"].map(named));
        }

        #[test]
        fn a_rate_limit_halving_lowers_the_tab_cap() {
            let mut scan = found_late(&["orders", "users", "billing", "reports"]);
            scan.parallel = 2;
            let mut spawned = 0;
            let opened: Vec<String> = (0..4)
                .flat_map(|_| opened(&pump(&mut scan, &mut spawned)))
                .collect();
            assert_eq!(opened, [named("users")]);
        }

        #[test]
        fn a_stopped_scan_opens_no_new_tab() {
            let mut scan = found_late(&["orders", "users", "billing", "reports"]);
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            // The pump goes to the report on a stop before it fills any slot, so the
            // growth step is asked directly, with room left for one more tab.
            scan.stop();
            scan.grow_slots();
            assert_eq!(opened(&scan.explore_actions), Vec::<String>::new());
            let report = pump(&mut scan, &mut spawned);
            assert_eq!(opened(&report), Vec::<String>::new());
        }

        #[test]
        fn after_a_tab_fails_to_open_the_scan_opens_no_more_but_keeps_loading() {
            let mut scan = found_late(&["orders", "users", "billing", "reports", "team"]);
            let mut spawned = 0;
            let first = pump(&mut scan, &mut spawned);
            assert_eq!(opened(&first), [named("users")]);
            scan.tab_opened(&named("users"), None);
            // Tab 0 could not load `orders` either, so it is free for the next page.
            scan.tab_opened(&named("orders"), None);
            let next = pump(&mut scan, &mut spawned);
            let later: Vec<String> = (0..3)
                .flat_map(|_| opened(&pump(&mut scan, &mut spawned)))
                .collect();
            assert_eq!(
                (next, later),
                (vec![ScanAction::LoadInTab(0, named("billing"))], Vec::new())
            );
        }

        #[test]
        fn a_scan_tab_the_user_closed_is_not_replaced() {
            let mut scan = found_late(&["orders", "users", "billing", "reports", "team", "admin"]);
            let mut spawned = 0;
            for _ in 0..4 {
                pump(&mut scan, &mut spawned);
            }
            for (tab, name) in ["users", "billing", "reports", "team"].iter().enumerate() {
                scan.tab_opened(&named(name), Some(tab + 1));
            }
            // The user closed tab 0 while it loaded `orders`.
            scan.tab_lost(&named("orders"));
            let after = pump(&mut scan, &mut spawned);
            assert_eq!(opened(&after), Vec::<String>::new());
            assert!(queued(&scan).contains(&named("admin")));
        }

        /// The model's API says no for a while, and the user closes the tab of a page that waits
        /// for its worker.
        #[test]
        fn a_page_whose_tab_closed_before_its_worker_began_waits_for_another_tab() {
            let mut scan = found_late(&["orders", "users"]);
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(&named("orders"), Some(0));
            scan.tab_opened(&named("users"), Some(1));
            scan.tab_closed(1);
            let next = pump(&mut scan, &mut spawned);
            // Tab 0 is free again after its worker, and takes the page.
            assert_eq!(
                (next, spawned),
                (vec![ScanAction::LoadInTab(0, named("users"))], 1)
            );
            scan.tab_opened(&named("users"), Some(0));
            pump(&mut scan, &mut spawned);
            assert_eq!(spawned, 2);
        }

        /// The user closes the tab of a worker, which the model's API cuts off after `did` its
        /// part of the page. Gives how many sessions began in the new tab, and who has the page.
        fn cut_off_in_a_closed_tab(
            did: impl FnOnce(&mut ExploreLedger, &str),
        ) -> (usize, Option<PageState>) {
            let mut scan = found_late(&["orders", "users"]);
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(&named("orders"), Some(0));
            scan.tab_opened(&named("users"), Some(1));
            scan.queue.clear();
            let page = shape(&named("users"));
            scan.share.with(|ledger| did(ledger, &page));
            let mut turn = live_turn(&named("users"));
            (turn.done, turn.failed) = (true, Some("API Error: 500".to_owned()));
            scan.pool.push(turn);
            scan.tab_closed(1);
            let next = pump(&mut scan, &mut spawned);
            assert_eq!(next, [ScanAction::LoadInTab(0, named("users"))]);
            scan.tab_opened(&named("users"), Some(0));
            scan.pause_until = None;
            pump(&mut scan, &mut spawned);
            let has = scan.share.with(|ledger| ledger.page(&page)).flatten();
            (spawned, has)
        }

        #[test]
        fn a_worker_that_was_cut_off_in_a_closed_tab_begins_again_in_another() {
            use rever_tools_browser::explore_ledger::Outcome;
            let press = |ledger: &mut ExploreLedger, page: &str, by: usize| {
                let (button, pressed) = ("button \"Add\"", Outcome::Pressed);
                ledger.claim_page(page, by);
                ledger.claim_action(page, button, by, Instant::now());
                ledger.record_action(page, button, by, pressed, &[]);
            };
            let again = (1, Some(PageState::Exploring(0)));
            let looked = cut_off_in_a_closed_tab(|ledger, page| {
                ledger.claim_page(page, 1);
            });
            assert_eq!(looked, again);
            let pressed = cut_off_in_a_closed_tab(|ledger, page| press(ledger, page, 1));
            assert_eq!(pressed, again);
            // What another worker did stays done.
            let of_other = cut_off_in_a_closed_tab(|ledger, page| {
                press(ledger, page, 7);
                ledger.finish_page(page, 7);
            });
            assert_eq!(of_other, (0, Some(PageState::Done(7))));
        }

        /// In the app a presser goes through each page. It has no error when its tab is gone.
        #[test]
        fn a_page_goes_on_in_another_tab_when_that_of_its_presser_was_closed() {
            use rever_tools_browser::explore_ledger::Outcome;
            let mut scan = found_late(&["orders", "users"]);
            let walks: std::rc::Rc<std::cell::RefCell<Vec<(usize, String)>>> = Default::default();
            let given = walks.clone();
            scan.set_presser(move |job| {
                given.borrow_mut().push((job.tab, job.url));
                Presser::told(vec![AgentEvent::Done], Vec::new())
            });
            scan.walk_first();
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(&named("orders"), Some(0));
            scan.tab_opened(&named("users"), Some(1));
            let known = scan.pages_progress();
            pump(&mut scan, &mut spawned);
            // Both are at work, and the user closes the second tab after a press.
            let page = shape(&named("users"));
            let (button, pressed) = ("button \"Add\"", Outcome::Pressed);
            scan.share.with(|ledger| {
                ledger.claim_action(&page, button, 1, Instant::now());
                ledger.record_action(&page, button, 1, pressed, &[]);
            });
            scan.tab_closed(1);
            let state = |scan: &ScanRun| scan.share.with(|ledger| ledger.page(&page)).flatten();
            let next = pump(&mut scan, &mut spawned);
            assert_eq!(state(&scan), Some(PageState::Waiting), "{next:?}");
            assert_eq!(queued(&scan), [named("users")]);
            let said = "The tab of users was closed. The page waits for another one";
            assert_eq!(scan.log.iter().filter(|line| line.text == said).count(), 1);
            // No pause, as after an answer of the model's API.
            assert_eq!((scan.pause_until, scan.warnings), (None, 0));

            // The other page is done, so its tab takes the one that waits.
            scan.links_collected(0, "[]");
            scan.tab_lost(&named("users"));
            let next = pump(&mut scan, &mut spawned);
            assert_eq!(next, [ScanAction::LoadInTab(0, named("users"))]);
            scan.tab_opened(&named("users"), Some(0));
            pump(&mut scan, &mut spawned);
            assert_eq!(state(&scan), Some(PageState::Exploring(0)));
            // Once: a page can close its tab by itself.
            scan.tab_closed(0);
            pump(&mut scan, &mut spawned);
            assert_eq!(state(&scan), Some(PageState::Done(0)));
            assert_eq!(queued(&scan), Vec::<String>::new());
            let walked = [(0, "orders"), (1, "users"), (0, "users")];
            let walked = walked.map(|(tab, name)| (tab, named(name)));
            assert_eq!(*walks.borrow(), walked);
            // It counts as one page, and no session of a model began.
            assert_eq!((scan.pages_progress(), spawned), (known, 0));
        }

        /// What the lab answers to a `method` of the tab 7 when it gets too many requests.
        fn refused(method: &str, secs: &str) -> StoredRequest {
            StoredRequest {
                request_id: "429".to_owned(),
                method: method.to_owned(),
                url: format!("{LAB}api/orders"),
                resource_type: "Fetch".to_owned(),
                status: Some(429),
                started_at: crate::app::now_ms(),
                response_headers: Some([("Retry-After".to_owned(), secs.to_owned())].into()),
                tab_id: Some(7),
                ..StoredRequest::default()
            }
        }

        fn hear(scan: &ScanRun, row: &StoredRequest) {
            scan.hear_answers(&[row], &[7].into());
        }

        fn times_said(scan: &ScanRun, text: &str) -> usize {
            scan.log.iter().filter(|line| line.text == text).count()
        }

        #[test]
        fn only_an_answer_to_a_tab_of_the_scan_begins_a_pause() {
            // The scans come first: what is older than its scan begins no pause.
            let scans = || [ScanRun::api_scan(LAB, 1), ScanRun::new(LAB, 1, "full")];
            let scans = [(); 5].map(|()| scans());
            let row = |method| refused(method, "5");
            let elsewhere = StoredRequest {
                tab_id: Some(8),
                ..row("GET")
            };
            let of_nobody = StoredRequest {
                tab_id: None,
                ..row("GET")
            };
            let before = StoredRequest {
                started_at: 1,
                ..row("GET")
            };
            let answers = [
                (row("GET"), true, true),
                // The sessions of a Red Team scan try the limit of a sign-in on purpose.
                (row("POST"), true, false),
                (elsewhere, false, false),
                (of_nobody, false, false),
                (before, false, false),
            ];
            for (scans, (row, api, red_team)) in scans.into_iter().zip(answers) {
                let waits = scans.map(|scan| {
                    hear(&scan, &row);
                    scan.site_pause.is_on()
                });
                assert_eq!(waits, [api, red_team], "{row:?}");
            }
        }

        #[test]
        fn no_page_is_asked_for_while_the_site_wants_a_pause() {
            use ScanAction::{CloseTab, CollectLinks, LoadInTab, OpenTab, RunProbes};
            let mut scan = found_late(&["orders", "users", "billing"]);
            hear(&scan, &refused("GET", "1"));
            let mut spawned = 0;
            let pumped = [(); 2].map(|()| pump(&mut scan, &mut spawned));
            assert_eq!(pumped, [vec![], vec![]]);
            let said = "The site answered HTTP 429. The scan waits 1 s.";
            assert_eq!(times_said(&scan, said), 1);
            // A stop waits for the outcomes of the checks, so these begin whatever the site says.
            let mut actions = vec![CollectLinks(4), RunProbes(Vec::new()), CloseTab(5)];
            scan.hold_pages(&mut actions);
            assert_eq!(actions, [RunProbes(Vec::new()), CloseTab(5)]);

            scan.site_pause.wait(|| false);
            assert_eq!(
                pump(&mut scan, &mut spawned),
                [
                    LoadInTab(0, named("orders")),
                    OpenTab(named("users")),
                    OpenTab(named("billing")),
                    CollectLinks(4),
                ]
            );
            assert_eq!(pump(&mut scan, &mut spawned), []);
        }

        /// The refusal that the tab 7 got in place of the page `url`.
        fn refused_page(url: &str) -> StoredRequest {
            StoredRequest {
                url: url.to_owned(),
                resource_type: "Document".to_owned(),
                ..refused("GET", "1")
            }
        }

        #[test]
        fn a_page_that_the_site_refused_is_loaded_a_second_and_no_third_time() {
            use ScanAction::{CollectLinks, LoadInTab};
            let mut scan = found_late(&["orders", "users"]);
            let walks: std::rc::Rc<std::cell::RefCell<Vec<(usize, String)>>> = Default::default();
            let given = walks.clone();
            scan.set_presser(move |job| {
                // Three without a call in a row would stop the scan.
                let mut did = call_on_tab("browser_snapshot", json!(format!("t{}", job.tab)));
                did.push(AgentEvent::Done);
                given.borrow_mut().push((job.tab, job.url));
                Presser::told(did, Vec::new())
            });
            scan.walk_first();
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            let (orders, users) = (named("orders"), named("users"));
            scan.tab_opened(&orders, Some(0));
            scan.tab_opened(&users, Some(1));

            // The refusal of the first page is known before its presser begins.
            hear(&scan, &refused_page(&orders));
            assert_eq!(pump(&mut scan, &mut spawned), []);
            assert_eq!(queued(&scan), [orders.clone(), users.clone()]);
            scan.site_pause.wait(|| false);
            assert_eq!(
                pump(&mut scan, &mut spawned),
                [LoadInTab(0, orders.clone())]
            );
            assert_eq!(*walks.borrow(), [(1, users.clone())]);
            scan.tab_opened(&orders, Some(0));

            // That of the second one only when it was at work. It had nothing to press.
            hear(&scan, &refused_page(&users));
            assert_eq!(pump(&mut scan, &mut spawned), []);
            assert_eq!(queued(&scan), [orders.clone(), users.clone()]);
            scan.site_pause.wait(|| false);
            assert_eq!(pump(&mut scan, &mut spawned), [LoadInTab(1, users.clone())]);
            scan.tab_opened(&users, Some(1));
            let mut next = pump(&mut scan, &mut spawned);

            // The site refuses both once more: they are done all the same.
            hear(&scan, &refused_page(&orders));
            hear(&scan, &refused_page(&users));
            scan.site_pause.wait(|| false);
            next.extend(pump(&mut scan, &mut spawned));
            assert_eq!(next, [CollectLinks(0), CollectLinks(1)]);
            assert_eq!(queued(&scan), Vec::<String>::new());
            let walked = [(1, &users), (0, &orders), (1, &users)];
            assert_eq!(*walks.borrow(), walked.map(|(tab, url)| (tab, url.clone())));
            let said = format!("The site refused {users} for now. The page is loaded once more.");
            assert_eq!((times_said(&scan, &said), spawned), (1, 0));
        }

        /// What the tab 7 got for the page `url` at `sent`.
        fn page_row(url: &str, status: u16, sent: u64) -> StoredRequest {
            StoredRequest {
                status: Some(status),
                started_at: sent,
                ..refused_page(url)
            }
        }

        /// A presser loads its page again and again, and what a gesture sent is in no list.
        #[test]
        fn a_page_that_was_pressed_gets_no_second_round_of_gestures() {
            let (orders, users) = (named("orders"), named("users"));
            let mut scan = found_late(&["orders", "users"]);
            let now = crate::app::now_ms();
            // The site refuses the second load of one page, and the first one of the other.
            let rows = [
                page_row(&orders, 200, now),
                page_row(&orders, 429, now + 1),
                page_row(&users, 429, now),
            ];
            let jobs: std::rc::Rc<std::cell::RefCell<Vec<PressJob>>> = Default::default();
            let given = jobs.clone();
            scan.set_presser(move |job| {
                let mut did = call_on_tab("browser_snapshot", json!(format!("t{}", job.tab)));
                did.push(AgentEvent::Done);
                given.borrow_mut().push(job);
                Presser::told(did, Vec::new())
            });
            scan.walk_first();
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(&orders, Some(0));
            scan.tab_opened(&users, Some(1));
            pump(&mut scan, &mut spawned);
            scan.hear_answers(&rows.each_ref(), &[7].into());
            pump(&mut scan, &mut spawned);
            scan.site_pause.wait(|| false);
            pump(&mut scan, &mut spawned);
            scan.tab_opened(&orders, Some(0));
            scan.tab_opened(&users, Some(1));
            pump(&mut scan, &mut spawned);
            let jobs = jobs.borrow();
            let jobs = jobs.iter().map(|job| (job.url.clone(), job.again));
            let mut jobs: Vec<_> = jobs.collect();
            jobs.sort();
            let of = |url: &String, again| (url.clone(), again);
            assert_eq!(
                jobs,
                [
                    of(&orders, false),
                    of(&orders, true),
                    of(&users, false),
                    of(&users, false)
                ]
            );
        }

        #[test]
        fn a_page_that_came_after_its_refusal_is_not_loaded_once_more() {
            let mut scan = found_late(&["orders", "users"]);
            pump(&mut scan, &mut 0);
            let orders = named("orders");
            scan.tab_opened(&orders, Some(0));
            let now = crate::app::now_ms();
            let good = page_row(&orders, 200, now + 1);
            let refused = page_row(&orders, 429, now);
            // The rows come in no order.
            scan.hear_answers(&[&good, &refused], &[7].into());
            assert!(scan.site_pause.is_on() && !scan.load_again(&orders));
            scan.hear_answers(&[&page_row(&orders, 503, now + 2)], &[7].into());
            assert!(scan.load_again(&orders));
        }

        /// A sign-in leads to another host, and the row stays at the address of the own site.
        #[test]
        fn a_refusal_of_another_host_behind_a_redirect_begins_no_pause() {
            let behind = |to: &str, kind: &str| StoredRequest {
                url: named("auth/google"),
                resource_type: kind.to_owned(),
                went_to: Some(to.to_owned()),
                ..refused("GET", "5")
            };
            let own = named("late");
            for (to, pauses) in [
                ("https://accounts.other.test/o", false),
                (own.as_str(), true),
            ] {
                for kind in ["Fetch", "Document"] {
                    let mut scan = found_late(&["auth/google"]);
                    let page = named("auth/google");
                    pump(&mut scan, &mut 0);
                    scan.tab_opened(&page, Some(0));
                    hear(&scan, &behind(to, kind));
                    assert_eq!(scan.site_pause.is_on(), pauses, "{to} {kind}");
                    let again = pauses && kind == "Document";
                    assert_eq!(scan.site_pause.refused(&page), again, "{to} {kind}");
                }
            }
            // One that began elsewhere and ended here is an answer of this site.
            let scan = found_late(&["orders"]);
            let from_elsewhere = StoredRequest {
                url: "https://other.test/go".to_owned(),
                ..behind(&own, "Fetch")
            };
            hear(&scan, &from_elsewhere);
            assert!(scan.site_pause.is_on());
        }

        /// A 503 without a word on how long is often one broken thing, as a frame is.
        #[test]
        fn a_broken_frame_is_no_page_that_the_site_refused() {
            for (url, pauses) in [(named("widget"), false), (named("orders"), true)] {
                let mut scan = found_late(&["orders", "users"]);
                pump(&mut scan, &mut 0);
                scan.tab_opened(&named("orders"), Some(0));
                let broken = StoredRequest {
                    response_headers: None,
                    ..page_row(&url, 503, crate::app::now_ms())
                };
                hear(&scan, &broken);
                assert_eq!(scan.site_pause.is_on(), pauses, "{url}");
            }
        }

        #[test]
        fn a_watched_page_whose_tab_was_closed_in_the_pause_is_said_to_have_failed() {
            let mut scan = ScanRun::api_scan(LAB, 2);
            let page = named("orders");
            scan.phase = Phase::Workers;
            scan.show_page(&page);
            scan.tab_opened(&page, Some(1));
            hear(&scan, &refused_page(&page));
            assert!(scan.load_again(&page));
            let status = |scan: &ScanRun| {
                scan.tabs
                    .iter()
                    .find(|tab| tab.url == page)
                    .map(|tab| tab.status)
            };
            assert_eq!(status(&scan), Some(TabStatus::Opening));
            scan.tab_closed(1);
            scan.tab_lost(&page);
            assert_eq!(status(&scan), Some(TabStatus::Failed));
        }

        #[test]
        fn a_refused_page_whose_tab_was_closed_in_the_pause_waits_for_another_tab() {
            let mut scan = found_late(&["orders", "users"]);
            scan.set_presser(|_| Presser::told(vec![AgentEvent::Done], Vec::new()));
            scan.walk_first();
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            let users = named("users");
            scan.tab_opened(&named("orders"), Some(0));
            scan.tab_opened(&users, Some(1));
            pump(&mut scan, &mut spawned);
            hear(&scan, &refused_page(&users));
            pump(&mut scan, &mut spawned);
            scan.tab_closed(1);
            scan.site_pause.wait(|| false);
            let next = pump(&mut scan, &mut spawned);
            assert!(
                next.contains(&ScanAction::LoadInTab(1, users.clone())),
                "{next:?}"
            );
            // What the app says of a load into a closed tab.
            scan.tab_lost(&users);
            scan.links_collected(0, "[]");
            let next = pump(&mut scan, &mut spawned);
            assert_eq!(next, [ScanAction::LoadInTab(0, users.clone())]);
            scan.tab_opened(&users, Some(0));
            pump(&mut scan, &mut spawned);
            let state = scan.share.with(|ledger| ledger.page(&shape(&users)));
            assert_eq!(state.flatten(), Some(PageState::Exploring(0)));
        }

        #[test]
        fn the_start_page_is_loaded_once_more_before_its_links_are_read() {
            use ScanAction::{CollectLinks, LoadInTab};
            let mut scan = ScanRun::api_scan(LAB, 8);
            scan.set_explore(true, false);
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(LAB, Some(0));
            scan.start_page_loaded();
            hear(&scan, &refused_page(LAB));
            assert_eq!(pump(&mut scan, &mut spawned), []);
            // What was read of the refusal says nothing, however long ago the tab opened.
            scan.start_reads.as_mut().unwrap().opened -= SCAN_LINKS_WAIT;
            scan.links_collected(0, "[]");
            assert!(!scan.links_set);
            scan.site_pause.wait(|| false);
            assert_eq!(
                pump(&mut scan, &mut spawned),
                [LoadInTab(0, LAB.to_owned())]
            );
            assert_eq!(pump(&mut scan, &mut spawned), []);

            scan.tab_opened(LAB, Some(0));
            assert_eq!(scan.start_tab_unloaded(), Some(0));
            scan.start_page_loaded();
            // Refused again: its links are read as they are.
            hear(&scan, &refused_page(LAB));
            scan.site_pause.wait(|| false);
            assert_eq!(pump(&mut scan, &mut spawned), [CollectLinks(0)]);
        }

        #[test]
        fn a_scan_that_is_stopped_in_a_pause_ends_at_once() {
            let mut scan = found_late(&["orders", "users"]);
            assert_eq!(scan.may_ask(), Some(true));
            hear(&scan, &refused("GET", "60"));
            let mut spawned = 0;
            assert_eq!(pump(&mut scan, &mut spawned), []);
            assert_eq!(scan.may_ask(), Some(false));
            scan.stop();
            assert_eq!(scan.may_ask(), None);
            let mut pumped = pump(&mut scan, &mut spawned);
            pumped.extend(pump(&mut scan, &mut spawned));
            assert_eq!(pumped, [ScanAction::ExportReport]);
            // Only the time that it waited.
            let notes = scan.notes(Lang::En).concat();
            assert!(notes.contains("Seconds in all: 0."), "{notes}");
        }

        #[test]
        fn a_presser_that_waits_for_the_site_is_not_idle_and_the_scan_not_quiet() {
            let mut scan = found_late(&["orders", "users"]);
            let long_ago = Instant::now().checked_sub(2 * EXPLORE_IDLE).unwrap();
            let presser = Presser::told(Vec::new(), Vec::new());
            let mut waits = Turn::pressing(presser, Job::new(named("orders")), 1);
            // Nobody holds the session of a model.
            let mut session = live_turn(&named("users"));
            (waits.started, session.started) = (long_ago, long_ago);
            scan.pool = vec![waits, session];
            scan.quiet = Some(Quiet::new(long_ago));
            hear(&scan, &refused("GET", "60"));
            pump(&mut scan, &mut 0);
            let left: Vec<_> = scan.pool.iter().map(|turn| turn.url.clone()).collect();
            assert_eq!(left, [Some(named("orders"))]);
            let quiet = scan.quiet.unwrap();
            assert!(quiet.since.elapsed() < QUIET_MIN && quiet.changed.elapsed() < QUIET_STILL);
        }

        #[test]
        fn the_report_says_for_how_long_the_site_wanted_a_pause() {
            let mut scan = ScanRun::api_scan(LAB, 1);
            assert_eq!(scan.notes(Lang::En), Vec::<String>::new());
            // Each one after the pause before it.
            let later = |secs| StoredRequest {
                started_at: u64::MAX - 1,
                ..refused("GET", secs)
            };
            hear(&scan, &later("7"));
            assert_eq!(
                scan.notes(Lang::En),
                [
                    "The site said that it got too many requests (HTTP 429 or 503). Pauses of the scan: 1. Seconds in all: 7. What was asked for at that moment can be missing here."
                ]
            );
            assert_eq!(
                scan.notes(Lang::Ko),
                [
                    "사이트가 요청이 너무 많다고 응답했습니다(HTTP 429 또는 503). 스캔이 쉰 횟수: 1. 쉰 시간: 모두 7초. 그때 요청한 것은 여기에 없을 수 있습니다."
                ]
            );
            for _ in 0..6 {
                hear(&scan, &later("60"));
            }
            let notes = scan.notes(Lang::En).concat();
            assert!(notes.contains("scan: 6. Seconds in all: 300."), "{notes}");
            assert!(
                notes.ends_with(" The site still said so after that and the scan went on."),
                "{notes}"
            );
            pump(&mut scan, &mut 0);
            hear(&scan, &later("60"));
            pump(&mut scan, &mut 0);
            assert_eq!(times_said(&scan, Lang::En.t("scan.log.sitePausesUsed")), 1);
        }

        #[test]
        fn a_tab_opens_while_a_worker_whose_tab_moved_is_at_work() {
            let mut scan = ScanRun::api_scan(LAB, 8);
            scan.set_explore(true, false);
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(LAB, Some(1));
            scan.share.start();
            scan.share.add_worker(1, 1);
            // The user closes the tab in front, so the next tab opens at place 1.
            scan.share.tab_closed(0);
            scan.set_links(&links(&[named("orders")]));
            let first = pump(&mut scan, &mut spawned);
            assert_eq!(opened(&first), [named("orders")]);
            scan.share.add_worker(1, 6);
            scan.tab_opened(&named("orders"), Some(6));
            // Each worker goes on in its own tab, and no call of one is taken for the other's.
            let cut = |scan: &mut ScanRun, page: &str, tab: Value| {
                let mut turn = live_turn(page);
                scan.apply_events(&mut turn, call_on_tab("browser_snapshot", tab));
                turn.done
            };
            let orders = named("orders");
            assert_eq!(
                [json!("t1"), json!(0), json!("t6"), json!(1)].map(|tab| (
                    cut(&mut scan, LAB, tab.clone()),
                    cut(&mut scan, &orders, tab)
                )),
                [(false, true), (false, true), (true, false), (true, false)]
            );
        }

        #[test]
        fn a_late_tab_gets_a_worker_that_claims_its_page() {
            let mut scan = found_late(&["orders", "users"]);
            let mut spawned = 0;
            let first = pump(&mut scan, &mut spawned);
            assert_eq!(opened(&first), [named("users")]);
            scan.tab_opened(&named("users"), Some(1));
            pump(&mut scan, &mut spawned);
            let claim = scan
                .share
                .with(|ledger| ledger.claim_page(&shape(&named("users")), 9));
            assert_eq!(spawned, 1);
            assert!(matches!(claim, Some(PageClaim::Taken(_))), "{claim:?}");
        }

        /// A sharing scan whose target worker ended and whose tab 0 is loading page 2,
        /// with the tabs of page 1 and page 3 still opening (three tabs in all).
        fn loading_page_two() -> ScanRun {
            let mut scan = sharing(8);
            scan.set_links(&links(&[lab_page(1)]));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.queue.retain(|job| job.url != LAB);
            let mut turn = live_turn(LAB);
            turn.done = true;
            scan.pool.push(turn);
            pump(&mut scan, &mut spawned);
            scan.links_collected(0, &links(&[lab_page(2), lab_page(3)]));
            pump(&mut scan, &mut spawned);
            scan
        }

        #[test]
        fn a_scan_tab_that_is_gone_takes_no_more_pages() {
            let mut scan = loading_page_two();
            // A pool of three is full here: no new tab may take the page instead.
            scan.parallel = 3;
            scan.tab_lost(&lab_page(2));
            let mut spawned = 0;
            let next = pump(&mut scan, &mut spawned);
            assert_eq!(
                (next, queued(&scan)),
                (Vec::new(), vec![lab_page(1), lab_page(2), lab_page(3)])
            );
        }

        #[test]
        fn when_every_scan_tab_is_gone_the_pages_left_are_dropped() {
            let mut scan = loading_page_two();
            scan.tab_opened(&lab_page(1), None);
            scan.tab_opened(&lab_page(3), None);
            scan.tab_lost(&lab_page(2));
            assert_eq!(queued(&scan), Vec::<String>::new());
        }

        #[test]
        fn a_page_that_did_not_load_leaves_its_tab_to_the_next_page() {
            let mut scan = loading_page_two();
            // Pages 1 and 3 have tabs opening; this one waits for a free tab.
            scan.queue_page(named("archive"));
            scan.tab_opened(&lab_page(2), None);
            let mut spawned = 0;
            let next = pump(&mut scan, &mut spawned);
            assert_eq!(
                (next, queued(&scan)),
                (
                    vec![ScanAction::LoadInTab(0, named("archive"))],
                    vec![lab_page(1), lab_page(3), named("archive")]
                )
            );
        }

        /// A worker's browser call on the tab `tab`.
        fn call_on_tab(tool: &str, tab: Value) -> Vec<AgentEvent> {
            let args = json!({ "tab": tab, "ref": "r1" });
            vec![
                usage(1_000, 50),
                AgentEvent::ToolCall(
                    "Bash".to_owned(),
                    json!({ "command": format!("revb call {tool} '{args}'") }),
                ),
            ]
        }

        #[test]
        fn a_worker_that_names_a_tab_not_its_own_is_cut() {
            // The target's worker has the tab t0, at place 2.
            let mut scan = sharing(8);
            scan.share.add_worker(2, 0);
            let cut = [
                ("browser_snapshot", json!("t0")),
                ("browser_snapshot", json!(2)),
                ("browser_click", json!("t1")),
                // A place no tab of the scan has.
                ("browser_click", json!(0)),
                ("browser_navigate", Value::Null),
                ("list_requests", Value::Null),
            ]
            .map(|(tool, tab)| {
                let mut turn = live_turn(LAB);
                scan.apply_events(&mut turn, call_on_tab(tool, tab));
                turn.done
            });
            assert_eq!(cut, [false, false, true, true, true, false]);
        }

        #[test]
        fn a_worker_reads_the_window_its_page_opened_and_no_other_workers() {
            // The target's worker has tab 0, another worker tab 1.
            let mut scan = sharing(8);
            for tab in [0, 1] {
                scan.share.add_worker(tab, tab);
            }
            scan.share.add_window(4, 14, 0);
            scan.share.add_window(5, 15, 1);
            let cut = |scan: &mut ScanRun, tab: Value| {
                let mut turn = live_turn(LAB);
                scan.apply_events(&mut turn, call_on_tab("browser_snapshot", tab));
                turn.done
            };
            let places = |scan: &mut ScanRun, at: [usize; 2]| at.map(|at| cut(scan, json!(at)));
            assert_eq!(places(&mut scan, [4, 5]), [false, true]);
            // The user closes a tab in front of the windows: the other worker's window
            // has the place now that was this worker's.
            scan.share.tab_closed(2);
            assert_eq!(places(&mut scan, [3, 4]), [false, true]);
            // The number the worker was told is the window's wherever it is.
            assert_eq!(
                ["t14", "t15"].map(|tab| cut(&mut scan, json!(tab))),
                [false, true]
            );
        }

        #[test]
        fn a_stop_while_a_page_loads_goes_to_the_report() {
            let mut scan = loading_page_two();
            scan.stop();
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            assert_eq!(scan.phase, Phase::Report);
        }

        #[test]
        fn a_stop_while_links_are_read_goes_to_the_report_and_queues_nothing() {
            let mut scan = sharing(8);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.collecting.insert(0);
            scan.stop();
            pump(&mut scan, &mut spawned);
            scan.links_collected(0, &links(&[lab_page(5)]));
            assert_eq!(
                (&scan.phase, queued(&scan).contains(&lab_page(5))),
                (&Phase::Report, false)
            );
        }

        #[test]
        fn page_claims_are_written_as_claim_events() {
            use rever_tools_browser::explore_share::ClaimEvent;
            let mut scan = sharing(8);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            let mut turn = live_turn(LAB);
            scan.apply_events(&mut turn, action("browser_click", &lab_page(4)));
            assert_eq!(
                scan.share.take_events(),
                [ClaimEvent {
                    tab: 0,
                    kind: "page",
                    key: shape(&lab_page(4)),
                    result: "won",
                    by: None,
                }]
            );
        }

        #[test]
        fn a_site_with_fewer_links_explores_each_page_once() {
            let mut scan = exploring(8);
            scan.set_links(&serde_json::to_string(&[lab_page(1)]).unwrap());
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            assert_eq!(scan.queue.len(), 2);
        }

        #[test]
        fn a_public_target_is_not_explored() {
            let mut scan = ScanRun::api_scan(TARGET, 8);
            scan.set_explore(true, false);
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(TARGET, Some(0));
            pump(&mut scan, &mut spawned);
            scan.set_links(r#"["https://shop.example.test/cart"]"#);
            pump(&mut scan, &mut spawned);
            scan.tab_opened("https://shop.example.test/cart", Some(1));
            pump(&mut scan, &mut spawned);
            assert_eq!((scan.explores(), scan.queue.len(), spawned), (false, 0, 0));
        }

        /// An API scan of the public `TARGET` that the user said yes to, its target
        /// tab open at index 0 and its links asked for.
        fn confirmed_public(pages: u32) -> ScanRun {
            let mut scan = ScanRun::api_scan(TARGET, pages);
            scan.set_explore(true, true);
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(TARGET, Some(0));
            pump(&mut scan, &mut spawned);
            scan
        }

        #[test]
        fn a_confirmed_public_target_is_explored() {
            let mut scan = confirmed_public(8);
            scan.set_links(r#"["https://shop.example.test/cart"]"#);
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            assert_eq!((scan.explores(), scan.queue.len()), (true, 2));
        }

        #[test]
        fn a_yes_does_not_open_a_private_or_local_target() {
            for target in [
                "http://192.168.0.5/",
                "http://10.1.2.3:8080/",
                "http://printer.local/",
                "http://intranet/",
            ] {
                let mut scan = ScanRun::api_scan(target, 8);
                scan.set_explore(true, true);
                assert!(!scan.explores(), "{target}");
            }
        }

        #[test]
        fn a_yes_without_explore_does_not_explore() {
            let mut scan = ScanRun::api_scan(TARGET, 8);
            scan.set_explore(false, true);
            assert!(!scan.explores());
        }

        #[test]
        fn a_public_exploration_has_six_tools_without_list_requests() {
            let scan = confirmed_public(8);
            assert_eq!(scan.explore_tools(), EXPLORE_TOOLS_PUBLIC);
        }

        #[test]
        fn a_lab_exploration_keeps_its_seven_tools() {
            assert_eq!(exploring(8).explore_tools(), EXPLORE_TOOLS);
        }

        #[test]
        fn a_public_worker_drives_its_own_tab_with_the_six_tools() {
            let mut scan = confirmed_public(8);
            scan.set_links("");
            let asked = std::cell::RefCell::new(Vec::new());
            let mut spawn = |prompt: &str| -> Result<AgentSession, String> {
                asked.borrow_mut().push(prompt.to_owned());
                Err("no session in a test".to_owned())
            };
            scan.pump(&mut spawn, &[]);
            scan.pump(&mut spawn, &[]);
            let asked = asked.borrow();
            assert_eq!(asked.len(), 1);
            assert!(
                asked[0].starts_with("탭 t0 이 이 페이지다(URL https://shop.example.test/)"),
                "{}",
                asked[0]
            );
            assert!(asked[0].contains(r#""tab":"t0""#), "{}", asked[0]);
            assert!(!asked[0].contains("list_requests"), "{}", asked[0]);
            assert!(asked[0].contains("list_endpoints"), "{}", asked[0]);
        }

        #[test]
        fn a_scan_without_explore_starts_no_worker_on_the_lab() {
            let mut scan = ScanRun::api_scan(LAB, 8);
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(LAB, Some(0));
            pump(&mut scan, &mut spawned);
            scan.set_links(&serde_json::to_string(&[lab_page(1)]).unwrap());
            pump(&mut scan, &mut spawned);
            assert_eq!((scan.queue.len(), spawned), (0, 0));
        }

        #[test]
        fn a_worker_gets_the_explore_prompt_and_its_cap() {
            let mut scan = exploring(8);
            scan.set_links("");
            let asked = std::cell::RefCell::new(Vec::new());
            let mut spawn = |prompt: &str| -> Result<AgentSession, String> {
                asked.borrow_mut().push(prompt.to_owned());
                Err("no session in a test".to_owned())
            };
            // The first pump enters the workers phase. The second starts the pool.
            scan.pump(&mut spawn, &[]);
            scan.pump(&mut spawn, &[]);
            let asked = asked.borrow();
            assert_eq!(asked.len(), 1);
            assert!(asked[0].starts_with("탭 t0 이 이 페이지다(URL http://127.0.0.1:8099/)"));
            assert!(asked[0].contains("DONE <"));
            assert!(asked[0].contains("6 번 이어서 새 엔드포인트를 내지 못하면"));
            assert!(!asked[0].contains("12 번"));
            assert!(asked[0].contains("첫 화면의 검색"));
            assert!(!asked[0].contains("공통 메뉴만 남았으면"));
            assert!(!asked[0].contains("finding_add 로 기록"));
        }

        #[test]
        fn the_explore_prompt_says_to_pass_over_what_another_worker_pressed() {
            let prompt = explore_prompt(1, LAB, "127.0.0.1", EXPLORE_TOOLS, false);
            assert!(prompt.contains("(worker N pressed"), "{prompt}");
            assert!(prompt.contains("Skipped:"), "{prompt}");
        }

        #[test]
        fn the_explore_prompt_says_a_window_named_in_a_result_is_the_workers() {
            let prompt = explore_prompt(1, LAB, "127.0.0.1", EXPLORE_TOOLS, false);
            // The words of the note as the tool server writes it for a scan's worker.
            let line = prompt
                .lines()
                .find(|line| line.contains("`[popup] tab tN opened"))
                .unwrap();
            assert!(line.contains(r#"browser_snapshot({"tab":"tN"})"#), "{line}");
            assert!(line.contains("탭 t1 으로 돌아온다"), "{line}");
        }

        #[test]
        fn the_explore_prompt_prioritizes_controls_unique_to_the_page() {
            let prompt = explore_prompt(1, LAB, "127.0.0.1", EXPLORE_TOOLS, false);
            assert!(prompt.contains("이 페이지에만 있는 동작을 먼저"));
            assert!(prompt.contains("공통 메뉴"));
            assert!(prompt.contains("다른 워커"));
        }

        #[test]
        fn an_agent_knows_that_a_file_field_gets_a_file() {
            let lead = Lead::Unseen(vec!["button \"Undo\"".to_owned()]);
            for prompt in [
                explore_prompt(1, LAB, "127.0.0.1", EXPLORE_TOOLS, false),
                lead_prompt(1, LAB, "127.0.0.1", EXPLORE_TOOLS, &lead),
            ] {
                assert!(prompt.contains("스캔이 시험 파일을 넣는다"), "{prompt}");
            }
        }

        #[test]
        fn the_explore_prompt_checks_pagination_before_repeating_rows() {
            let prompt = explore_prompt(1, LAB, "127.0.0.1", EXPLORE_TOOLS, false);
            assert!(prompt.contains("목록과 검색 결과"), "{prompt}");
            assert!(prompt.contains("다음 페이지"), "{prompt}");
            assert!(prompt.contains("반복만 남으면"), "{prompt}");
        }

        #[test]
        fn the_explore_prompt_reads_below_the_fold_once_when_controls_were_left_out() {
            let prompt = explore_prompt(1, LAB, "127.0.0.1", EXPLORE_TOOLS, false);
            let notice = "more actionable element(s) below the fold";
            let below = r#"browser_snapshot({"tab":"t1","belowFold":true})"#;
            let rule = prompt.lines().find(|line| line.contains(notice)).unwrap();
            // The rule waits for the words the snapshot writes, so they must stay the same.
            assert!(include_str!("../../../rever-snapshot/src/snapshot.rs").contains(notice));
            // Every click answers with a snapshot that can carry the notice again, so the
            // rule says what one screen is.
            for part in [
                below,
                "화면마다 한 번만",
                "페이지 주소가 같으면 같은 화면이다",
                "같은 보기가 같은 화면이다",
                "이 줄이 다시 나와도 다시 읽지 않는다",
                "새 화면으로 갔을 때만",
                "tool_result_more 는 부르지 않는다",
            ] {
                assert!(rule.contains(part), "{part} is missing in {rule}");
            }
            // One rule for a second snapshot, not two that disagree.
            assert_eq!(prompt.matches(below).count(), 1, "{prompt}");
            assert!(!prompt.contains("browser_snapshot 을 다시 부르지 않는다"));
        }

        #[test]
        fn the_explore_prompt_lets_a_worker_press_what_was_pressed_on_another_page() {
            let prompt = explore_prompt(1, LAB, "127.0.0.1", EXPLORE_TOOLS, false);
            let line = prompt
                .lines()
                .find(|line| line.contains("누르지 말고"))
                .unwrap();
            let (avoid, rest) = line.split_once("누르지 말고").unwrap();
            assert!(
                !avoid.contains("(pressed on") && rest.contains("(pressed on"),
                "{line}"
            );
        }

        #[test]
        fn pages_under_one_parent_are_one_template_from_three_on() {
            let page = |path: &str| format!("{LAB}{path}");
            let (kettle, living) = (page("product/101"), page("product/202"));
            let (cart, account) = (page("cart"), page("account"));
            let (order, other) = (page("orders/7/receipt"), page("orders/8/receipt"));
            let third = page("product/303");
            let pages = [
                kettle.as_str(),
                third.as_str(),
                living.as_str(),
                cart.as_str(),
                account.as_str(),
                LAB,
                order.as_str(),
                other.as_str(),
            ];
            let templates = page_templates(&pages);
            // Three pages under one parent: one template.
            assert_eq!(templates[kettle.as_str()], templates[third.as_str()]);
            assert_eq!(templates[kettle.as_str()], templates[living.as_str()]);
            // Two siblings are not three: each is a page of its own.
            assert_ne!(templates[order.as_str()], templates[other.as_str()]);
            // Top level routes share no parent: none is the sibling of another.
            assert_ne!(templates[cart.as_str()], templates[account.as_str()]);
            assert_ne!(templates[cart.as_str()], templates[LAB]);
            assert_eq!(templates.len(), pages.len());
            assert!(page_templates(&[]).is_empty());
            // Pages whose last segment is a name are different screens, however many.
            let names = [
                page("settings/profile"),
                page("settings/security"),
                page("settings/billing"),
                page("settings/team"),
            ];
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let templates = page_templates(&names);
            let distinct: std::collections::HashSet<&String> = templates.values().collect();
            assert_eq!(distinct.len(), names.len(), "{templates:?}");
        }

        #[test]
        fn a_page_of_its_own_template_gets_a_tab_before_the_sibling_of_a_started_one() {
            let mut scan = exploring(20);
            // Three tabs: the target's and two more.
            scan.parallel = 3;
            let product = |n: usize| format!("{LAB}product/{n}");
            let mut pages: Vec<String> = (1..=5).map(product).collect();
            pages.extend([lab_page(1), lab_page(2), lab_page(3)]);
            scan.set_links(&links(&pages));
            let mut spawned = 0;
            let actions = pump(&mut scan, &mut spawned);
            // The tabs after the target's go to the first product page and to a page of
            // its own, not to two product pages.
            let opened: Vec<String> = actions
                .into_iter()
                .filter_map(|action| match action {
                    ScanAction::OpenTab(url) => Some(url),
                    _ => None,
                })
                .collect();
            assert_eq!(opened, [product(1), lab_page(1)]);
            scan.tab_opened(&product(1), Some(1));
            scan.tab_opened(&lab_page(1), Some(2));
            // No worker runs, so every tab is free for the next page: the two pages of
            // their own template that waited behind the product pages, and only then
            // another product page.
            let actions = pump(&mut scan, &mut spawned);
            let loaded: Vec<(usize, String)> = actions
                .into_iter()
                .filter_map(|action| match action {
                    ScanAction::LoadInTab(slot, url) => Some((slot, url)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                loaded,
                [(0, lab_page(2)), (1, lab_page(3)), (2, product(2)),]
            );
        }

        #[test]
        fn a_template_is_explored_twice_and_its_other_pages_are_folded() {
            let mut scan = exploring(20);
            // Three tabs: the target's and two more.
            scan.parallel = 3;
            let product = |n: usize| format!("{LAB}product/{n}");
            let mut pages: Vec<String> = (1..=6).map(product).collect();
            pages.push(lab_page(1));
            scan.set_links(&links(&pages));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(&product(1), Some(1));
            scan.tab_opened(&lab_page(1), Some(2));
            let actions = pump(&mut scan, &mut spawned);
            let loaded: Vec<(usize, String)> = actions
                .into_iter()
                .filter_map(|action| match action {
                    ScanAction::LoadInTab(slot, url) => Some((slot, url)),
                    _ => None,
                })
                .collect();
            // Every tab is free. The second product page gets one. The other four
            // wait for no worker: two pages of their template were started already.
            assert_eq!(loaded, [(0, product(2))]);
            // The page on its way to a tab waits in the queue until its worker takes it.
            assert_eq!(queued(&scan), [product(2)]);
            assert!(
                logged(&scan, "Folded 4 page(s) into /product/*"),
                "{:?}",
                scan.log.iter().map(|line| &line.text).collect::<Vec<_>>()
            );
            // The folded tiles read as skipped, never as done. Only the page on its way
            // to a tab waits.
            let count = |status: TabStatus| {
                scan.tabs
                    .iter()
                    .filter(|tile| tile.status == status)
                    .count()
            };
            assert_eq!(
                (
                    count(TabStatus::Skipped),
                    count(TabStatus::Done),
                    count(TabStatus::Opening)
                ),
                (4, 0, 1)
            );
        }

        #[test]
        fn pages_whose_names_differ_are_never_folded() {
            let mut scan = exploring(20);
            let pages: Vec<String> = ["profile", "security", "billing", "team", "keys"]
                .iter()
                .map(|name| format!("{LAB}settings/{name}"))
                .collect();
            scan.set_links(&links(&pages));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(&pages[0], Some(1));
            scan.tab_opened(&pages[1], Some(2));
            pump(&mut scan, &mut spawned);
            assert!(!logged(&scan, "Folded"));
            assert!(
                scan.tabs
                    .iter()
                    .all(|tile| tile.status != TabStatus::Skipped)
            );
            // Every settings page is still a page to explore.
            for page in &pages {
                assert!(
                    queued(&scan).contains(page)
                        || scan.tab_of.contains_key(page)
                        || scan.loading.values().any(|loading| loading == page),
                    "{page} left the scan"
                );
            }
        }

        #[test]
        fn pages_named_with_a_letter_and_a_digit_are_never_folded() {
            // Names, not ids: the compiler of saved sites may read some of them as
            // ids, and the fold must not follow it.
            for names in [
                ["reports/q1", "reports/q2", "reports/q3", "reports/q4"],
                ["docs/s3", "docs/x86", "docs/h264", "docs/v2"],
            ] {
                let pages: Vec<String> = names.iter().map(|name| format!("{LAB}{name}")).collect();
                let pages: Vec<&str> = pages.iter().map(String::as_str).collect();
                let templates = page_templates(&pages);
                let distinct: std::collections::HashSet<&String> = templates.values().collect();
                assert_eq!(distinct.len(), pages.len(), "{templates:?}");
            }
        }

        #[test]
        fn with_the_shared_ledger_on_a_digit_sibling_never_reaches_the_queue() {
            // The app runs a share. Its ledger keys a page by its template, so the
            // second product page is the first one's page and is never queued.
            let mut scan = sharing(20);
            let product = |n: usize| format!("{LAB}product/{n}");
            let pages: Vec<String> = (1..=6).map(product).collect();
            scan.set_links(&links(&pages));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            let in_scan = |page: &String| {
                queued(&scan).contains(page)
                    || scan.tab_of.contains_key(page)
                    || scan.loading.values().any(|loading| loading == page)
            };
            assert_eq!(
                pages.iter().filter(|page| in_scan(page)).count(),
                1,
                "{:?}",
                queued(&scan)
            );
            assert!(!logged(&scan, "Folded"));
            assert!(
                scan.tabs
                    .iter()
                    .all(|tile| tile.status != TabStatus::Skipped)
            );
        }

        #[test]
        fn the_pool_holds_five_explore_workers_at_most() {
            let mut scan = exploring(8);
            scan.set_links(&serde_json::to_string(&[lab_page(1)]).unwrap());
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.queue.clear();
            for n in 2..7 {
                scan.pool.push(live_turn(&lab_page(n)));
            }
            scan.queue.push_back(Job::new(lab_page(1)));
            scan.tab_opened(&lab_page(1), Some(1));
            pump(&mut scan, &mut spawned);
            assert_eq!((spawned, scan.queue.len()), (0, 1));
        }

        #[test]
        fn the_report_waits_for_the_pool_to_empty() {
            let mut scan = exploring(8);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.queue.clear();
            scan.pool.push(live_turn(LAB));
            let long_ago = Instant::now()
                .checked_sub(QUIET_CAP * 2)
                .expect("the clock runs past a minute");
            scan.quiet = Some(Quiet::new(long_ago));
            let running = pump(&mut scan, &mut spawned);
            let still = scan.phase == Phase::Workers;
            // The scripts are read beside it.
            nothing_in_the_scripts(&mut scan);
            scan.pool[0].done = true;
            pump(&mut scan, &mut spawned);
            scan.quiet = Some(Quiet::new(long_ago));
            pump(&mut scan, &mut spawned);
            nothing_in_the_scripts(&mut scan);
            pump(&mut scan, &mut spawned);
            assert_eq!(
                (running, still, pump(&mut scan, &mut spawned)),
                (
                    vec![ScanAction::ReadSource],
                    true,
                    vec![ScanAction::ExportReport]
                )
            );
        }

        /// `n` page actions on `turn`, the page finding a new endpoint before each
        /// when `finding`.
        fn act(scan: &mut ScanRun, turn: &mut Turn, n: usize, finding: bool) {
            for _ in 0..n {
                if finding {
                    *scan.found.entry(LAB.to_owned()).or_default() += 1;
                }
                scan.apply_events(turn, action("browser_click", LAB));
            }
        }

        #[test]
        fn a_worker_goes_on_while_its_page_finds_new_endpoints() {
            let mut scan = exploring(8);
            let mut turn = live_turn(LAB);
            act(&mut scan, &mut turn, 30, true);
            assert_eq!((turn.actions, turn.done), (30, false));
        }

        #[test]
        fn six_fruitless_actions_in_a_row_end_the_worker() {
            let mut scan = exploring(8);
            let mut turn = live_turn(LAB);
            act(&mut scan, &mut turn, 5, false);
            // The calls of the fifth arrive: the next action starts a new run.
            act(&mut scan, &mut turn, 1, true);
            act(&mut scan, &mut turn, 4, false);
            let after_a_new_one = turn.done;
            act(&mut scan, &mut turn, 1, false);
            let after_six = turn.done;
            scan.apply_events(&mut turn, action("browser_snapshot", LAB));
            assert_eq!(
                (
                    after_a_new_one,
                    after_six,
                    turn.done,
                    turn.stopped,
                    turn.failed.is_none()
                ),
                (false, false, true, true, true)
            );
        }

        #[test]
        fn after_a_walk_an_agent_ends_that_only_looks() {
            for (walks, done) in [(true, true), (false, false)] {
                let mut scan = exploring(8);
                scan.walks = walks;
                let mut turn = live_turn(LAB);
                for _ in 0..=IDLE_TURNS {
                    scan.apply_events(&mut turn, action("browser_snapshot", LAB));
                }
                assert_eq!(turn.done, done, "{walks}");
            }
        }

        /// One page action on `turn` whose result starts with `did`, on `page`. A worker
        /// that was ended takes none.
        fn does(scan: &mut ScanRun, turn: &mut Turn, tool: &str, did: &str, page: &str) {
            if turn.done {
                return;
            }
            let mut events = action(tool, page);
            let result = format!("{did}\n\n--- snapshot ---\nurl: {page}\ntitle: x\n");
            events.truncate(2);
            events.push(AgentEvent::ToolResult("Bash".to_owned(), result));
            scan.apply_events(turn, events);
        }

        #[test]
        fn a_long_form_is_filled_to_its_post() {
            let mut scan = exploring(8);
            let mut turn = live_turn(LAB);
            scan.on_tab.insert(0, LAB.to_owned());
            for n in 1..7 {
                let typed = format!("typed into r{n} (textbox \"Answer {n}\")");
                does(&mut scan, &mut turn, "browser_type", &typed, LAB);
                let picked = format!("selected Two in r3 (combobox \"Size {n}\")");
                does(&mut scan, &mut turn, "browser_select_option", &picked, LAB);
            }
            // Fields without a label, on a step whose refs start again.
            for n in [1, 2, 1] {
                let typed = format!("typed into r{n} (textbox)");
                does(&mut scan, &mut turn, "browser_type", &typed, LAB);
            }
            // Questions with the same answers.
            for n in 30..38 {
                let ticked = format!("clicked r{n} (radio \"Yes\")");
                does(&mut scan, &mut turn, "browser_click", &ticked, LAB);
            }
            let saved = "clicked r10 (button \"Save\")";
            does(&mut scan, &mut turn, "browser_click", saved, LAB);
            let mut post = call("a", "POST", &format!("{LAB}desk"), LAB, Some("a=1"), "<p>");
            post.resource_type = "Document".to_owned();
            scan.call_answered(Some(0), &post);
            does(
                &mut scan,
                &mut turn,
                "browser_click",
                "clicked r1 (tab)",
                LAB,
            );
            assert_eq!((turn.actions, turn.done), (25, false));
            assert_eq!((turn.pace.found, turn.pace.fruitless), (1, 1));
        }

        #[test]
        fn a_worker_that_fills_the_same_fields_again_is_ended_by_the_limit() {
            let mut scan = exploring(8);
            let mut turn = live_turn(LAB);
            for n in 0..20 {
                let typed = format!("typed into r5 (textbox \"Row {}\")", n % 2);
                does(&mut scan, &mut turn, "browser_type", &typed, LAB);
            }
            assert_eq!((turn.actions, turn.done), (8, true));
            // A search is no form.
            let mut turn = live_turn(LAB);
            for name in ["A", "B", "C", "D", "E", "F", "G", "H"] {
                let typed = format!("typed into r5 (searchbox \"{name}\") + submit");
                does(&mut scan, &mut turn, "browser_type", &typed, LAB);
            }
            assert_eq!((turn.actions, turn.done), (6, true));
        }

        #[test]
        fn a_worker_that_fills_one_field_without_a_label_again_is_ended_by_the_limit() {
            let mut scan = exploring(8);
            for (tool, did) in [
                ("browser_type", "typed into r5 (textbox)"),
                ("browser_click", "clicked r7 (checkbox)"),
            ] {
                let mut turn = live_turn(LAB);
                for _ in 0..20 {
                    does(&mut scan, &mut turn, tool, did, LAB);
                }
                assert_eq!((turn.actions, turn.done), (7, true), "{did}");
            }
        }

        #[test]
        fn a_worker_that_only_fills_fields_ends_too() {
            let mut scan = exploring(8);
            let mut turn = live_turn(LAB);
            for n in 0..90 {
                let page = format!("{LAB}step{n}");
                let typed = "typed into r5 (textbox \"Name\")";
                does(&mut scan, &mut turn, "browser_type", typed, &page);
            }
            assert_eq!((turn.actions, turn.done), (40, true));
        }

        #[test]
        fn a_worker_without_an_action_for_its_idle_time_is_stopped() {
            let long_ago = Instant::now()
                .checked_sub(EXPLORE_IDLE * 2)
                .expect("the clock runs past six minutes");
            let mut acting = live_turn(LAB);
            (acting.started, acting.pace.acted) = (long_ago, Some(Instant::now()));
            let mut idle = live_turn(LAB);
            idle.pace.acted = Some(long_ago);
            assert_eq!(
                (acting.enforce_deadline(), idle.enforce_deadline().is_some()),
                (None, true)
            );
        }

        #[test]
        fn the_backstop_leaves_a_page_that_always_finds_more_unfinished() {
            let mut scan = exploring(8);
            let mut turn = live_turn(LAB);
            act(
                &mut scan,
                &mut turn,
                usize::from(EXPLORE_ACTION_BACKSTOP) - 1,
                true,
            );
            let before = turn.done;
            act(&mut scan, &mut turn, 1, true);
            assert_eq!((before, turn.done, scan.unfinished), (false, true, 1));
        }

        #[test]
        fn a_fruitless_other_host_closes_after_five_and_the_target_host_never_does() {
            let mut scan = with_queued(&[]);
            let other = |n: u32| format!("http://localhost:8099/p{n}");
            let root = |n: u32| format!("{LAB}page{n}");
            for n in 1..=7 {
                scan.queue_page(other(n));
                scan.queue_page(root(n));
            }
            for n in 1..=4 {
                explored(&mut scan, &[(other(n), 0), (root(n), 0)]);
            }
            let before = queued(&scan).len();
            explored(&mut scan, &[(other(5), 0), (root(5), 0)]);
            assert_eq!(
                (before, queued(&scan), scan.repeat_hosts.get("localhost")),
                (7, vec![LAB.to_owned(), root(6), root(7)], Some(&2))
            );
            assert!(logged(
                &scan,
                "5 pages on localhost in a row found no new endpoint"
            ));
            assert_eq!(scan.pages_left_out().hosts, [("localhost".to_owned(), 2)]);
        }

        #[test]
        fn plain_word_siblings_close_after_four_and_start_again_on_a_new_endpoint() {
            let words = [
                "react", "vite", "rust", "go", "ruby", "java", "swift", "kotlin", "scala", "elm",
            ];
            let tags = words.map(|word| format!("{LAB}tag/{word}"));
            let mut scan = with_queued(&tags);
            let found = [1, 0, 0, 0, 1, 0, 0, 0];
            for (tag, found) in tags.iter().zip(found) {
                explored(&mut scan, &[(tag.clone(), found)]);
            }
            let open_after_a_reset = !closed(&scan, "/tag/");
            explored(&mut scan, &[(tags[8].clone(), 0)]);
            assert_eq!(
                (
                    open_after_a_reset,
                    closed(&scan, "/tag/"),
                    shape_left(&scan, "/tag/")
                ),
                (true, true, 0)
            );
        }

        #[test]
        fn reads_do_not_count_as_actions() {
            let mut scan = exploring(8);
            let mut turn = live_turn(LAB);
            for _ in 0..20 {
                scan.apply_events(&mut turn, action("browser_snapshot", LAB));
            }
            assert_eq!((turn.actions, turn.done), (0, false));
        }

        #[test]
        fn a_worker_that_leaves_the_site_is_stopped() {
            let mut scan = exploring(8);
            let mut turn = live_turn(LAB);
            scan.apply_events(
                &mut turn,
                action("browser_click", "http://127.0.0.1:8099/next"),
            );
            let stayed = turn.done;
            scan.apply_events(
                &mut turn,
                action("browser_click", "https://pay.example.com/x"),
            );
            assert_eq!((stayed, turn.done), (false, true));
            assert!(
                scan.log
                    .iter()
                    .any(|line| line.text.contains("example.com"))
            );
        }

        /// The events of a scan log, in order.
        fn events(path: &std::path::Path) -> Vec<Value> {
            std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        #[test]
        fn the_activity_log_reads_the_recorded_events_and_the_file_keeps_no_model_words() {
            let dir = Scratch::new("activity");
            let mut scan = ScanRun::api_scan(LAB, 8);
            scan.open_run_log(dir.path(), "ClaudeCode test-model");
            let mut turn = live_turn(LAB);
            scan.apply_events(
                &mut turn,
                vec![
                    AgentEvent::Text("Looking at the cart".to_owned()),
                    AgentEvent::Done,
                ],
            );
            let path = scan.close_run_log(0, 0).expect("the scan had a log");
            let read = |tag: ActivityTag, text: &str| {
                scan.activity
                    .lines()
                    .iter()
                    .any(|line| line.tag == tag && line.text.starts_with(text))
            };
            let in_file = events(&path).iter().any(|line| line["event"] == "text");
            assert_eq!(
                (
                    read(ActivityTag::Llm, "Looking at the cart"),
                    read(ActivityTag::Phase, "Scan log saved to"),
                    in_file
                ),
                (true, true, false)
            );
        }

        #[test]
        fn typed_text_stays_out_of_the_file() {
            let dir = Scratch::new("typed");
            let mut scan = ScanRun::api_scan(LAB, 8);
            scan.open_run_log(dir.path(), "ClaudeCode test-model");
            scan.record(
                "tool_call",
                json!({ "worker": "w1", "tool": "browser_type", "tab": 0, "args": { "ref": "e1", "text": "hunter22" } }),
            );
            let path = scan.close_run_log(0, 0).expect("the scan had a log");
            let call = events(&path)
                .into_iter()
                .find(|line| line["event"] == "tool_call")
                .expect("a tool call");
            assert_eq!(call["args"]["text"], json!(run_log::MASK));
        }

        #[test]
        fn a_call_that_cannot_be_read_is_logged_without_its_argument() {
            let dir = Scratch::new("unread");
            let mut scan = ScanRun::api_scan(LAB, 8);
            scan.open_run_log(dir.path(), "ClaudeCode test-model");
            let mut turn = live_turn(LAB);
            // `\!` is no escape of JSON.
            let command = r#"cd /a && revb call  browser_type '{"tab":0,"text":"hunter22\!"}'"#;
            scan.apply_events(
                &mut turn,
                vec![AgentEvent::ToolCall(
                    "Bash".to_owned(),
                    json!({ "command": command }),
                )],
            );
            scan.flush_calls(&mut turn, None);
            assert!(scan.log.iter().all(|line| !line.text.contains("hunter22")));
            let path = scan.close_run_log(0, 0).expect("the scan had a log");
            let call = events(&path)
                .into_iter()
                .find(|line| line["event"] == "tool_call")
                .expect("a tool call");
            assert_eq!(call["command"], "revb call browser_type");
            let written = std::fs::read_to_string(&path).unwrap();
            assert!(!written.contains("hunter22"), "{written}");
        }

        #[test]
        fn claim_decisions_are_written_as_claim_events() {
            use rever_tools_browser::explore_share::ClaimEvent;
            let dir = Scratch::new("claims");
            let mut scan = ScanRun::api_scan(LAB, 8);
            scan.open_run_log(dir.path(), "ClaudeCode test-model");
            scan.record_claims(vec![ClaimEvent {
                tab: 2,
                kind: "action",
                key: "http://127.0.0.1:8099/ button \"Save\"".to_owned(),
                result: "pressing",
                by: Some(1),
            }]);
            let path = scan.close_run_log(0, 0).expect("the scan had a log");
            let claim = events(&path)
                .into_iter()
                .find(|line| line["event"] == "claim")
                .expect("a claim event");
            assert_eq!(
                (
                    &claim["tab"],
                    &claim["kind"],
                    &claim["key"],
                    &claim["result"],
                    &claim["by"]
                ),
                (
                    &json!(2),
                    &json!("action"),
                    &json!("http://127.0.0.1:8099/ button \"Save\""),
                    &json!("pressing"),
                    &json!(1)
                )
            );
        }

        #[test]
        fn a_run_writes_its_story_to_the_scan_log() {
            let dir = Scratch::new("run");
            let mut scan = ScanRun::api_scan(LAB, 8);
            scan.set_explore(true, false);
            scan.open_run_log(dir.path(), "ClaudeCode test-model");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(LAB, Some(0));
            pump(&mut scan, &mut spawned);
            scan.set_links("");
            // The first pump enters the workers phase. The second tries a worker, which
            // cannot start in a test.
            pump(&mut scan, &mut spawned);
            pump(&mut scan, &mut spawned);
            let mut turn = live_turn(LAB);
            turn.id = 9;
            scan.apply_events(&mut turn, action("browser_click", LAB));
            scan.apply_events(
                &mut turn,
                vec![AgentEvent::ToolCall(
                    "Bash".to_owned(),
                    json!({ "command": "revb call replay_request '{\"requestId\":\"r9\",\"headers\":{\"Cookie\":\"sid=cookie-secret-9\"}}'" }),
                )],
            );
            scan.apply_events(
                &mut turn,
                action("browser_click", "https://pay.example.com/x"),
            );
            scan.pool.push(turn);
            pump(&mut scan, &mut spawned);
            scan.stop();
            pump(&mut scan, &mut spawned);
            assert_eq!(
                pump(&mut scan, &mut spawned),
                vec![ScanAction::ExportReport]
            );
            scan.set_report(Ok(String::new()), Lang::En);
            let path = scan.close_run_log(0, 0).expect("the scan had a log");

            let written = events(&path);
            let kinds: Vec<&str> = written
                .iter()
                .map(|line| line["event"].as_str().unwrap())
                .collect();
            for kind in [
                "scan_start",
                "worker_start",
                "tool_call",
                "usage",
                "cut",
                "error",
                "worker_end",
                "log",
                "scan_end",
            ] {
                assert!(kinds.contains(&kind), "no {kind} in {kinds:?}");
            }
            assert_eq!(kinds.first(), Some(&"scan_start"));
            assert_eq!(kinds.last(), Some(&"scan_end"));
            let first = |kind: &str| {
                written
                    .iter()
                    .find(|line| line["event"] == kind)
                    .unwrap()
                    .clone()
            };
            let start = first("scan_start");
            assert_eq!(
                (&start["purpose"], &start["model"], &start["parallel"]),
                (
                    &json!("apiscan"),
                    &json!("ClaudeCode test-model"),
                    &json!(5)
                )
            );
            assert_eq!(
                (&start["pages"], &start["budget"]["pages"]),
                (&json!(8), &json!(8))
            );
            assert_eq!(start["budget"]["scan_tokens"], Value::Null);
            let worker = first("worker_start");
            assert_eq!(
                (&worker["mission"], &worker["page"]),
                (&json!("explore"), &json!(LAB))
            );
            let call = first("tool_call");
            assert_eq!(
                (
                    &call["tool"],
                    &call["tab"],
                    &call["ref"],
                    &call["result_url"]
                ),
                (
                    &json!("browser_click"),
                    &json!(0),
                    &json!("r1"),
                    &json!(LAB)
                )
            );
            let replay = written
                .iter()
                .find(|line| line["tool"] == "replay_request")
                .unwrap();
            assert_eq!(replay["result_url"], Value::Null);
            assert_eq!(first("cut")["reason"], "left_site");
            assert_eq!(first("usage")["worker_total"], 1_050);
            let ended = written
                .iter()
                .find(|line| line["event"] == "worker_end" && line["worker"] == "w9")
                .unwrap();
            assert_eq!(ended["result"], "stopped");
            let end = first("scan_end");
            assert_eq!(
                (&end["reason"], &end["summaries"], &end["summaries_reused"]),
                (&json!("the user stopped the scan"), &json!(0), &json!(0))
            );
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(!text.contains("cookie-secret-9"), "{text}");
            assert!(
                scan.log
                    .last()
                    .is_some_and(|line| line.text.starts_with("Scan log saved to "))
            );
        }

        #[test]
        fn a_scan_without_a_log_writes_nothing() {
            let mut scan = exploring(8);
            let mut turn = live_turn(LAB);
            scan.apply_events(&mut turn, action("browser_click", LAB));
            assert_eq!(scan.close_run_log(0, 0), None);
        }

        #[test]
        fn a_tool_outside_the_list_is_refused() {
            let mut scan = exploring(8);
            let mut turn = live_turn(LAB);
            let answer = std::sync::Arc::new(std::sync::Mutex::new(None));
            let told = answer.clone();
            scan.apply_events(
                &mut turn,
                vec![AgentEvent::Permission(PermissionAsk {
                    request: json!({ "toolCall": { "rawInput": { "command": "revb call sqli_probe '{}'" } } }),
                    answer: Box::new(move |reply| *told.lock().unwrap() = Some(reply)),
                })],
            );
            let reply = answer.lock().unwrap().take().expect("answered");
            assert!(matches!(reply.outcome, RequestPermissionOutcome::Cancelled));
        }

        fn logged(scan: &ScanRun, text: &str) -> bool {
            scan.log.iter().any(|line| line.text.contains(text))
        }

        /// [`exploring`] as if its target were public. 3b opens these for real.
        fn exploring_public() -> ScanRun {
            let mut scan = ScanRun::api_scan(TARGET, 8);
            scan.explore = true;
            scan
        }

        #[test]
        fn a_public_scan_without_a_token_count_goes_on() {
            let mut scan = exploring_public();
            // The worker's own tab is 0, the tab its calls name.
            scan.tab_of.insert(LAB.to_owned(), 0);
            let mut turn = live_turn(LAB);
            for _ in 0..2 {
                let mut call = action("browser_click", TARGET);
                call.remove(0);
                scan.apply_events(&mut turn, call);
            }
            assert_eq!((turn.done, scan.stop, turn.actions), (false, false, 2));
            assert!(!logged(&scan, "No token count"));
        }

        #[test]
        fn the_usage_a_glm_response_gives_after_its_call_counts_in_full() {
            let mut scan = exploring_public();
            // The worker's own tab is 0, the tab its calls name.
            scan.tab_of.insert(LAB.to_owned(), 0);
            let mut turn = live_turn(LAB);
            let uncounted = || {
                let mut call = action("browser_click", TARGET);
                call.remove(0);
                call
            };
            scan.apply_events(&mut turn, uncounted());
            // Zeros when the response starts and the input side when it ends.
            let end = AgentEvent::Usage(Usage {
                input: 3_037,
                cache_read: 2_112,
                output: 34,
                ..Usage::default()
            });
            scan.apply_events(&mut turn, vec![usage(0, 0), end]);
            assert_eq!(scan.tokens_total, 5_183);
            scan.apply_events(&mut turn, uncounted());
            assert_eq!((turn.done, scan.stop), (false, false));
        }

        #[test]
        fn no_token_count_stops_a_page_or_the_scan() {
            let mut scan = exploring(8);
            scan.set_links("");
            let mut turns: Vec<Turn> = (0..5).map(|n| live_turn(&lab_page(n))).collect();
            for turn in &mut turns {
                scan.apply_events(turn, vec![usage(6_000_000, 100_000)]);
            }
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            assert_eq!(
                (
                    turns.iter().any(|turn| turn.done),
                    scan.stop,
                    scan.explore_tokens,
                    &scan.phase
                ),
                (false, false, 30_500_000, &Phase::Workers)
            );
        }

        /// A worker on `url` that failed with its tries spent.
        fn failed_turn(url: &str) -> Turn {
            let mut turn = live_turn(url);
            if let Some(job) = turn.job.as_mut() {
                job.attempts = WORKER_TRIES - 1;
            }
            turn.failed = Some("You've hit your usage limit".to_owned());
            turn.done = true;
            turn
        }

        #[test]
        fn pages_failing_in_a_row_stop_the_scan_with_its_report() {
            let mut scan = exploring(None);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.pool.extend((1..=3).map(|n| failed_turn(&lab_page(n))));
            // The pump that reaps the workers stops the scan. The next one reports.
            pump(&mut scan, &mut spawned);
            pump(&mut scan, &mut spawned);
            assert_eq!((scan.stop, &scan.phase), (true, &Phase::Report));
            assert!(logged(&scan, "3 pages in a row failed. The scan stopped"));
            assert_eq!(
                scan.end_why.as_deref(),
                Some("3 pages in a row failed. The scan stopped")
            );
        }

        #[test]
        fn pages_done_without_a_tool_call_count_as_failed() {
            let mut scan = exploring(None);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.pool.extend((1..=3).map(|n| {
                let mut turn = live_turn(&lab_page(n));
                turn.done = true;
                turn
            }));
            scan.reap_pool();
            assert!(scan.stop);
        }

        #[test]
        fn a_worker_that_called_tools_without_a_token_count_is_said_once() {
            let mut scan = exploring(None);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            let counted = {
                let mut turn = live_turn(&lab_page(1));
                (turn.calls, turn.tokens, turn.done) = (2, 900, true);
                turn
            };
            scan.pool.push(counted);
            scan.reap_pool();
            let before = logged(&scan, "No token count from the model");
            scan.pool.extend((2..=3).map(|n| {
                let mut turn = live_turn(&lab_page(n));
                (turn.calls, turn.done) = (2, true);
                turn
            }));
            scan.reap_pool();
            let notes = scan
                .log
                .iter()
                .filter(|line| line.text.contains("No token count from the model"))
                .count();
            assert_eq!((before, notes), (false, 1));
        }

        #[test]
        fn a_page_done_between_failures_keeps_the_scan_going() {
            let mut scan = exploring(None);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            let mut done = live_turn(&lab_page(3));
            done.done = true;
            done.calls = 1;
            scan.pool.extend([
                failed_turn(&lab_page(1)),
                failed_turn(&lab_page(2)),
                done,
                failed_turn(&lab_page(4)),
            ]);
            scan.reap_pool();
            assert!(!scan.stop);
        }

        #[test]
        fn a_stopped_scan_says_how_many_pages_were_not_started() {
            let mut scan = exploring(None);
            scan.set_links(&links(&(1..9).map(lab_page).collect::<Vec<_>>()));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            let unstarted = scan
                .queue
                .iter()
                .filter(|job| job.attempts == 0 && job.tokens == 0)
                .count();
            scan.stop();
            pump(&mut scan, &mut spawned);
            assert!(unstarted >= 4, "{unstarted}");
            assert!(logged(
                &scan,
                &format!("{unstarted} page(s) were not started")
            ));
        }

        fn past_limit(left: usize, max: usize) -> String {
            format!(
                "Pages found and not opened: {left}. The page limit is {max}. You can change it in the pages field."
            )
        }

        #[test]
        fn the_pages_past_the_limit_are_counted_in_the_log_and_in_the_report() {
            let mut scan = sharing(Some(5));
            // The target and p1 to p4 fit.
            scan.set_links(&links(&(1..8).map(lab_page).collect::<Vec<_>>()));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.collecting.insert(0);
            // p2 is a page of the scan and p7 was left out before.
            let found = [2, 7, 8, 9].map(lab_page);
            scan.links_collected(0, &links(&found));
            assert_eq!(queued(&scan).len(), 5);
            scan.start_report();
            let line = past_limit(5, 5);
            assert!(logged(&scan, &line));
            assert_eq!(scan.notes(Lang::En), std::slice::from_ref(&line));
            assert!(scan.notes(Lang::Ko)[0].contains("페이지가 5개"));
            scan.set_report(Ok("# Map".to_owned()), Lang::En);
            assert!(scan.report.contains(&line), "{}", scan.report);
        }

        #[test]
        fn a_page_that_came_in_after_the_limit_is_not_left_out() {
            let mut scan = sharing(Some(3));
            scan.set_links(&links(&(1..6).map(lab_page).collect::<Vec<_>>()));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            // Its group closed, which counts it.
            scan.left_out.extend(shape_of(&lab_page(5)));
            // A closed page group gave its place back.
            scan.explore_queued -= 1;
            scan.collecting.insert(0);
            scan.links_collected(0, &links(&[lab_page(3), lab_page(4)]));
            assert!(queued(&scan).contains(&lab_page(3)));
            scan.start_report();
            assert_eq!(scan.notes(Lang::En), [past_limit(1, 3)]);
        }

        #[test]
        fn a_scan_that_only_watches_counts_the_pages_it_does_not_open() {
            let mut scan = ScanRun::api_scan(LAB, None);
            scan.set_explore(false, false);
            scan.set_links(&links(&(1..241).map(lab_page).collect::<Vec<_>>()));
            scan.start_report();
            assert_eq!(scan.notes(Lang::En), [past_limit(225, 16)]);
        }

        #[test]
        fn a_scan_that_opened_every_page_says_nothing_about_a_limit() {
            for pages in [None, Some(9)] {
                let mut scan = sharing(pages);
                scan.set_links(&links(&(1..9).map(lab_page).collect::<Vec<_>>()));
                scan.start_report();
                assert_eq!(scan.notes(Lang::En), Vec::<String>::new());
            }
        }

        #[test]
        fn a_scan_without_a_page_limit_takes_every_start_page() {
            let mut scan = exploring(None);
            scan.set_links(&links(&(1..41).map(lab_page).collect::<Vec<_>>()));
            assert_eq!(scan.links.len(), 41);
        }

        #[test]
        fn a_scan_without_a_page_limit_queues_every_new_page_shape() {
            let mut scan = sharing(None);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.collecting.insert(0);
            scan.links_collected(0, &links(&(1..41).map(lab_page).collect::<Vec<_>>()));
            assert_eq!(scan.queue.len(), 41);
        }

        #[test]
        fn pages_under_one_parent_stop_at_the_per_parent_count() {
            let mut scan = sharing(None);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.collecting.insert(0);
            let posts: Vec<String> = (1..21).map(|n| format!("{LAB}article/post-{n}")).collect();
            scan.links_collected(0, &links(&posts));
            scan.collecting.insert(0);
            scan.links_collected(0, &links(&[format!("{LAB}article/post-30"), lab_page(1)]));
            scan.collecting.insert(0);
            scan.links_collected(0, &links(&[format!("{LAB}article/post-30")]));
            assert_eq!(scan.queue.len(), 1 + PAGES_PER_PARENT + 1);
            let notes = scan
                .log
                .iter()
                .filter(|line| line.text.contains("/article/*"))
                .count();
            // Posts 9 to 20 and 30, each once.
            assert_eq!((notes, scan.cut_parents.get("/article/*")), (1, Some(&13)));
            scan.start_report();
            assert!(logged(&scan, "13 page(s) under /article/* were left out"));
        }

        #[test]
        fn a_full_ledger_is_said_once_and_its_pages_counted() {
            let mut scan = sharing(None);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            // Three reads of 200 new pages each, the last read twice. The target is
            // the ledger's first page.
            for batch in [0, 1, 2, 2] {
                let pages: Vec<String> = (batch * 200..(batch + 1) * 200).map(lab_page).collect();
                scan.collecting.insert(0);
                scan.links_collected(0, &links(&pages));
            }
            let notes = scan
                .log
                .iter()
                .filter(|line| line.text.contains("The page ledger holds 500 pages"))
                .count();
            assert_eq!(
                (scan.queue.len(), scan.ledger_left_out, notes),
                (PAGE_CAP, 600 - (PAGE_CAP - 1), 1)
            );
            scan.start_report();
            assert!(logged(
                &scan,
                "101 page(s) were left out: the page ledger was full"
            ));
        }

        #[test]
        fn a_scan_s_endpoint_map_has_no_cap() {
            let scan = ScanRun::api_scan(LAB, None);
            assert!(scan.capture.lock().unwrap().map.is_uncapped());
        }

        #[test]
        fn the_start_pages_keep_the_per_parent_count() {
            let mut scan = exploring(None);
            let posts: Vec<String> = (1..21).map(|n| format!("{LAB}article/post-{n}")).collect();
            scan.set_links(&links(&posts));
            assert_eq!(
                (scan.links.len(), scan.cut_parents.get("/article/*")),
                (1 + PAGES_PER_PARENT, Some(&12))
            );
            assert!(logged(&scan, "More pages under /article/* are left out"));
        }

        fn article(n: u32) -> String {
            format!("{LAB}article/post-{n}")
        }

        /// A sharing scan with `pages` queued from one link read.
        fn with_queued(pages: &[String]) -> ScanRun {
            let mut scan = sharing(None);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.collecting.insert(0);
            scan.links_collected(0, &links(pages));
            scan
        }

        /// Workers on `pages` end done with an action each, after their tabs found
        /// the given number of new endpoints. One reap takes them all and the next
        /// samples them.
        fn explored(scan: &mut ScanRun, pages: &[(String, u32)]) {
            for (url, found) in pages {
                scan.queue.retain(|job| &job.url != url);
                if *found > 0 {
                    scan.found.insert(url.clone(), *found);
                }
                let mut turn = live_turn(url);
                (turn.done, turn.actions) = (true, 1);
                scan.pool.push(turn);
            }
            scan.reap_pool();
            scan.reap_pool();
        }

        /// An answered fetch the capture holds, sent from the page `referer`.
        fn call(
            id: &str,
            method: &str,
            url: &str,
            referer: &str,
            body: Option<&str>,
            response: &str,
        ) -> StoredRequest {
            StoredRequest {
                request_id: id.to_owned(),
                url: url.to_owned(),
                method: method.to_owned(),
                resource_type: "Fetch".to_owned(),
                // Later than any scan start.
                started_at: u64::MAX,
                completed_at: Some(u64::MAX),
                request_headers: Some(
                    [("Referer".to_owned(), referer.to_owned())]
                        .into_iter()
                        .collect(),
                ),
                request_post_data: body.map(str::to_owned),
                response_body: Some(response.to_owned()),
                ..StoredRequest::default()
            }
        }

        /// The worker on `url` ends after the page sent `calls` (url, body, response).
        fn explored_calling(scan: &mut ScanRun, url: &str, calls: &[(&str, Option<&str>, &str)]) {
            for (n, (call_url, body, response)) in calls.iter().enumerate() {
                let method = if body.is_some() { "POST" } else { "GET" };
                scan.call_answered(
                    None,
                    &call(
                        &format!("{url} {n}"),
                        method,
                        call_url,
                        url,
                        *body,
                        response,
                    ),
                );
            }
            explored(scan, &[(url.to_owned(), 0)]);
        }

        fn closed(scan: &ScanRun, shape: &str) -> bool {
            scan.shapes
                .iter()
                .any(|((_, key), run)| key == shape && run.closed)
        }

        fn shape_left(scan: &ScanRun, part: &str) -> usize {
            queued(scan).iter().filter(|url| url.contains(part)).count()
        }

        #[test]
        fn a_run_of_articles_is_cut_after_its_repeats() {
            let mut scan = with_queued(&(1..=6).map(article).collect::<Vec<_>>());
            for page in [(article(1), 3), (article(2), 0), (article(3), 0)] {
                explored(&mut scan, &[page]);
            }
            assert_eq!(
                (
                    shape_left(&scan, "/article/"),
                    scan.repeat_shapes.get("/article/*")
                ),
                (0, Some(&3))
            );
            // A later link of the shape is left out too, each page once.
            scan.collecting.insert(0);
            scan.links_collected(0, &links(&[article(7), article(7), article(4)]));
            assert_eq!(scan.repeat_shapes.get("/article/*"), Some(&4));
            let notes = scan
                .log
                .iter()
                .filter(|line| line.text.contains("2 pages of /article/* in a row"))
                .count();
            assert_eq!(notes, 1);
            scan.start_report();
            assert!(logged(
                &scan,
                "4 page(s) of /article/* were left out: its pages found no new endpoint"
            ));
        }

        #[test]
        fn a_page_whose_row_differs_is_explored_beside_its_kind() {
            let mut scan = with_queued(&[]);
            scan.collecting.insert(0);
            let states = ["paid", "paid", "open", "paid", "open"];
            let rows = states.iter().enumerate();
            let rows: Vec<Value> = rows
                .map(|(n, state)| json!([format!("{LAB}orders/{n}"), format!("{state} order")]))
                .collect();
            let text = Value::from(rows).to_string();
            scan.links_collected(0, &text);
            let orders = |scan: &ScanRun| -> Vec<String> {
                let orders = queued(scan).into_iter();
                orders.filter(|url| url.contains("/orders/")).collect()
            };
            let one_of_each = [0, 2].map(|n| format!("{LAB}orders/{n}"));
            assert_eq!(orders(&scan), one_of_each);
            // The same list again brings no further one.
            scan.collecting.insert(0);
            scan.links_collected(0, &text);
            assert_eq!(orders(&scan), one_of_each);
        }

        #[test]
        fn one_more_page_with_the_same_controls_stands_for_its_kind() {
            let names = ["bitcoin", "ether", "dash", "doge", "rules"];
            let pages = names.map(|name| format!("{LAB}coin/{name}"));
            for (alike, left) in [(true, 0), (false, 3)] {
                let mut scan = with_queued(&pages);
                for (at, name) in names[..2].iter().enumerate() {
                    let labels = match at == 0 || alike {
                        true => [format!("Buy {name}"), format!("Chart of {name}")],
                        false => ["Print".to_owned(), "Send it".to_owned()],
                    };
                    let labels = labels.map(|label| format!("button \"{label}\""));
                    let control = |label: &str| rever_tools_browser::explore_ledger::Control {
                        label: label.to_owned(),
                        form: None,
                        read_only: false,
                        acts: false,
                        opens: false,
                        for_good: false,
                        kin: String::new(),
                    };
                    let mut controls = labels.each_ref().map(|label| control(label)).to_vec();
                    controls.push(control("textbox \"Amount\""));
                    let key = shape(&pages[at]);
                    scan.share
                        .with(|ledger| ledger.saw(&key, &pages[at], &controls, None));
                }
                explored(&mut scan, &[(pages[0].clone(), 2)]);
                explored(&mut scan, &[(pages[1].clone(), 0)]);
                assert_eq!(shape_left(&scan, "/coin/"), left, "{alike}");
            }
        }

        #[test]
        fn a_page_with_a_new_endpoint_starts_the_repeats_again() {
            let mut scan = with_queued(&(1..=6).map(article).collect::<Vec<_>>());
            for page in [
                (article(1), 1),
                (article(2), 0),
                (article(3), 2),
                (article(4), 0),
            ] {
                explored(&mut scan, &[page]);
            }
            assert_eq!(
                (shape_left(&scan, "/article/"), scan.repeat_shapes.len()),
                (2, 0)
            );
        }

        #[test]
        fn distinct_hyphenated_screens_under_one_parent_are_not_cut() {
            let screens = [
                "career-status",
                "activity-log",
                "billing-info",
                "saved-jobs",
                "alert-rules",
            ]
            .map(|name| format!("{LAB}my/{name}"));
            let mut scan = with_queued(&screens);
            let each_new: Vec<(String, u32)> =
                screens[..3].iter().map(|url| (url.clone(), 1)).collect();
            for page in each_new {
                explored(&mut scan, &[page]);
            }
            assert_eq!(
                (shape_left(&scan, "/my/"), scan.repeat_shapes.len()),
                (2, 0)
            );
        }

        #[test]
        fn two_agents_ending_pages_of_one_shape_together_count_once() {
            let mut scan = with_queued(&(1..=6).map(article).collect::<Vec<_>>());
            explored(&mut scan, &[(article(1), 2)]);
            explored(&mut scan, &[(article(2), 0), (article(3), 0)]);
            let notes = scan
                .log
                .iter()
                .filter(|line| line.text.contains("in a row found no new endpoint"))
                .count();
            assert_eq!(
                (
                    notes,
                    shape_left(&scan, "/article/"),
                    scan.repeat_shapes.get("/article/*")
                ),
                (1, 0, Some(&3))
            );
        }

        #[test]
        fn a_group_closes_by_the_order_its_agents_began_and_not_by_who_ends_first() {
            let pages = ["ant", "bee", "cow", "dog", "elk", "fox"];
            let pages = pages.map(|word| format!("{LAB}shelf/{word}"));
            // Pages side by side, by the order they end in. One of them sent a new call.
            let closed_after = |ends: [usize; 5], news: usize| {
                let mut scan = with_queued(&pages);
                scan.found.insert(pages[news].clone(), 1);
                for at in ends {
                    let mut turn = live_turn(&pages[at]);
                    (turn.id, turn.done, turn.actions) = (at as u32 + 1, true, 1);
                    scan.pool.push(turn);
                    scan.reap_pool();
                }
                scan.reap_pool();
                closed(&scan, "/shelf/")
            };
            assert!(closed_after([0, 1, 2, 3, 4], 0) && closed_after([1, 0, 2, 3, 4], 0));
            // The page that was opened last found something: the group goes on.
            assert!(!closed_after([4, 0, 1, 2, 3], 4));
        }

        #[test]
        fn a_new_shape_goes_before_a_further_page_of_a_visited_one() {
            let mut scan = with_queued(&[article(1), article(2), format!("{LAB}pricing")]);
            scan.queue.retain(|job| job.url != LAB);
            scan.start_page(&article(1));
            scan.queue.retain(|job| job.url != article(1));
            let first = scan
                .next_page(|_| true)
                .map(|at| scan.queue[at].url.clone());
            scan.queue.retain(|job| !job.url.ends_with("pricing"));
            // Only a page of a visited shape is left: it still runs.
            let then = scan
                .next_page(|_| true)
                .map(|at| scan.queue[at].url.clone());
            assert_eq!(
                (first, then),
                (Some(format!("{LAB}pricing")), Some(article(2)))
            );
        }

        #[test]
        fn a_shape_visited_on_another_host_is_not_visited_on_the_target() {
            let mut scan = with_queued(&[article(1), format!("{LAB}pricing")]);
            scan.queue.retain(|job| job.url != LAB);
            scan.start_page("http://localhost:8099/article/post-9");
            // The target's /article/* is still new: it keeps its place before pricing.
            let first = scan
                .next_page(|_| true)
                .map(|at| scan.queue[at].url.clone());
            assert_eq!(
                (first, scan.visited_shapes.contains("localhost/article/*")),
                (Some(article(1)), true)
            );
        }

        #[test]
        fn a_new_call_counts_for_its_tab_page_else_its_referer_page() {
            let mut scan = with_queued(&[article(1), article(2)]);
            scan.tab_opened(&article(2), Some(2));
            let api = |path: &str| format!("{LAB}api/{path}");
            scan.call_answered(Some(2), &call("a", "GET", &api("a"), LAB, None, "{}"));
            // An SPA route pushed on the tab is in the Referer: the tab's page keeps it.
            scan.call_answered(
                Some(2),
                &call("b", "GET", &api("b"), &article(1), None, "{}"),
            );
            // Without a scan tab the Referer names the page.
            scan.call_answered(None, &call("f", "GET", &api("f"), &article(1), None, "{}"));
            // Seen before: the same request, then the same call again.
            scan.call_answered(None, &call("f", "GET", &api("f"), &article(1), None, "{}"));
            scan.call_answered(Some(2), &call("c", "GET", &api("a"), LAB, None, "{}"));
            // No scan page sent it (the user's own tab): it does not take the key.
            scan.call_answered(None, &call("g", "GET", &api("g"), LAB, None, "{}"));
            // Not answered yet, and an image.
            let mut open = call("d", "GET", &api("d"), LAB, None, "{}");
            open.completed_at = None;
            scan.call_answered(Some(2), &open);
            let mut image = call("e", "GET", &api("e"), LAB, None, "{}");
            image.resource_type = "Image".to_owned();
            scan.call_answered(Some(2), &image);
            assert_eq!(
                (
                    scan.found.get(&article(1)),
                    scan.found.get(&article(2)),
                    scan.novel.len()
                ),
                (Some(&1), Some(&2), 3)
            );
        }

        #[test]
        fn an_agent_that_only_sends_known_calls_with_other_fields_found_nothing() {
            let mut scan = with_queued(&[article(1)]);
            scan.tab_opened(&article(1), Some(2));
            let sends = |scan: &mut ScanRun, id: &str, method: &str, body: &str| {
                let url = format!("{LAB}api/baskets/7");
                scan.call_answered(Some(2), &call(id, method, &url, LAB, None, body));
            };
            sends(&mut scan, "a", "GET", r#"{"lines":[]}"#);
            let mut agent = live_turn(&article(1));
            agent.news_before = scan.news.len();
            // Its basket has a line and a voucher now.
            sends(&mut scan, "b", "GET", r#"{"lines":[{"id":1}],"off":2}"#);
            assert_eq!((scan.novel.len(), scan.finds_of(&agent).len()), (2, 0));
            sends(&mut scan, "c", "POST", "{}");
            let found = format!("POST {LAB}api/baskets/:id");
            assert_eq!(scan.finds_of(&agent), [found]);
            // Another page sent it.
            agent.url = Some(article(2));
            assert_eq!(scan.finds_of(&agent).len(), 0);
        }

        #[test]
        fn a_form_a_file_and_an_open_connection_count_for_their_page() {
            let mut scan = with_queued(&[article(1)]);
            scan.tab_opened(&article(1), Some(2));
            let typed = |id: &str, method: &str, kind: &str, mime: Option<&str>| StoredRequest {
                resource_type: kind.to_owned(),
                mime_type: mime.map(str::to_owned),
                status: Some(200),
                ..call(id, method, &format!("{LAB}api/{id}"), LAB, None, "")
            };
            // Loading a page is no call.
            scan.call_answered(Some(2), &typed("a", "GET", "Document", Some("text/html")));
            assert_eq!(scan.found.get(&article(1)), None);
            scan.call_answered(Some(2), &typed("b", "POST", "Document", Some("text/html")));
            scan.call_answered(Some(2), &typed("c", "GET", "Document", Some("text/csv")));
            // Neither a socket nor a stream ends.
            let mut socket = typed("d", "GET", "WebSocket", None);
            let mut stream = typed("e", "GET", "XHR", None);
            let accept = ("Accept".to_owned(), "text/event-stream".to_owned());
            stream.request_headers = Some([accept].into());
            for row in [&mut socket, &mut stream] {
                (row.status, row.completed_at) = (None, None);
                scan.call_answered(Some(2), row);
            }
            assert_eq!(scan.found.get(&article(1)), Some(&4));
        }

        #[test]
        fn the_target_host_is_as_typed_or_landed_and_its_www_form() {
            let mut scan = ScanRun::api_scan("https://shop.test/", None);
            let host_group = |scan: &ScanRun, url: &str| {
                scan.repeat_groups(url)
                    .into_iter()
                    .any(|(group, _)| group == Group::Host)
            };
            let www = host_group(&scan, "https://www.shop.test/p");
            let before = host_group(&scan, "https://store.shop-cdn.test/p");
            scan.target_landed("https://store.shop-cdn.test/home");
            assert_eq!(
                (
                    www,
                    before,
                    host_group(&scan, "https://store.shop-cdn.test/p"),
                    host_group(&scan, "https://www.store.shop-cdn.test/p"),
                    host_group(&scan, "https://blog.shop.test/p"),
                ),
                (false, true, false, false, true)
            );
            // A shape on another host is its own group.
            assert_eq!(
                scan.repeat_groups("https://blog.shop.test/docs/intro"),
                [
                    (Group::Words, "blog.shop.test/docs/".to_owned()),
                    (Group::Host, "blog.shop.test".to_owned()),
                ]
            );
        }

        #[test]
        fn an_idle_cut_before_any_action_counts_as_a_failed_page() {
            let stopped_after = |actions: u8| {
                let mut scan = exploring(None);
                scan.set_links("");
                let mut spawned = 0;
                pump(&mut scan, &mut spawned);
                scan.pool.extend((1..=3).map(|n| {
                    let mut turn = live_turn(&lab_page(n));
                    (turn.limit, turn.calls, turn.actions) = (Some(Duration::ZERO), 2, actions);
                    turn
                }));
                pump(&mut scan, &mut spawned);
                scan.stop
            };
            assert_eq!((stopped_after(0), stopped_after(1)), (true, false));
        }

        #[test]
        fn graphql_screens_under_one_parent_stay_open() {
            let screens = ["career-status", "activity-log", "job-offers", "saved-posts"]
                .map(|name| format!("{LAB}my/{name}"));
            let mut scan = with_queued(&screens);
            let graphql = format!("{LAB}graphql");
            for (screen, (op, data)) in screens.iter().zip([
                ("CareerStatus", "career"),
                ("ActivityLog", "events"),
                ("JobOffers", "offers"),
            ]) {
                let body =
                    format!(r#"{{"operationName":"{op}","query":"q","variables":{{"first":10}}}}"#);
                let response = format!(r#"{{"data":{{"{data}":[{{"id":1}}]}}}}"#);
                explored_calling(&mut scan, screen, &[(&graphql, Some(&body), &response)]);
            }
            assert_eq!(
                (closed(&scan, "/my/*"), shape_left(&scan, "/my/")),
                (false, 1)
            );
        }

        #[test]
        fn articles_calling_their_own_slug_close_their_shape() {
            let mut scan = with_queued(&(1..=6).map(article).collect::<Vec<_>>());
            for n in 1..=3 {
                let api = format!("{LAB}api/articles/post-{n}");
                explored_calling(
                    &mut scan,
                    &article(n),
                    &[(&api, None, r#"{"title":"t","body":"b"}"#)],
                );
            }
            assert_eq!(
                (closed(&scan, "/article/*"), shape_left(&scan, "/article/")),
                (true, 0)
            );
        }

        #[test]
        fn third_party_calls_find_nothing_new() {
            let mut scan = with_queued(&(1..=6).map(article).collect::<Vec<_>>());
            for n in 1..=3 {
                let rum = format!("https://rum.vendor.test/v2/{n}/view?session={n}");
                explored_calling(&mut scan, &article(n), &[(&rum, Some("{}"), "{}")]);
            }
            assert_eq!((closed(&scan, "/article/*"), scan.novel.len()), (true, 0));
        }

        #[test]
        fn a_call_answered_after_its_worker_ended_still_counts() {
            let mut scan = with_queued(&(1..=6).map(article).collect::<Vec<_>>());
            explored(&mut scan, &[(article(1), 1)]);
            scan.queue.retain(|job| job.url != article(2));
            let mut turn = live_turn(&article(2));
            (turn.done, turn.actions) = (true, 1);
            scan.pool.push(turn);
            scan.reap_pool();
            let comments = format!("{LAB}api/comments");
            scan.call_answered(
                None,
                &call("late", "GET", &comments, &article(2), None, "[]"),
            );
            scan.reap_pool();
            explored(&mut scan, &[(article(3), 0)]);
            assert!(!closed(&scan, "/article/*"));
        }

        #[test]
        fn a_typed_page_count_fills_again_after_a_shape_closes() {
            let mut scan = sharing(Some(5));
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.collecting.insert(0);
            scan.links_collected(0, &links(&(1..=6).map(article).collect::<Vec<_>>()));
            explored(&mut scan, &[(article(1), 1)]);
            explored(&mut scan, &[(article(2), 0)]);
            explored(&mut scan, &[(article(3), 0)]);
            let team = format!("{LAB}team");
            scan.collecting.insert(0);
            scan.links_collected(0, &links(std::slice::from_ref(&team)));
            assert_eq!(
                (closed(&scan, "/article/*"), queued(&scan).contains(&team)),
                (true, true)
            );
        }

        #[test]
        fn screens_under_one_parent_are_never_cut() {
            let mut scan = sharing(None);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.collecting.insert(0);
            let screens = [
                "users", "orders", "billing", "team", "audit", "settings", "keys", "hooks", "logs",
                "plans",
            ]
            .map(|name| format!("{LAB}admin/{name}"));
            scan.links_collected(0, &links(&screens));
            assert_eq!((scan.queue.len(), scan.cut_parents.len()), (11, 0));
        }

        #[test]
        fn a_scan_without_workers_cuts_no_start_page() {
            let mut scan = ScanRun::api_scan(LAB, None);
            scan.set_explore(false, false);
            let items: Vec<String> = (1..21).map(|n| format!("{LAB}item/post-{n}")).collect();
            scan.set_links(&links(&items));
            assert_eq!((scan.links.len(), scan.cut_parents.len()), (16, 0));
        }

        #[test]
        fn a_page_s_parent_is_its_shape_without_the_last_segment() {
            assert_eq!(
                [
                    format!("{LAB}article/how-to"),
                    format!("{LAB}user/12/posts/a_b?page=2"),
                    format!("{LAB}about"),
                    format!("{LAB}app#/item/x2"),
                    format!("{LAB}#!/orders"),
                    format!("{LAB}admin/users"),
                    format!("{LAB}product/12"),
                ]
                .map(|url| parent_shape(&url)),
                [
                    Some("/article/*".to_owned()),
                    Some("/user/:id/posts/*".to_owned()),
                    None,
                    Some("/app#/item/*".to_owned()),
                    None,
                    None,
                    Some("/product/*".to_owned()),
                ]
            );
        }

        #[test]
        fn a_scan_without_workers_watches_16_pages_at_most() {
            let mut scan = ScanRun::api_scan(LAB, None);
            scan.set_explore(false, false);
            scan.set_links(&links(&(1..41).map(lab_page).collect::<Vec<_>>()));
            assert_eq!((scan.pages(), scan.links.len()), (Some(16), 16));
        }

        #[test]
        fn the_pages_stat_reads_right_with_and_without_a_limit() {
            assert_eq!(
                [pages_label(3, Some(16)), pages_label(3, None)],
                ["3 of 16", "3"]
            );
            assert_eq!(
                [ScanPurpose::RedTeam, ScanPurpose::ApiScan].map(pages_placeholder),
                ["24", "all"]
            );
        }

        #[test]
        fn a_scan_without_a_page_limit_logs_its_pages_as_null() {
            let dir = Scratch::new("nolimit");
            let mut scan = ScanRun::api_scan(LAB, None);
            scan.set_explore(true, false);
            scan.open_run_log(dir.path(), "ClaudeCode test-model");
            let path = scan.close_run_log(0, 0).expect("the scan had a log");
            let start = events(&path)
                .into_iter()
                .find(|line| line["event"] == "scan_start")
                .unwrap();
            assert_eq!(
                (
                    &start["pages"],
                    &start["budget"]["pages"],
                    &start["budget"]["per_parent"]
                ),
                (&Value::Null, &Value::Null, &json!(PAGES_PER_PARENT))
            );
        }

        #[test]
        fn a_scan_that_cannot_explore_goes_back_to_the_probe_pool() {
            let mut scan = ScanRun::api_scan(LAB, 16);
            scan.set_explore(true, false);
            let exploring = scan.agent_slots();
            scan.set_explore(false, false);
            assert_eq!((exploring, scan.parallel), (5, MAX_PARALLEL));
        }

        #[test]
        fn an_api_scan_has_no_page_limit_and_a_red_team_scan_opens_24() {
            assert_eq!(
                (
                    default_pages(ScanPurpose::ApiScan),
                    default_pages(ScanPurpose::RedTeam)
                ),
                (None, Some(24))
            );
        }

        #[test]
        fn usage_outside_an_explore_scan_changes_nothing() {
            let mut scan = ScanRun::api_scan(LAB, 8);
            let mut turn = live_turn(LAB);
            scan.apply_events(&mut turn, vec![usage(6_000_000, 0)]);
            assert_eq!(
                (turn.done, scan.stop, scan.explore_tokens),
                (false, false, 0)
            );
        }

        #[test]
        fn token_counts_are_grouped_by_thousands() {
            assert_eq!(
                [0, 999, 1_000, 600_000, 3_000_000].map(grouped),
                ["0", "999", "1,000", "600,000", "3,000,000"]
            );
        }

        #[test]
        fn the_public_explore_tools_are_the_seven_less_list_requests() {
            let expected: Vec<&str> = EXPLORE_TOOLS
                .iter()
                .copied()
                .filter(|tool| *tool != "list_requests")
                .collect();
            assert_eq!(EXPLORE_TOOLS_PUBLIC, expected.as_slice());
        }

        #[test]
        fn the_explore_tools_are_the_seven_of_the_design() {
            assert_eq!(EXPLORE_TOOLS.len(), 7);
            assert!(
                EXPLORE_ACTIONS
                    .iter()
                    .all(|tool| EXPLORE_TOOLS.contains(tool))
            );
            for attack in [
                "sqli_probe",
                "noauth_probe",
                "browser_evaluate",
                "finding_add",
            ] {
                assert!(!EXPLORE_TOOLS.contains(&attack));
            }
        }

        /// The target of `scan` loaded and had the time to put its links in.
        fn loaded_and_settled(scan: &mut ScanRun) {
            if let Some(reads) = scan.start_reads.as_mut() {
                reads.loaded = Instant::now().checked_sub(LINKS_SETTLE);
            }
        }

        #[test]
        fn a_page_for_each_agent_ends_the_start_reads_at_once_and_fewer_wait() {
            let names = ["orders", "users", "billing", "teams"].map(named);
            for (found, opens) in [(4, 4), (3, 0)] {
                let mut scan = sharing(8);
                let mut spawned = 0;
                scan.start_page_loaded();
                pump(&mut scan, &mut spawned);
                let first = scan.links_wait(0);
                scan.links_collected(0, &links(&names[..found]));
                let tabs = opened(&pump(&mut scan, &mut spawned));
                assert_eq!((first, tabs.len()), (Duration::ZERO, opens));
                // The read after it waits for the page and not for itself.
                if opens == 0 {
                    let wait = scan.links_wait(0);
                    assert!(wait > LINKS_SETTLE / 2 && wait <= LINKS_SETTLE, "{wait:?}");
                    loaded_and_settled(&mut scan);
                    assert_eq!(scan.links_wait(0), Duration::ZERO);
                }
            }
        }

        #[test]
        fn the_links_of_a_page_are_read_when_its_last_use_settled() {
            let mut scan = sharing(8);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.queue.clear();
            // Used at the end of its session, and long before it.
            for (ago, left) in [(Duration::ZERO, true), (LINKS_SETTLE, false)] {
                let mut turn = live_turn(LAB);
                turn.pace.called = Instant::now().checked_sub(ago);
                turn.done = true;
                scan.pool.push(turn);
                scan.reap_pool();
                assert_eq!(scan.links_wait(0) > Duration::ZERO, left, "{ago:?}");
                scan.links_collected(0, "");
            }
        }

        #[test]
        fn the_quiet_seconds_count_from_the_last_call_of_a_worker() {
            let mut scan = sharing(8);
            scan.set_links("");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.queue.clear();
            let old = Instant::now().checked_sub(2 * QUIET_MIN).unwrap();
            for (called, quiet) in [(Some(Instant::now()), false), (Some(old), true)] {
                scan.quiet = Some(Quiet::new(old));
                let mut turn = live_turn(LAB);
                turn.pace.called = called;
                turn.done = true;
                scan.pool.push(turn);
                scan.reap_pool();
                for tile in &mut scan.tabs {
                    tile.status = TabStatus::Done;
                }
                assert_eq!(scan.api_settled(Instant::now(), 0), quiet);
            }
        }

        /// Lets the next start read of `scan` go now instead of after its short wait.
        fn read_again_now(scan: &mut ScanRun) {
            if let Some(reads) = scan.start_reads.as_mut() {
                reads.next = Instant::now();
            }
        }

        #[test]
        fn the_start_read_waits_for_the_target_page_to_load() {
            let mut scan = sharing(8);
            let mut spawned = 0;
            let unloaded: Vec<ScanAction> =
                (0..3).flat_map(|_| pump(&mut scan, &mut spawned)).collect();
            let tab = scan.start_tab_unloaded();
            scan.start_page_loaded();
            let loaded = pump(&mut scan, &mut spawned);
            assert_eq!(
                (unloaded, tab, loaded),
                (Vec::new(), Some(0), vec![ScanAction::CollectLinks(0)])
            );
        }

        #[test]
        fn a_first_read_of_no_links_then_three_starts_four_tabs_and_workers_together() {
            let mut scan = sharing(8);
            let mut spawned = 0;
            loaded_and_settled(&mut scan);
            let first = pump(&mut scan, &mut spawned);
            scan.links_collected(0, "[]");
            let waiting = pump(&mut scan, &mut spawned);
            read_again_now(&mut scan);
            let second = pump(&mut scan, &mut spawned);
            let before_second_answer = spawned;
            scan.links_collected(
                0,
                &links(&[named("orders"), named("users"), named("billing")]),
            );
            let tabs = opened(&pump(&mut scan, &mut spawned));
            scan.tab_opened(&named("orders"), Some(1));
            pump(&mut scan, &mut spawned);
            let one_tab_open = spawned;
            scan.tab_opened(&named("users"), Some(2));
            scan.tab_opened(&named("billing"), Some(3));
            pump(&mut scan, &mut spawned);
            assert_eq!(
                (
                    first,
                    waiting,
                    second,
                    before_second_answer,
                    tabs,
                    one_tab_open,
                    spawned
                ),
                (
                    vec![ScanAction::CollectLinks(0)],
                    Vec::new(),
                    vec![ScanAction::CollectLinks(0)],
                    0,
                    vec![named("orders"), named("users"), named("billing")],
                    0,
                    4
                )
            );
        }

        #[test]
        fn a_site_with_no_links_starts_its_one_worker_within_the_bound() {
            let mut scan = sharing(8);
            let mut spawned = 0;
            // The page never says it loaded: the bound alone lets the read go.
            if let Some(reads) = scan.start_reads.as_mut() {
                reads.opened = Instant::now() - SCAN_LINKS_WAIT;
            }
            let read = pump(&mut scan, &mut spawned);
            scan.links_collected(0, "[]");
            pump(&mut scan, &mut spawned);
            pump(&mut scan, &mut spawned);
            assert_eq!((read, spawned), (vec![ScanAction::CollectLinks(0)], 1));
        }

        #[test]
        fn links_that_stay_the_same_start_the_scan_before_the_bound() {
            let mut scan = sharing(8);
            let mut spawned = 0;
            scan.start_page_loaded();
            pump(&mut scan, &mut spawned);
            scan.links_collected(0, &links(&[named("orders")]));
            if let Some(reads) = scan.start_reads.as_mut() {
                reads.same_since = Instant::now() - START_SETTLE;
            }
            read_again_now(&mut scan);
            let read = pump(&mut scan, &mut spawned);
            scan.links_collected(0, &links(&[named("orders")]));
            let tabs = opened(&pump(&mut scan, &mut spawned));
            assert_eq!(
                (read, tabs),
                (vec![ScanAction::CollectLinks(0)], vec![named("orders")])
            );
        }

        #[test]
        fn the_target_tab_is_driven_while_the_scan_reads_its_links() {
            let scan = sharing(8);
            assert_eq!((scan.drives_slot(0), scan.drives_slot(1)), (true, false));
        }

        #[test]
        fn an_exploring_scan_drives_its_tabs_between_workers() {
            let mut scan = sharing(8);
            scan.set_links(&links(&[named("orders")]));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(&named("orders"), Some(1));
            let driven = (
                scan.drives_slot(0),
                scan.drives_slot(1),
                scan.drives_slot(2),
            );
            assert_eq!(driven, (true, true, false));
        }

        #[test]
        fn a_red_team_scan_does_not_drive_its_page_tabs() {
            let mut scan = ScanRun::new(LAB, 3, "probe");
            scan.tab_opened(&named("orders"), Some(1));
            assert!(!scan.drives_slot(1));
        }

        #[test]
        fn each_start_read_writes_its_link_count_to_the_scan_log() {
            let dir = Scratch::new("start-reads");
            let mut scan = ScanRun::api_scan(LAB, 8);
            scan.set_explore(true, false);
            scan.open_run_log(dir.path(), "ClaudeCode test-model");
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(LAB, Some(0));
            scan.start_page_loaded();
            pump(&mut scan, &mut spawned);
            scan.links_collected(0, "[]");
            read_again_now(&mut scan);
            pump(&mut scan, &mut spawned);
            scan.links_collected(0, &links(&[named("orders"), named("users")]));
            let path = scan.close_run_log(0, 0).expect("the scan had a log");
            let counts: Vec<Value> = events(&path)
                .iter()
                .filter(|event| event["event"] == "start_links")
                .map(|event| event["links"].clone())
                .collect();
            assert_eq!(counts, [json!(0), json!(2)]);
        }

        #[test]
        fn the_scan_start_names_no_memory_cap() {
            let dir = Scratch::new("no-memory-cap");
            let mut scan = ScanRun::api_scan(LAB, 8);
            scan.set_explore(true, false);
            scan.open_run_log(dir.path(), "ClaudeCode test-model");
            let path = scan.close_run_log(0, 0).expect("the scan had a log");
            let start = events(&path)
                .into_iter()
                .find(|event| event["event"] == "scan_start")
                .expect("a scan_start event");
            assert_eq!(start["budget"].get("memory_mb"), None);
        }

        fn numbers(scan: &ScanRun) -> Vec<(u32, usize)> {
            scan.agents()
                .iter()
                .map(|agent| (agent.number, agent.tab))
                .collect()
        }

        #[test]
        fn agents_are_numbered_in_the_order_their_tabs_joined() {
            let mut scan = sharing(8);
            scan.set_links(&links(&[named("orders"), named("users")]));
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.tab_opened(&named("users"), Some(2));
            scan.tab_opened(&named("orders"), Some(1));
            let pages: Vec<String> = scan.agents().into_iter().map(|agent| agent.page).collect();
            assert_eq!(
                (numbers(&scan), pages),
                (
                    vec![(1, 0), (2, 2), (3, 1)],
                    vec![LAB.to_owned(), named("users"), named("orders")]
                )
            );
        }

        #[test]
        fn a_tab_that_loads_its_next_page_keeps_its_agent() {
            let mut scan = sharing(8);
            scan.loading.insert(0, named("orders"));
            scan.tab_opened(&named("orders"), Some(0));
            let agents = scan.agents();
            assert_eq!(
                (numbers(&scan), agents[0].page.as_str()),
                (vec![(1, 0)], named("orders").as_str())
            );
        }

        #[test]
        fn the_number_of_a_lost_tab_is_never_given_again() {
            let mut scan = sharing(8);
            scan.tab_opened(&named("orders"), Some(1));
            scan.loading.insert(1, named("users"));
            scan.tab_lost(&named("users"));
            scan.tab_opened(&named("billing"), Some(1));
            assert_eq!(numbers(&scan), [(1, 0), (3, 1)]);
        }

        #[test]
        fn a_worker_call_gives_its_agent_the_action_and_the_count() {
            let mut scan = sharing(8);
            let mut turn = live_turn(LAB);
            scan.apply_events(&mut turn, action("browser_click", LAB));
            scan.pool.push(turn);
            let agent = scan.agents().remove(0);
            assert_eq!(
                (
                    agent.working,
                    agent.actions,
                    agent.endpoints,
                    agent.action.is_some_and(|text| !text.is_empty())
                ),
                (true, 1, Some(0), true)
            );
        }

        #[test]
        fn the_header_reads_the_saved_count_until_the_next_map_update() {
            use rever_core::traffic::{RequestPatch, TrafficStore};
            let mut scan = ScanRun::api_scan(LAB, 8);
            let mut store = TrafficStore::default();
            store.upsert(
                RequestPatch {
                    request_id: "test".to_owned(),
                    url: Some(format!("{LAB}api/widgets")),
                    method: Some("GET".into()),
                    resource_type: Some("XHR".into()),
                    status: Some(200),
                    ..Default::default()
                },
                10,
            );
            scan.capture.lock().unwrap().map.apply(&store);
            scan.refresh_site_endpoints(false);
            assert_eq!(scan.site_endpoints(), 1);
            scan.capture.lock().unwrap().map =
                rever_ui_apimap::api_map_panel::EndpointMap::uncapped();
            assert_eq!(scan.site_endpoints(), 1);
            scan.refresh_site_endpoints(false);
            assert_eq!(scan.site_endpoints(), 0);
        }

        #[test]
        fn the_watch_caption_thinks_only_between_calls_of_a_live_worker() {
            let mut scan = sharing(8);
            let mut turn = live_turn(LAB);
            let mut events = action("browser_click", LAB);
            let result = events.pop().unwrap();
            scan.apply_events(&mut turn, events);
            scan.pool.push(turn);
            assert!(scan.thinking(0).is_none());
            let mut turn = scan.pool.pop().unwrap();
            scan.apply_events(&mut turn, vec![result]);
            scan.pool.push(turn);
            assert!(scan.thinking(0).is_some());
            scan.phase = Phase::Workers;
            assert!(scan.watch_running(0));
            assert!(!scan.watch_running(1));
            scan.pause_until = Some(Instant::now() + Duration::from_secs(1));
            assert!(!scan.watch_running(0));
            scan.pause_until = None;
            scan.stop = true;
            assert!(!scan.watch_running(0));
            scan.stop = false;
            for phase in [Phase::Report, Phase::Done, Phase::Failed("test".into())] {
                scan.phase = phase;
                assert!(!scan.watch_running(0));
            }
            scan.phase = Phase::Workers;
            scan.pool[0].done = true;
            assert!(!scan.watch_running(0));
            assert!(scan.thinking(0).is_none());
        }

        #[test]
        fn an_agent_keeps_its_last_action_after_its_worker_ended() {
            let mut scan = sharing(8);
            let mut turn = live_turn(LAB);
            scan.apply_events(&mut turn, action("browser_click", LAB));
            turn.done = true;
            scan.pool.push(turn);
            let agent = scan.agents().remove(0);
            assert_eq!((agent.working, agent.action.is_some()), (false, true));
        }

        #[test]
        fn a_worker_log_line_names_its_agent() {
            let mut scan = sharing(8);
            scan.tab_opened(&named("orders"), Some(1));
            let mut turn = live_turn(&named("orders"));
            scan.apply_events(&mut turn, action("browser_click", &named("orders")));
            let tagged: Vec<Option<u32>> = scan
                .log
                .iter()
                .filter(|line| line.kind == LineKind::Tool)
                .map(|line| line.agent)
                .collect();
            assert_eq!(tagged, [Some(2)]);
        }

        #[test]
        fn a_scan_line_without_a_worker_names_no_agent() {
            let scan = sharing(8);
            assert!(scan.log.iter().all(|line| line.agent.is_none()));
        }

        #[test]
        fn the_page_budget_is_readable() {
            assert_eq!((sharing(8).pages(), sharing(None).pages()), (Some(8), None));
        }

        #[test]
        fn a_red_team_page_tab_is_an_agent_without_an_action_cap() {
            let mut scan = ScanRun::new(LAB, 3, "probe");
            scan.tab_opened(&named("orders"), Some(4));
            let agent = scan.agents().remove(0);
            assert_eq!((agent.number, agent.tab, agent.endpoints), (1, 4, None));
        }

        #[test]
        fn before_a_read_the_target_is_the_one_page_found() {
            assert_eq!(sharing(8).pages_found(), Some(vec![LAB.to_owned()]));
        }

        #[test]
        fn a_read_that_waits_for_more_shows_the_pages_it_found() {
            let mut scan = sharing(8);
            scan.start_page_loaded();
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.links_collected(0, &links(&[named("orders")]));
            assert_eq!(
                scan.pages_found(),
                Some(vec![LAB.to_owned(), named("orders")])
            );
        }

        #[test]
        fn once_the_scan_took_its_pages_none_are_shown_as_found() {
            let mut scan = sharing(8);
            loaded_and_settled(&mut scan);
            let mut spawned = 0;
            pump(&mut scan, &mut spawned);
            scan.links_collected(0, &links(&[named("orders"), named("users")]));
            pump(&mut scan, &mut spawned);
            assert_eq!(scan.pages_found(), None);
        }

        #[test]
        fn an_exploring_scan_starts_with_five_agents() {
            assert_eq!(sharing(16).agent_slots(), 5);
        }

        #[test]
        fn the_users_number_of_agents_holds_without_a_cap() {
            let mut scan = ScanRun::api_scan(LAB, None);
            scan.set_agents(Some(40));
            scan.set_explore(true, false);
            assert_eq!(scan.agent_slots(), 40);
        }

        #[test]
        fn a_red_team_scan_starts_with_the_agents_it_had() {
            let scan = ScanRun::new(LAB, 8, "full");
            assert_eq!(scan.agent_slots(), 4);
        }

        #[test]
        fn a_rate_limit_never_adds_an_agent() {
            let mut scan = ScanRun::api_scan(LAB, None);
            scan.set_agents(Some(1));
            scan.slow_down("429 rate limit");
            assert_eq!(scan.agent_slots(), 1);
        }

        fn agent(number: u32, working: bool) -> ScanAgent {
            ScanAgent {
                number,
                tab: number as usize,
                page: String::new(),
                working,
                actions: 0,
                endpoints: None,
                fruitless: 0,
                action: None,
            }
        }

        #[test]
        fn the_view_shows_the_agent_the_user_picked() {
            let agents = [agent(1, true), agent(2, false)];
            assert_eq!(shown_agent(&agents, Some(2)).map(|a| a.number), Some(2));
        }

        #[test]
        fn without_a_pick_the_view_shows_the_first_agent_at_work() {
            let agents = [agent(1, false), agent(2, true), agent(3, true)];
            assert_eq!(shown_agent(&agents, None).map(|a| a.number), Some(2));
        }

        #[test]
        fn a_picked_agent_that_left_gives_way_to_one_at_work() {
            let agents = [agent(2, false), agent(3, true)];
            assert_eq!(shown_agent(&agents, Some(1)).map(|a| a.number), Some(3));
        }

        #[test]
        fn with_no_agent_at_work_the_view_shows_the_first_and_with_none_nothing() {
            let agents = [agent(4, false), agent(5, false)];
            assert_eq!(
                (
                    shown_agent(&agents, None).map(|a| a.number),
                    shown_agent(&[], None).is_none()
                ),
                (Some(4), true)
            );
        }
    }
}
