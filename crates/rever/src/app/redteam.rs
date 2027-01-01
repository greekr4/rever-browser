use std::sync::atomic::Ordering;
use std::time::Duration;

use futures::channel::oneshot;
use gpui::{
    App, AppContext, AsyncApp, Bounds, Context, TitlebarOptions, WeakEntity, WindowBounds,
    WindowOptions, px, size,
};
use rever_core::address::normalize_address;
use rever_core::traffic::ListFilter;
use rever_scope::site_pause::STEP;
use rever_tools_api::tool::ToolContext;
use rever_tools_browser::cdp_eval::everywhere;
use rever_ui_chat::model_picker::ModelPickerProps;
use rever_ui_state::constants::AcpAgentId;

use url::Url;

use crate::bridge;
use crate::engine::TabId;
use crate::scan::ScanPurpose;
use crate::scan_report::{ends_row, link_rows, path_row, takes_row};

use super::chat::model_names;
use super::{Browser, SCAN_SPACE, Tab, TabKind, data_dir, is_web_url, now_ms, tool_registry};

pub(crate) mod check_again;
mod history;

#[derive(Clone, Copy)]
pub(super) enum TargetSource {
    Page,
    Typed,
    Launch,
}

impl TargetSource {
    pub(super) fn edited(&mut self, text: &str) {
        if !matches!(self, Self::Launch) {
            *self = if text.is_empty() {
                Self::Page
            } else {
                Self::Typed
            };
        }
    }

    fn follows(self, running: bool) -> bool {
        matches!(self, Self::Page) && !running
    }

    pub(super) fn page(self, tab: &Tab, running: bool) -> Option<&str> {
        (self.follows(running)
            && tab.kind == TabKind::Web
            && tab.space != SCAN_SPACE
            && is_web_url(&tab.url))
        .then_some(tab.url.as_str())
    }
}

/// The last page stays paired with its tab while setup or a local report is in front.
pub(super) struct ScanTarget {
    pub(super) source: TargetSource,
    pub(super) page: Option<(TabId, String)>,
    pending_page: Option<TabId>,
    pub(super) ask: Option<String>,
}

impl ScanTarget {
    pub(super) fn new(tab: &Tab) -> Self {
        Self {
            source: TargetSource::Page,
            page: TargetSource::Page
                .page(tab, false)
                .map(|url| (tab.id, url.to_owned())),
            pending_page: None,
            ask: None,
        }
    }

    pub(super) fn session_tab(&self, tabs: &[Tab], active: usize) -> Option<TabId> {
        if let Some((id, _)) = &self.page
            && tabs
                .iter()
                .any(|tab| tab.id == *id && TargetSource::Page.page(tab, false).is_some())
        {
            return Some(*id);
        }
        // The original page closed. Never copy the local report tab's session.
        let front = &tabs[super::front_web_tab(tabs, active)?];
        is_web_url(&front.url).then_some(front.id)
    }

    /// The target the question on screen is about. A Red Team scan has one only about the
    /// user's own site.
    pub(super) fn visible_ask(&self, purpose: ScanPurpose) -> Option<&str> {
        self.ask
            .as_deref()
            .filter(|asked| purpose == ScanPurpose::ApiScan || crate::scan::is_own_site(asked))
    }

    pub(super) fn edited(&mut self, text: &str) {
        self.pending_page = None;
        self.source.edited(text);
        self.ask = None;
    }

    pub(super) fn open_from(
        &mut self,
        tab: &Tab,
        running: bool,
        field: &super::Entity<super::TextInput>,
        cx: &mut App,
    ) {
        // An explicit request can replace a typed or launched target. A popup
        // may still be blank until its first URL arrives behind setup.
        if !running && tab.kind == TabKind::Web && tab.space != SCAN_SPACE {
            self.pending_page = Some(tab.id);
        }
        self.sync(tab, tab.id, true, running, field, cx);
    }

    pub(super) fn sync(
        &mut self,
        tab: &Tab,
        active: TabId,
        setup: bool,
        running: bool,
        field: &super::Entity<super::TextInput>,
        cx: &mut App,
    ) -> bool {
        // A redirect can finish after the user has already switched to setup.
        let requested = self.pending_page == Some(tab.id);
        if requested && !matches!(tab.url.as_str(), "" | "about:blank") {
            self.pending_page = None;
        } else if tab.id != active && self.page.as_ref().is_none_or(|(id, _)| *id != tab.id) {
            return false;
        }
        if TargetSource::Page.page(tab, false).is_some() {
            if requested && !running {
                self.source = TargetSource::Page;
            }
            if tab.id == active {
                self.pending_page = None;
            }
            self.page = Some((tab.id, tab.url.clone()));
        } else if tab.id != active {
            return false;
        }
        let Some((_, url)) = &self.page else {
            return false;
        };
        if !setup || !self.source.follows(running) || field.read(cx).text() == url {
            return false;
        }
        self.ask = None;
        field.update(cx, |input, cx| input.set_text(url.clone(), cx));
        true
    }
}

/// What the HTML report of a finished Red Team scan shows. The scan's notes
/// ([`crate::scan::ScanRun::notes`]) are in its Markdown report, which the HTML includes below
/// its map. That the site refused the start page stands above the map too.
fn red_team_input(
    scan: &crate::scan::ScanRun,
    captured: &[rever_ui_apimap::api_map_panel::ApiEndpoint],
    shelf: &[rever_cli_spec::shelf::ShelfSite],
    findings: Vec<rever_tools_redteam::findings::Finding>,
    lang: rever_ui_kit::i18n::Lang,
) -> rever_scan_report::ReportInput {
    let mut meta = crate::scan_report::report_meta(
        scan.target(),
        scan.intensity(),
        scan.pages_seen(),
        scan.elapsed_secs(),
        scan.fenced(),
        now_ms(),
    );
    meta.model = scan.answered_by();
    let seen = scan.capture.lock().unwrap().map.sorted();
    let mut input = crate::scan_report::report_input(
        meta,
        scan.target(),
        &seen,
        captured,
        shelf,
        findings,
        scan.report.clone(),
    );
    scan.drop_tried(&seen, &mut input.endpoints);
    input
        .notes
        .extend(scan.unchecked_note(lang).map(str::to_owned));
    input.notes.extend(scan.start_note(lang));
    input
}

/// The address a scan of what stands in the target `field` runs on. Without a scheme
/// `localhost:3000` is no loopback host for the fence and no site for the stored findings.
fn typed_target(field: &super::Entity<super::TextInput>, cx: &App) -> String {
    normalize_address(field.read(cx).text())
}

/// A new Red Team scan of `target`. Findings persist per site, which cannot tell two apps
/// on the same origin apart, so those of this site go first ([`history::start`]).
/// (The TS also cleared the target host's cookies; the Rust auth bootstrap registers a
/// throwaway account anyway, so v1 leaves cookies alone.)
fn red_team_scan(
    ctx: &ToolContext,
    target: &str,
    pages: Option<u32>,
    intensity: &str,
    answer: Option<bool>,
) -> crate::scan::ScanRun {
    history::start(ctx, target, now_ms());
    // The second user of the scan before this one is of another site.
    rever_scope::redteam_tenants::clear_alt_session();
    rever_tools_api::caller::set_brief(true);
    rever_tools_redteam::weakness::know_items(Default::default(), []);
    let mut scan = crate::scan::ScanRun::new(
        target,
        pages,
        // "redteam" is the setup page's name for the orchestrator's "full".
        crate::scan::orchestrator_intensity(intensity),
    );
    if answer == Some(true) {
        scan.allow_own_site();
    }
    let traffic = ctx.traffic.lock();
    let rows = traffic.unwrap_or_else(|p| p.into_inner()).live_snapshot();
    let fetches = ctx.state::<rever_tools_api::sent::PageFetches>().all();
    scan.leave_out_searches(&rows, &fetches);
    scan.session_calls = ctx.state();
    rever_tools_api::caller::set_scan_stop(scan.stop_of_checks());
    scan
}

/// Lets `scan` read what is stored of its findings while it runs.
fn read_own_findings(ctx: &std::sync::Arc<ToolContext>, scan: &mut crate::scan::ScanRun) {
    let (ctx, target, since) = (ctx.clone(), scan.target().to_owned(), scan.started_ms);
    scan.read_findings_with(move || {
        rever_tools_redteam::findings::scan_findings(&ctx, &target, since)
    });
}

/// Lets `scan` read what its sessions sent by themselves, and what the site answered a request.
fn read_own_requests(ctx: &std::sync::Arc<ToolContext>, scan: &mut crate::scan::ScanRun) {
    let traffic = ctx.traffic.clone();
    let (ctx, since) = (ctx.clone(), scan.started_ms);
    scan.read_sent_with(move || {
        let mut sent = ctx.state::<rever_tools_api::sent::SentLog>().rows();
        sent.retain(|row| row.started_at >= since);
        sent
    });
    scan.read_answers_with(move |request_id| {
        let traffic = traffic.lock().unwrap_or_else(|p| p.into_inner());
        let row = traffic.get(request_id)?;
        let text = row.response_body_base64 != Some(true);
        row.response_body.clone().filter(|_| text)
    });
}

/// [`red_team_scan`] that holds its rules in `slot` from here on ([`ScanHold::take`]): what
/// is left for the app is to show it and to pump it.
fn begin_red_team_scan(
    slot: &mut Option<ScanHold>,
    allow: &ToolAllow,
    ctx: &ToolContext,
    target: &str,
    pages: Option<u32>,
    intensity: &str,
    answer: Option<bool>,
) -> crate::scan::ScanRun {
    let mut scan = red_team_scan(ctx, target, pages, intensity, answer);
    ScanHold::take(slot, &mut scan, allow);
    scan
}

/// The tools a scan's workers may call ([`crate::agent::SCAN_TOOL_ALLOW`]).
type ToolAllow = std::sync::Mutex<Option<&'static [&'static str]>>;

/// What a scan holds while it runs and gives back when it ends: its rule for the hosts the
/// user proved and its scope. A Red Team scan holds nothing else, and an API scan that only
/// watches a local target leaves the scope alone too.
pub struct ScanHold {
    /// The scope the scan replaced. `None` when it left the scope alone.
    scope: Option<Vec<String>>,
    /// The target's site and the hosts its pages called, which stay in the scope whatever
    /// the owner makes it.
    own: Vec<String>,
    /// Whether the scope stays the target's site alone until the scan ends.
    exact_scope: bool,
    /// The write fence of a public target.
    fence: bool,
    /// The strict fence and the tool allow list of an exploring scan.
    explore: bool,
}

impl ScanHold {
    /// Take what `scan` holds while it runs, before its first pump fills the queue: its
    /// rule for the hosts the user proved, whatever its target is (the tools of a Red Team
    /// scan are held to it too), the target's site in the scope (the only one while a real
    /// site is explored and in a Red Team scan), the write fence of a public target, and
    /// for an exploring scan the strict fence and its tools in `allow`. No tool call widens
    /// that scope while the scan runs. A hold still in `slot` from an earlier scan is given
    /// back first. A scan whose fences are not in place afterwards does not explore.
    fn take(slot: &mut Option<Self>, scan: &mut crate::scan::ScanRun, allow: &ToolAllow) {
        if let Some(stale) = slot.take() {
            stale.release(allow);
        }
        let (fence, explore) = (scan.holds_fence(), scan.explores());
        let red_team = scan.purpose() == ScanPurpose::RedTeam;
        rever_scope::fence::set_own_site_scan(Some(scan.own_site_rule()));
        rever_scope::scope::set_scan_target(Some(scan.target()));
        if red_team {
            rever_scope::fence::judge_tools();
        }
        let mut hold = Self {
            scope: None,
            own: Vec::from_iter(rever_scope::scope::port_key(scan.target())),
            exact_scope: explore && crate::scan::is_real_site(scan.target()),
            fence,
            explore,
        };
        // Without a fence and a worker nothing needs a scope, and one with the target in it
        // would close every other host to the owner, who set none.
        if Self::limits(scan) {
            let owner = rever_scope::scope::get_scope().domains;
            // A worker on a real site navigates only on it and a Red Team scan attacks
            // only its target, whatever the owner's scope held before.
            let alone = hold.exact_scope || red_team;
            hold.limit_to(if alone { &[] } else { &owner });
            hold.scope = Some(owner);
        }
        if fence {
            rever_scope::fence::acquire_fence();
        }
        if explore {
            rever_scope::fence::acquire_strict_fence();
            *lock_allow(allow) = Some(scan.explore_tools());
            if !Self::in_place(fence, allow) {
                // A scan that does not explore has a yes to nothing: it holds anew.
                hold.release(allow);
                scan.set_explore(false, false);
                return Self::take(slot, scan, allow);
            }
        }
        *slot = Some(hold);
    }

    /// Whether `scan` has a limit: one without a fence and a worker needs none.
    fn limits(scan: &crate::scan::ScanRun) -> bool {
        scan.holds_fence() || scan.explores() || scan.purpose() == ScanPurpose::RedTeam
    }

    /// Whether the fences and the tool list an exploring scan needs are held: the
    /// strict fence, the write fence when `fence`, and a tool list.
    fn in_place(fence: bool, allow: &ToolAllow) -> bool {
        rever_scope::fence::is_strict_fence_active()
            && (!fence || rever_scope::fence::is_fence_active())
            && lock_allow(allow).is_some()
    }

    /// Give back what [`Self::take`] took and put the scope back as it was.
    fn release(self, allow: &ToolAllow) {
        rever_scope::fence::set_own_site_scan(None);
        rever_scope::scope::set_scan_target(None);
        if self.fence {
            rever_scope::fence::release_fence();
        }
        if self.explore {
            rever_scope::fence::release_strict_fence();
            *lock_allow(allow) = None;
        }
        if let Some(scope) = &self.scope {
            rever_scope::scope::end_scan_scope(scope);
        }
    }

    /// Makes `hosts` and the scan's own the scope of the scan and its limit.
    fn limit_to(&self, hosts: &[String]) {
        let hosts: Vec<&String> = hosts.iter().chain(&self.own).collect();
        rever_scope::scope::begin_scan_scope(&hosts);
    }

    /// The app saw the pages of the target call `hosts`. A tool call cannot add them: the
    /// scope of the scan is its limit.
    fn add_hosts(&mut self, hosts: Vec<String>) {
        if !self.exact_scope {
            rever_scope::scope::widen_scan_scope(&hosts);
            self.own.extend(hosts);
        }
    }

    /// The owner saved `rules` while the scan runs. Another include list is their word: it
    /// is the limit from now on, with the scan's own hosts, and the scope at its end. A
    /// save that leaves the list as it was says nothing about the scope of the scan.
    pub(super) fn owner_saved(&mut self, rules: rever_scope::scope_rules::ScopeRules) {
        let same = rules.include == rever_scope::scope_rules::get_rules().include;
        if same && self.scope.is_some() {
            rever_scope::scope_rules::set_rules(rules);
            return;
        }
        Browser::apply_scope(rules);
        if self.scope.is_some() {
            let owner = rever_scope::scope::get_scope().domains;
            self.limit_to(&owner);
            self.scope = Some(owner);
        }
    }
}

/// What the setup page says when the rules of the Scope editor keep a scan of `address` from
/// its own first page. A scan of a site they say nothing about starts: the user named it.
fn ruled_out(address: &str) -> Option<&'static str> {
    use rever_scope::scope_rules::{Against, get_rules};
    Some(match get_rules().against(address, Some(address))? {
        Against::Unread(_) => "scan.panel.scopeUnread",
        _ => "scan.panel.outOfScope",
    })
}

fn lock_allow(allow: &ToolAllow) -> std::sync::MutexGuard<'_, Option<&'static [&'static str]>> {
    allow
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The address of each link of a page, with the text of the row it stands in: a row of a
/// table, an item of a list, or one of several parts alike that each have a link. Of a very long
/// page only the first links have one: what comes behind counts for the page limit.
const READ_LINKS: &str = r"() => {
  const words = (e) => (e.innerText || e.textContent || '').replace(/\s+/g, ' ').trim();
  const alike = (e) => {
    const all = e.parentElement ? Array.from(e.parentElement.children) : [];
    return all.filter((o) => o.tagName === e.tagName && o.querySelector('a[href]')).length > 3;
  };
  const row = (a) => {
    const known = a.closest('tr,li,article,[role=row],[role=listitem]');
    if (known) return known;
    let e = a;
    for (let n = 0; e && n < 5; n++, e = e.parentElement) if (alike(e)) return e;
    return null;
  };
  return JSON.stringify(everywhere('a[href]').slice(0, 5000).map((a, n) => {
    const r = n < 1000 ? row(a) : null, icon = a.querySelector('img[alt]');
    const says = a.getAttribute('aria-label') || words(a) || a.title || (icon ? icon.alt : '');
    return [a.href, r ? words(r).slice(0, 300) : '', says.slice(0, 60)];
  }));
}";

/// Asks for files from a page and reads the head of each answer only.
const ASK_FILES: &str = r"((urls) => {
  for (const url of urls) {
    fetch(url, { credentials: 'same-origin' }).then((r) => r.body && r.body.cancel()).catch(() => {});
  }
  return urls.length;
})";

/// Fetches files from a page as a whole.
const READ_FILES: &str = r"((urls) => {
  for (const url of urls) {
    fetch(url, { credentials: 'same-origin' }).then((r) => r.text()).catch(() => {});
  }
  return urls.length;
})";

/// Reads the start page and the page to sign in as somebody without a session gets them: no cookie
/// goes out and none is kept. [`VISITOR_SAYS`] gives what it read and the links it found.
pub(crate) const READ_AS_VISITOR: &str = r"((start) => {
  const said = { read: [], links: [] };
  Object.defineProperty(window, '__reverVisitor', { value: said, configurable: true });
  const out = /(sign|log)[-_ ]?(out|off)|\uB85C\uADF8\uC544\uC6C3/i;
  const into = /(sign|log)[-_ ]?in|\uB85C\uADF8\uC778/i;
  const read = (url) => {
    said.read.push(String(url));
    return fetch(url, { credentials: 'omit' }).then((r) => {
      if (!/html/.test(r.headers.get('content-type') || '')) throw new Error('no page');
      // Each request once: the page it led to is one more.
      if (r.url !== String(url)) said.read.push(r.url);
      return r.text().then((text) => [r.url, text]);
    });
  };
  const links = ([at, text]) => {
    const page = new DOMParser().parseFromString(text, 'text/html');
    const all = Array.from(page.querySelectorAll('a[href]')).slice(0, 300).map((a) => {
      try { return [new URL(a.getAttribute('href'), at), a.textContent] } catch (e) { return null }
    }).filter((link) => link && link[0].origin === location.origin && !out.test(link[0].href + ' ' + link[1]));
    said.links.push(...all.map(([url]) => url.href));
    return all;
  };
  read(start).then(links).then((all) => {
    const doors = all.filter(([url, text]) => into.test(url.pathname + ' ' + text)).slice(0, 2);
    return Promise.all(doors.map(([url]) => read(url.href).then(links)));
  }).catch(() => {});
})";
/// What [`READ_AS_VISITOR`] found so far.
pub(crate) const VISITOR_SAYS: &str = "JSON.stringify(window.__reverVisitor || {})";

/// How long [`ASK_FILES`] gets before its tab goes on to another page.
const FILES_TIME: std::time::Duration = std::time::Duration::from_millis(1500);

/// How long [`SCROLL_THROUGH`] gets before the links of the page are read.
const SCROLL_TIME: std::time::Duration = std::time::Duration::from_millis(1500);

/// Scrolls a page and the parts of it that scroll down to their end, a screen at a time.
const SCROLL_THROUGH: &str = r"() => {
  const page = document.scrollingElement;
  const long = (e) => e.scrollHeight - e.clientHeight > 40;
  const wide = (e) => e.scrollWidth - e.clientWidth > 40;
  const may = (e, axis) => e === page || /auto|scroll/.test(getComputedStyle(e)['overflow' + axis]);
  const all = everywhere('*').slice(0, 5000).filter((e) => e !== page);
  const scrolls = (e) => long(e) && may(e, 'Y') || wide(e) && may(e, 'X');
  const boxes = [page, ...all].filter((e) => e && scrolls(e)).slice(0, 12);
  let left = 10;
  const step = () => {
    for (const box of boxes) {
      box.scrollTop += Math.max(200, box.clientHeight * 0.8);
      box.scrollLeft += Math.max(200, box.clientWidth * 0.8);
    }
    const more = boxes.some((e) => e.scrollTop + e.clientHeight < e.scrollHeight - 4
      || e.scrollLeft + e.clientWidth < e.scrollWidth - 4);
    if (more && --left > 0) setTimeout(step, 120);
  };
  step();
  return boxes.length;
}";

/// The endpoints of `sites`, each by its site, its method and its path.
fn shelf_keys(
    sites: &[rever_cli_spec::shelf::ShelfSite],
) -> std::collections::HashSet<(String, String, String)> {
    let keys = sites.iter().flat_map(|site| {
        let key = |command: &rever_cli_spec::cli_spec::CliCommand| {
            (
                site.base_url.clone(),
                command.method.clone(),
                command.path.clone(),
            )
        };
        site.endpoints.iter().map(move |one| key(&one.command))
    });
    keys.collect()
}

/// What a tool that asks for a scan is told while `scan` runs.
fn already_runs(scan: Option<&crate::scan::ScanRun>) -> String {
    let Some(scan) = scan else {
        return "a scan is already running".to_owned();
    };
    let name = match scan.purpose() {
        ScanPurpose::RedTeam => "a Red Team scan",
        ScanPurpose::ApiScan => "an API Scan",
    };
    let site = rever_scope::scope::port_key(scan.target());
    let site = site.unwrap_or_else(|| scan.target().to_owned());
    // `2026-12-24T06:42:30.000Z` as `2026-12-24 06:42 UTC`, as in the head of the report.
    let since = rever_core::time::to_iso_string(scan.started_ms).unwrap_or_default();
    let since = since.get(..16).unwrap_or_default().replace('T', " ");
    format!(
        "{name} of {site} is already running since {since} UTC. It goes on as it was started. Stop it or wait for its end"
    )
}

impl Browser {
    /// Answer a RendererBridge request (only "scan:launch" is defined): open the
    /// Scan tab with the payload; an autostart (loopback)
    /// target begins the scan at once. Runs on the main thread.
    pub(super) fn answer_interface_ask(
        &mut self,
        op: &str,
        payload: serde_json::Value,
        cx: &mut Context<Self>,
    ) -> Result<serde_json::Value, String> {
        if op != "scan:launch" {
            return Err(format!("the interface does not answer \"{op}\""));
        }
        // The setup page is the one of the scan that runs.
        if self.redteam_running {
            return Err(already_runs(self.scan.as_ref()));
        }
        let url = payload
            .get("url")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let pages = payload
            .get("pages")
            .and_then(serde_json::Value::as_i64)
            .map(|pages| pages.clamp(1, 200) as u32);
        let intensity = payload
            .get("intensity")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("readonly");
        // Keep the setup page's vocabulary ("redteam"); start maps it to the
        // orchestrator's "full".
        let intensity = match intensity {
            "probe" => "probe",
            "full" | "redteam" => "redteam",
            _ => "readonly",
        };
        // "api" starts an API scan; anything else is the Red Team scan it always was.
        let purpose = match payload.get("purpose").and_then(serde_json::Value::as_str) {
            Some("api" | "apiScan" | "api_scan") => ScanPurpose::ApiScan,
            _ => ScanPurpose::RedTeam,
        };
        // A Red Team launch without pages takes 20 on an external host, and leaves the
        // field empty on a trusted one (loopback, lab, or verified-owned): the scan
        // starts with the budget the field shows. An API Scan has no limit either way.
        let trusted = rever_scope::fence::trust_tier(&rever_core::address::normalize_address(&url))
            != rever_scope::fence::TrustTier::External;
        let pages = match purpose {
            ScanPurpose::RedTeam if trusted => pages,
            ScanPurpose::RedTeam => pages.or(Some(20)),
            ScanPurpose::ApiScan => pages,
        };
        let autostart = payload
            .get("autostart")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if url.is_empty() {
            return Err("scan:launch without a url".to_owned());
        }
        self.scan_target.source = TargetSource::Launch;
        self.scan_target.pending_page = None;
        self.scan_target.ask = None;
        self.views
            .redteam_target
            .update(cx, |input, cx| input.set_text(url, cx));
        self.views.redteam_pages.update(cx, |input, cx| {
            input.set_text(pages.map(|pages| pages.to_string()).unwrap_or_default(), cx)
        });
        self.redteam_intensity = intensity;
        self.set_scan_purpose(purpose, cx);
        // start_redteam still explores only a loopback target, or a public or lab one
        // the user said yes to for that scan.
        if let Some(explore) = payload.get("explore").and_then(serde_json::Value::as_bool) {
            self.scan_explore = explore;
        }
        self.redteam_pages = pages;
        self.queue_scan_tab(cx);
        let phase = if autostart {
            if self.agent_busy {
                return Err("an agent turn is already running. Close it first".to_owned());
            }
            if self.checks_again() {
                return Err("a finding is being checked again. Try again in a minute".to_owned());
            }
            self.start_redteam(cx);
            if let Some(refused) = self.redteam_notice {
                return Err(rever_ui_kit::i18n::Lang::En.t(refused).to_owned());
            }
            "running"
        } else {
            "confirm"
        };
        cx.notify();
        Ok(serde_json::json!({ "phase": phase }))
    }

    /// The chip and palette use the current page. Results comes from the watch tab.
    pub fn open_scan_tab(&mut self, cx: &mut Context<Self>) {
        self.scan_target.open_from(
            &self.tabs[self.active],
            self.redteam_running,
            &self.views.redteam_target,
            cx,
        );
        self.refresh_pages_placeholder(cx);
        self.queue_scan_tab(cx);
    }

    fn queue_scan_tab(&mut self, cx: &mut Context<Self>) {
        self.scan_view_due = Some(TabKind::for_scan(self.redteam_running));
        let _ = self.wake.unbounded_send(());
        cx.notify();
    }

    pub(crate) fn follows_page(&self) -> bool {
        self.scan_target.source.follows(self.redteam_running)
    }

    pub(super) fn follow_scan_target(&mut self, cx: &mut Context<Self>) {
        self.sync_scan_target(self.active, cx);
    }

    pub(super) fn sync_scan_target(&mut self, index: usize, cx: &mut Context<Self>) {
        let setup = self.scan_view_due == Some(TabKind::ScanSetup)
            || self.tabs.iter().any(|tab| tab.kind == TabKind::ScanSetup);
        if self.scan_target.sync(
            &self.tabs[index],
            self.tabs[self.active].id,
            setup,
            self.redteam_running,
            &self.views.redteam_target,
            cx,
        ) {
            self.refresh_pages_placeholder(cx);
            cx.notify();
        }
    }

    pub(crate) fn visible_scan_ask(&self) -> Option<&str> {
        self.scan_target.visible_ask(self.redteam_purpose)
    }

    pub(crate) fn scan_target_edited(&mut self, cx: &mut Context<Self>) {
        self.scan_target
            .edited(self.views.redteam_target.read(cx).text());
        // The field shows the page budget this target starts with.
        self.refresh_pages_placeholder(cx);
        cx.notify();
    }

    pub(super) fn clear_scan_setup(&mut self, cx: &mut Context<Self>) {
        self.scan_target.pending_page = None;
        self.scan_target.source = TargetSource::Page;
        self.scan_target.ask = None;
        self.drop_check_question();
        self.redteam_notice = None;
        self.scan_explore = true;
        self.redteam_intensity = "redteam";
        self.views
            .redteam_target
            .update(cx, |input, cx| input.set_text("", cx));
        self.set_scan_purpose(ScanPurpose::default(), cx);
        self.redteam_pages = crate::scan::default_pages(self.redteam_purpose);
        self.views
            .redteam_pages
            .update(cx, |input, cx| input.set_text("", cx));
    }

    /// The setup page's Start: an API scan that would explore a public or lab target off
    /// loopback asks first, once for this scan. So does a Red Team scan of the user's own
    /// site. Every other scan starts.
    pub fn ask_or_start_redteam(&mut self, cx: &mut Context<Self>) {
        let target = self.views.redteam_target.read(cx).text().trim().to_owned();
        let asks = asks_first(self.redteam_purpose, self.scan_explore, &target)
            || (self.redteam_purpose == ScanPurpose::RedTeam
                && crate::scan::asks_for_checks(self.redteam_intensity, &target));
        // While a check runs `start_scan` says why nothing starts, and a yes would be lost.
        if !self.redteam_running && !self.checks_again() && asks {
            self.drop_check_question();
            self.scan_target.ask = Some(target);
            self.pending_focus = Some(self.scan_ask_focus.clone());
            cx.notify();
            return;
        }
        self.start_redteam(cx);
    }

    /// The user's answer to the setup page's question: yes explores this scan's public
    /// target, no keeps the watch only scan. On the user's own site yes lets this scan
    /// change things there ([`crate::scan::ScanRun::allow_own_site`]). A target edited
    /// since the question starts nothing.
    pub fn answer_public_ask(&mut self, yes: bool, cx: &mut Context<Self>) {
        let target = self.views.redteam_target.read(cx).text().trim().to_owned();
        // The yes goes into this start only: nothing keeps it for another scan.
        if let Some(yes) = answered(&mut self.scan_target.ask, yes, &target) {
            self.start_scan(Some(yes), cx);
        }
        cx.notify();
    }

    /// Run the configured scan: the ported scan-store orchestrator (auth →
    /// discovery → per-tab workers → probes → report), streaming into the
    /// dialog. Worker turns are their own CLI sessions. A public target is only
    /// watched: exploring it needs the user's answer ([`Self::answer_public_ask`]).
    /// Pick what the setup page's scan is for. An empty page field shows the page budget
    /// that kind of scan starts with.
    pub(crate) fn set_scan_purpose(&mut self, purpose: ScanPurpose, cx: &mut Context<Self>) {
        self.redteam_purpose = purpose;
        // The question was about the other kind of scan.
        self.scan_target.ask = None;
        self.refresh_pages_placeholder(cx);
    }

    /// How many agents of an API scan the user wants at once. `None` for an empty field.
    fn typed_agents(&self, cx: &Context<Self>) -> Option<usize> {
        self.views.scan_agents.read(cx).text().trim().parse().ok()
    }

    pub fn start_redteam(&mut self, cx: &mut Context<Self>) {
        self.start_scan(None, cx);
    }

    /// [`Self::start_redteam`] with the user's `answer` to the question about the target,
    /// which only this scan gets. `None` when nobody was asked.
    fn start_scan(&mut self, answer: Option<bool>, cx: &mut Context<Self>) {
        let target = typed_target(&self.views.redteam_target, cx);
        self.scan_target.ask = None;
        // A finished scan stays on screen (its report); Start replaces it.
        if target.is_empty() || self.agent_busy || self.redteam_running {
            return;
        }
        if self.checks_again() {
            self.redteam_notice = Some("scan.again.startRefused");
            cx.notify();
            return;
        }
        self.drop_check_question();
        let pages = crate::scan::typed_pages(
            self.redteam_purpose,
            self.views.redteam_pages.read(cx).text(),
        );
        self.redteam_pages = pages;
        self.redteam_notice = None;
        self.redteam_cli_env = Vec::new();
        if self.redteam_purpose == ScanPurpose::ApiScan {
            // Explore is always on. An agent's `explore: false` skips it for this scan only.
            // A public target explores only on this scan's yes, which is never kept.
            let explore = std::mem::replace(&mut self.scan_explore, true)
                && crate::scan::may_explore(
                    &target,
                    crate::scan::explore_confirmed(&target, answer),
                );
            if explore && !self.set_scan_cli_env(cx) {
                return;
            }
            self.start_api_scan(&target, pages, explore, answer, cx);
            return;
        }
        if !self.can_start_scan(&target, true, cx) || !self.set_scan_cli_env(cx) {
            return;
        }
        crate::agent::REDTEAM_SCAN.store(true, Ordering::Relaxed);
        // A Red Team scan signs in with an account of its own.
        self.scan_start_tab = None;
        self.scan_tabs.clear();
        self.scan_tab_ids.clear();
        self.scan_slot_ids.clear();
        self.ws_probed.clear();
        let mut scan = begin_red_team_scan(
            &mut self.scan_fence,
            &crate::agent::SCAN_TOOL_ALLOW,
            &self.tool_context,
            &target,
            pages,
            self.redteam_intensity,
            answer,
        );
        read_own_findings(&self.tool_context, &mut scan);
        read_own_requests(&self.tool_context, &mut scan);
        let (traffic, site) = (self.stores.traffic.clone(), target.clone());
        // On a real site nobody asks for what no page asks for.
        let fields = scan.disposable().then(|| {
            crate::scan::fields::Fields::new(scan.stop_of_checks(), scan.site_pause.clone())
        });
        let context = self.tool_context.clone();
        let searched = scan.searched_before.clone();
        scan.read_site_with(move || {
            let rows = {
                let store = traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let rows = store.live_snapshot().into_iter();
                let rows = rows.filter(|row| !searched.contains(&row.request_id));
                let rows = rows.map(|row| match row.resource_type == "WebSocket" {
                    true => std::sync::Arc::new(store.with_messages(&row)),
                    false => row,
                });
                rows.collect::<Vec<_>>()
            };
            let mut read = crate::scan::named::read_site(&rows, &site);
            let seen = rows.iter().filter_map(|row| {
                let url = url::Url::parse(&row.url).ok()?;
                let item = read
                    .items
                    .fold(&row.method, url.path().trim_end_matches('/'));
                item.map(|_| url.path().to_owned())
            });
            rever_tools_redteam::weakness::know_items(read.items.clone(), seen);
            read.unsent = crate::scan::fields::unsent(&rows, &read, &site);
            if let Some(fields) = &fields {
                fields.find(&rows, &mut read, &site, &context);
            }
            read
        });
        // Every session calls the tools through `revb`, so it gets their signatures
        // up front instead of spending turns on looking them up. GLM sessions go
        // without: the cards cost every request input tokens on a metered plan.
        if self.redteam_agent != AcpAgentId::Glm {
            scan.set_tool_cards(crate::scan::tool_cards(&tool_registry().defs()));
        }
        self.scan = Some(scan);
        self.run_scan(cx);
    }

    /// Whether a scan of `target` may start: the rules of the Scope editor leave its first
    /// page open, and a scan that `limits` its calls can be limited to it. The setup page says
    /// so when not: every call of that scan would be refused.
    fn can_start_scan(&mut self, target: &str, limits: bool, cx: &mut Context<Self>) -> bool {
        let address = rever_core::address::normalize_address(target);
        let notice = if limits && !rever_scope::scope::can_limit_to(&address) {
            Some("scan.panel.noLimit")
        } else {
            ruled_out(&address)
        };
        if notice.is_some() {
            self.redteam_notice = notice;
            cx.notify();
        }
        notice.is_none()
    }

    /// The scan sessions' environment for the picked agent. False when GLM is
    /// picked without a key. The setup page then says so once instead of every worker
    /// failing the same way.
    fn set_scan_cli_env(&mut self, cx: &mut Context<Self>) -> bool {
        if self.redteam_agent != AcpAgentId::Glm {
            return true;
        }
        let Some(key) = crate::api_keys::api_key(crate::api_keys::ApiProvider::Glm) else {
            self.redteam_notice = Some("scan.panel.glmNoKey");
            cx.notify();
            return false;
        };
        let model = self.redteam_model.as_ref().map(|(id, _)| id.as_str());
        self.redteam_cli_env = crate::chat_agents::glm_cli_env(&key, model);
        true
    }

    /// Start an API scan with nothing cleared. A public target holds the write fence
    /// until the scan ends. An exploring scan holds the strict fence and its tool
    /// list too. Either one adds the target's site to the scope. A worker then
    /// cannot navigate off it.
    fn start_api_scan(
        &mut self,
        target: &str,
        pages: Option<u32>,
        explore: bool,
        answer: Option<bool>,
        cx: &mut Context<Self>,
    ) {
        rever_tools_api::caller::set_brief(false);
        let mut scan = crate::scan::ScanRun::api_scan(target, pages);
        scan.set_agents(self.typed_agents(cx));
        scan.set_explore(explore, crate::scan::explore_confirmed(target, answer));
        if answer == Some(true) {
            scan.allow_own_site();
        }
        if !self.can_start_scan(target, ScanHold::limits(&scan), cx) {
            return;
        }
        // The stop of the scan before this one is not for the sessions of this one.
        rever_tools_api::caller::set_scan_stop(scan.stop_of_checks());
        // A scan without model workers takes a limit of its own: the field shows it.
        let taken = scan
            .pages()
            .map(|pages| pages.to_string())
            .unwrap_or_else(|| self.lang.t("scan.bar.allPages").to_owned());
        self.views
            .redteam_pages
            .update(cx, |input, cx| input.set_placeholder(taken, cx));
        scan.set_share(
            self.tool_context
                .state::<rever_tools_browser::explore_share::ExploreShare>(),
        );
        // The shelf takes in what the capture holds before the scan starts, so a call
        // from before it (a Red Team sweep's) is not dated inside it.
        let ingested = now_ms();
        let traffic = self.stores.traffic.clone();
        self.stores
            .client
            .update(cx, |store, _| store.ingest(&traffic, ingested));
        scan.since_ms = ingested + 1;
        scan.on_shelf = shelf_keys(self.stores.client.read(cx).shelf().sites());
        let earlier = scan.on_shelf.iter();
        let earlier =
            earlier.filter(|(origin, ..)| crate::scan_report::same_site(scan.target(), origin));
        let earlier =
            // The shelf writes `{id0}` where the traffic has `:id`.
            earlier.map(|(origin, method, path)| {
                let part = |part: &str| if part.starts_with('{') { ":id" } else { part }.to_owned();
                let path: Vec<String> = path.split('/').map(part).collect();
                (method.clone(), origin.clone(), path.join("/"))
            });
        scan.site_calls.earlier = earlier.collect();
        // The fences come before the first pump: no page is queued while they are open.
        ScanHold::take(
            &mut self.scan_fence,
            &mut scan,
            &crate::agent::SCAN_TOOL_ALLOW,
        );
        if scan.explores() {
            // The workers' tools share what each pressed until the scan ends.
            let share = self
                .tool_context
                .state::<rever_tools_browser::explore_share::ExploreShare>();
            share.start();
            share.name_files(scan.file_name());
            // The controls the workers leave need no model.
            let (context, wake) = (self.tool_context.clone(), self.wake.clone());
            scan.set_presser(move |job| {
                let wake = wake.clone();
                crate::scan::Presser::start(job, context.clone(), tool_registry, move || {
                    let _ = wake.unbounded_send(());
                })
            });
            scan.walk_first();
            // Each worker gets its tools up front. GLM goes without as in Red Team.
            if self.redteam_agent != AcpAgentId::Glm {
                scan.set_tool_cards(crate::scan::explore_tool_cards(
                    scan.explore_tools(),
                    &tool_registry().defs(),
                ));
            }
        }
        self.scan_tabs.clear();
        self.scan_tab_ids.clear();
        self.scan_slot_ids.clear();
        self.ws_probed.clear();
        self.scan_export_notice = None;
        // The user's page, not the scan view of an earlier scan: its storage is copied.
        self.scan_start_tab = self.scan_target.session_tab(&self.tabs, self.active);
        self.scan = Some(scan);
        self.run_scan(cx);
    }

    /// Show the new scan in the watch view and pump it once a second until it ends.
    fn run_scan(&mut self, cx: &mut Context<Self>) {
        self.scan_target.pending_page = None;
        let model = match &self.redteam_model {
            Some((id, _)) => format!("{:?} {id}", self.redteam_agent),
            None => format!("{:?} default", self.redteam_agent),
        };
        // The wake brings the pump, which shows the scan tab where a window is at hand.
        self.scan_view_agent = None;
        self.scan_view_due = Some(TabKind::Scan);
        let _ = self.wake.unbounded_send(());
        if let Some(scan) = self.scan.as_mut() {
            // The scan's map counts from here: a page loaded before it is not this scan's.
            {
                let mut traffic = self
                    .stores
                    .traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                crate::scan_params::ScanCapture::attach(
                    &scan.capture,
                    &mut traffic,
                    scan.since_ms,
                    scan.purpose(),
                );
                traffic.set_scanning(true, now_ms());
            }
            let model = if scan.purpose() == ScanPurpose::ApiScan && !scan.explores() {
                "none".to_owned()
            } else {
                model
            };
            // An agent reads this one after the scan to find out what went wrong.
            scan.open_run_log(&data_dir().join("scan-logs"), &model);
        }
        self.redteam_running = true;
        self.redteam_log_open = true;
        // A new scan starts pinned to the newest line.
        self.redteam_log_stick = true;
        self.redteam_log_scroll.scroll_to_bottom();
        self.discoveries.clear(|image| cx.drop_image(image, None));
        self.scan_feed.reset(0);
        self.scan_feed.set_follow_mode(gpui::FollowMode::Tail);
        self.feed_start.set((0, None));
        self.scan_activity_stick = true;
        self.scan_log_agent = None;
        // A 1s tick. It moves the stats row's clock between scan events, and it is what
        // keeps the scan going when every session is silent: a worker's time cap and
        // the pause after the model's API refused one are only kept by a pump.
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let running = this.update(cx, |this, cx| {
                    this.pump_scan(cx);
                    let running = this.redteam_running;
                    cx.notify();
                    running
                });
                if running.is_err() || !running.unwrap_or(false) {
                    break;
                }
            }
        })
        .detach();
        self.pump_scan(cx);
        cx.notify();
    }

    /// Show the finished scan's report in its own window, refreshing (and
    /// focusing) the window when one is already open.
    pub fn open_report_window(&mut self, cx: &mut Context<Self>) {
        let Some(scan) = self.scan.as_mut() else {
            return;
        };
        check_again::drop_removed(&self.tool_context, scan);
        let scan = &*scan;
        if scan.report.is_empty() {
            return;
        }
        let (title_key, _) = crate::shell::report::report_identity(scan.purpose());
        let title = self.lang.t(title_key);
        let browser = cx.weak_entity();
        let report = || {
            crate::shell::report::ReportWindow::new(
                scan,
                self.lang,
                self.theme_mode,
                browser.clone(),
            )
        };
        if let Some(handle) = self.redteam_report_win {
            let refreshed = handle.update(cx, |view, window, cx| {
                *view = report();
                window.set_window_title(title);
                if !crate::shot::OFFSCREEN.load(Ordering::Relaxed) {
                    window.activate_window();
                }
                cx.notify();
            });
            if refreshed.is_ok() {
                return;
            }
        }
        let report = report();
        let offscreen = crate::shot::OFFSCREEN.load(Ordering::Relaxed);
        let bounds = if offscreen {
            Bounds {
                origin: gpui::point(px(-10000.0), px(-10000.0)),
                size: size(px(760.0), px(880.0)),
            }
        } else {
            Bounds::centered(None, size(px(760.0), px(880.0)), cx)
        };
        let window = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                focus: !offscreen,
                titlebar: Some(TitlebarOptions {
                    title: Some(title.into()),
                    appears_transparent: false,
                    traffic_light_position: None,
                }),
                ..Default::default()
            },
            move |_, cx| cx.new(|_| report),
        );
        // Since GPUI 0.3 the window opens on the next turn of the run loop.
        cx.spawn(async move |this, cx| {
            let window = window.await.expect("could not open the report window");
            this.update(cx, |this, cx| {
                this.redteam_report_win = Some(window);
                cx.notify();
            })
        })
        .detach();
    }

    /// What the scan's reports list and its end screen counts.
    fn scan_findings(
        &self,
        scan: &crate::scan::ScanRun,
    ) -> Vec<rever_tools_redteam::findings::Finding> {
        history::findings(&self.tool_context, scan)
    }

    /// The HTML report shares the API tables already built for Markdown.
    fn scan_report_input(
        &self,
        scan: &crate::scan::ScanRun,
        built: Option<crate::scan::ApiTables>,
        cx: &Context<Self>,
    ) -> rever_scan_report::ReportInput {
        let target = scan.target();
        if let Some((hosts, tables, credentials, input)) = built {
            let mut meta = crate::scan_report::report_meta(
                target,
                scan.intensity(),
                scan.pages_seen(),
                scan.elapsed_secs(),
                scan.fenced(),
                now_ms(),
            );
            meta.intensity = "Read only".to_owned();
            meta.model = scan.answered_by();
            let seen = scan.api_seen();
            let mut input = *input;
            input.meta = meta;
            // The HTML holds the framework files behind its switch, whose label counts
            // them, so its notes leave that line out.
            let left_out = crate::scan_report::LeftOut {
                hidden: 0,
                ..scan.pages_left_out()
            };
            // Above those about hosts, as in the Markdown.
            input.notes = scan.notes(self.lang);
            let of_hosts = crate::scan_report::report_notes(&hosts, &left_out, self.lang, false);
            input.notes.extend(of_hosts);
            // The static pass runs at every API scan end, Explore or not. No model.
            // The rows are copied out first, so the network tap does not wait on the
            // traffic lock while the pass scans.
            let snapshot = self.stores.traffic.lock().unwrap().live_snapshot();
            let rows = crate::scan_report::source_rows(target, &snapshot, &scan.site_calls);
            drop(snapshot);
            input.analysis = scan.analysis.clone();
            if input.source.is_none() {
                input.source = Some(crate::scan_report::api_source(
                    target,
                    &rows,
                    &seen,
                    &scan.site_calls,
                ));
            }
            if let Some(outcome) = self.scan_summary.outcome(scan.since_ms) {
                crate::scan_summary::apply(&mut input, &outcome, self.lang);
            }
            crate::scan_params::attach(&mut input.endpoints, &hosts, &tables);
            input.credentials = crate::scan_credentials::part(&credentials, self.lang);
            input.notice = crate::scan_credentials::notice(&credentials, self.lang);
            input.sent = scan.sent_part(self.lang);

            input.framework_label = self.lang.t("apiScan.report.frameworkFiles").to_owned();
            return input;
        }
        let mut captured = rever_ui_apimap::api_map_panel::EndpointMap::uncapped();
        captured.apply(&self.stores.traffic.lock().unwrap());
        red_team_input(
            scan,
            captured.entries(),
            self.stores.client.read(cx).shelf().sites(),
            self.scan_findings(scan),
            self.lang,
        )
    }

    /// `--ui-shot`: a finished scan of the seeded `api.shop.test` traffic with two
    /// machine findings in the (temporary) data folder, and report controls on the Scan tab.
    pub(super) fn seed_ui_shot_scan(&mut self, cx: &mut Context<Self>) {
        use rever_tools_redteam::findings::{MachineFinding, persist_machine_findings};
        let target = "https://api.shop.test/";
        let finding = |url: &str, title: &str, severity: &str, confirmed: bool| MachineFinding {
            url: url.to_owned(),
            title: title.to_owned(),
            body: "Seeded for the --ui-shot capture.".to_owned(),
            category: "vuln".to_owned(),
            severity: severity.to_owned(),
            check: format!("ui-shot-{severity}"),
            endpoint: None,
            param: None,
            tags: Vec::new(),
            confirmed,
            token_kind: None,
            request: None,
            disputed: None,
        };
        // One that can be checked again.
        let profile = "https://api.shop.test/v1/user/profile";
        let request = rever_tools_redteam::kept::KeptRequest {
            tool: "noauth_probe".to_owned(),
            method: "GET".to_owned(),
            url: profile.to_owned(),
            ..Default::default()
        };
        persist_machine_findings(
            &self.tool_context,
            vec![
                finding(
                    "https://api.shop.test/v1/cart",
                    "Cart accepts a write without a CSRF token",
                    "high",
                    false,
                ),
                MachineFinding {
                    request: Some(request),
                    ..finding(profile, "Profile answers without a session", "medium", true)
                },
            ],
        );
        let traffic = self.stores.traffic.clone();
        self.stores
            .client
            .update(cx, |store, _| store.ingest(&traffic, now_ms()));
        let mut scan = crate::scan::ScanRun::new(target, 8, "full");
        // Machine findings are persisted without the scan counting them.
        scan.findings = 2;
        scan.ui_shot_notes();
        // A running scan told to stop: two pumps take it through the report to its end,
        // the path a real scan ends on. No worker starts before the stop.
        scan.stop();
        self.scan = Some(scan);
        self.redteam_running = true;
        self.views
            .redteam_target
            .update(cx, |input, cx| input.set_text(target, cx));
        self.pump_scan(cx);
        self.pump_scan(cx);
    }

    /// Open the finished scan's HTML report in a tab: a rever tab loads `file://` pages.
    /// It is one file next to the Markdown one, written again when the report changed or
    /// the file is gone.
    pub fn open_report_html(&mut self, cx: &mut Context<Self>) {
        let Some(scan) = self.scan.as_mut() else {
            return;
        };
        check_again::drop_removed(&self.tool_context, scan);
        let Some(input) = &scan.html_input else {
            return;
        };
        let prefix = match scan.purpose() {
            ScanPurpose::RedTeam => "redteam",
            ScanPurpose::ApiScan => "apiscan",
        };
        let html = rever_scan_report::render_in(input, self.report_lang);
        let target = scan.target().to_owned();
        let create = |html: &str| crate::shell::report::save_report_html(prefix, &target, html);
        match scan.html_file.hold(&html, create) {
            Ok(path) => {
                if let Ok(url) = Url::from_file_path(&path) {
                    self.open_tab_from_menu(url.as_str(), cx);
                }
            }
            Err(error) => eprintln!("[report] could not write the HTML report: {error}"),
        }
    }

    /// Ask the running scan to stop; its next pump jumps to the report.
    pub fn stop_redteam(&mut self, cx: &mut Context<Self>) {
        if let Some(scan) = self.scan.as_mut() {
            let sessions = [
                &mut self.scan_source,
                self.scan_ahead.step(),
                &mut self.scan_analysts,
            ];
            super::stop_scan(scan, &mut self.scan_summary, sessions);
        }
        self.pump_scan(cx);
    }

    /// Advance the scan one tick: spawn what the phases need, execute the
    /// actions it returns (open/close its tabs), and finish it cleanly.
    pub(super) fn pump_scan(&mut self, cx: &mut Context<Self>) {
        self.refresh_scan_agents();
        let Some(mut scan) = self.scan.take() else {
            return;
        };
        if let Some(answers) = self.scan_source.take(scan.since_ms) {
            scan.analysts_ended("Source analyst", answers);
        }
        if let Some(answers) = self.scan_ahead.take(scan.since_ms) {
            scan.analysts_ended("Analysts", answers);
        }
        // The target's links are read once its page loaded, not at a fixed time.
        if let Some(slot) = scan.start_tab_unloaded() {
            let ids: Vec<TabId> = self.tabs.iter().map(|tab| tab.id).collect();
            if let Some(id) =
                slot_tab(&ids, &self.scan_slot_ids, slot).filter(|id| self.engine.loaded(*id))
            {
                scan.start_page_loaded();
                if let Some(tab) = self.tabs.iter().find(|tab| tab.id == id) {
                    scan.target_landed(&tab.url);
                }
            }
        }
        let taken = self
            .tool_context
            .state::<rever_tools_browser::action_marks::ActionMarks>()
            .take();
        let feed_open = scan.running()
            && (self.scan_view_due == Some(TabKind::Scan)
                || self.tabs.iter().any(|tab| tab.kind == TabKind::Scan));
        if feed_open {
            for mark in &taken {
                self.remember_gesture(mark, cx);
            }
        }
        crate::shell::keep_marks(&mut self.scan_marks, taken, std::time::Instant::now());
        let mut scope_changed = false;
        let arrivals;
        let mut named = Vec::new();
        // The HTML report's map: what the pages called while the scan ran. The shelf
        // takes the calls in here too: the frame handler that feeds it stops while the
        // window is covered, and the capture's ring moves on.
        if scan.running() {
            arrivals = {
                let store = self.stores.traffic.lock().unwrap();
                let mut capture = scan.capture.lock().unwrap();
                capture.tabs.extend(
                    self.scan_tab_ids
                        .iter()
                        .chain(self.scan_slot_ids.values())
                        .filter_map(|id| self.engine.webview_u64(*id)),
                );
                let rows = store.list(&ListFilter {
                    limit: Some(rever_core::traffic::MAX_ENTRIES),
                    ..Default::default()
                });
                scan.hear_answers(&rows, &capture.tabs);
                if scan.purpose() == ScanPurpose::ApiScan && scan.report_endpoints.is_none() {
                    let target = scan.target().to_owned();
                    scope_changed = scan.site_calls.read(
                        rows.iter().copied(),
                        &target,
                        scan.since_ms,
                        &capture.tabs,
                    );
                }
                capture.observe(&rows, scan.since_ms)
            };
            scan.refresh_site_endpoints(scope_changed || !arrivals.is_empty());
            named = scan.note_endpoints(&arrivals);
            // Calls new to the scan count for the page that sent them (page shapes), and
            // those that changed something on the user's own site for the report.
            let explores = scan.explores();
            if explores || scan.has_own_yes() {
                let mut slots: std::collections::HashMap<u64, usize> = self
                    .scan_slot_ids
                    .iter()
                    .filter_map(|(slot, id)| Some((self.engine.webview_u64(*id)?, *slot)))
                    .collect();
                // What a window of a page calls is found by that page's worker.
                let share = self
                    .tool_context
                    .state::<rever_tools_browser::explore_share::ExploreShare>();
                for (index, tab) in self.tabs.iter().enumerate() {
                    if let Some(slot) = share.owner_of(index)
                        && let Some(key) = self.engine.webview_u64(tab.id)
                    {
                        slots.insert(key, slot);
                    }
                }
                let traffic = self.stores.traffic.lock().unwrap();
                let calls = traffic.list(&ListFilter {
                    since: Some(scan.since_ms),
                    limit: Some(500),
                    ..ListFilter::default()
                });
                scan.take_own_writes();
                // Oldest first: the order the calls were sent in.
                for request in calls.into_iter().rev() {
                    if explores {
                        let slot = request.tab_id.and_then(|key| slots.get(&key).copied());
                        scan.call_answered(slot, request);
                    }
                    scan.note_own_host(request.tab_id, &request.url);
                    scan.note_sent(request);
                }
            }
            if scan.by_calls() {
                let slots = self
                    .scan_slot_ids
                    .iter()
                    .filter_map(|(slot, id)| Some((self.engine.webview_u64(*id)?, *slot)));
                let slots: std::collections::HashMap<u64, usize> = slots.collect();
                let traffic = self.stores.traffic.lock().unwrap();
                let calls = traffic.list(&ListFilter {
                    since: Some(scan.started_ms),
                    limit: Some(1_000),
                    ..ListFilter::default()
                });
                for request in calls {
                    let slot = request.tab_id.and_then(|key| slots.get(&key).copied());
                    scan.note_own_call(slot, request);
                }
            }
            let traffic = self.stores.traffic.clone();
            self.stores
                .client
                .update(cx, |store, _| store.ingest(&traffic, now_ms()));
        }
        let scratch = data_dir().join("agent-scratch");
        // The scan's own model choice, when there is one.
        let model = self.redteam_model.as_ref().map(|(id, _)| id.clone());
        // `default` is the picker's name for "whatever the CLI is set to".
        let model = model.filter(|model| model != "default");
        let env = self.redteam_cli_env.clone();
        let wake = self.wake.clone();
        let of_api = scan.purpose() == ScanPurpose::ApiScan;
        let mut spawn = move |prompt: &str| {
            let _ = prompt;
            let wake = wake.clone();
            let wake = move || {
                let _ = wake.unbounded_send(());
            };
            match of_api {
                true => crate::agent::AgentSession::spawn_page_worker(
                    &scratch,
                    model.as_deref(),
                    &env,
                    wake,
                ),
                false => crate::agent::AgentSession::spawn_scan_worker(
                    &scratch,
                    model.as_deref(),
                    &env,
                    wake,
                ),
            }
        };
        if feed_open && scan.ui_shot_time.is_none() {
            // Reuse these Arc handles after releasing the capture lock. All URL and
            // response parsing for cards happens here, never on the capture thread.
            let snapshot = {
                let store = self.stores.traffic.lock().unwrap();
                store.newest(rever_core::traffic::MAX_ENTRIES)
            };
            self.discoveries
                .refresh(&snapshot, scan.activity.total - scan.activity.lines().len());
            for (line, arrival) in named {
                let agent =
                    super::discoveries::request_agent(arrival.tab_id, &self.scan_agents, |slot| {
                        self.engine.webview_u64(*self.scan_slot_ids.get(&slot)?)
                    });
                if scan.purpose() == ScanPurpose::RedTeam && agent.is_none() {
                    continue;
                }
                if let Some(row) = snapshot
                    .iter()
                    .find(|row| row.request_id == arrival.request_id)
                {
                    if row.started_at < scan.since_ms || row.tab_id != arrival.tab_id {
                        continue;
                    }
                    self.discoveries.add(line, &arrival.key, row, agent);
                } else {
                    let row = rever_core::traffic::StoredRequest {
                        status: arrival.status,
                        ..Default::default()
                    };
                    self.discoveries.add(line, &arrival.key, &row, agent);
                }
            }
        }
        // What the store holds: for the discovery scope follow-up, and so each
        // probe is told the id of the request it works on.
        let copies = std::cell::OnceCell::<Vec<crate::scan::CapturedRequest>>::new();
        let searched = scan.searched_before.clone();
        let copy = || {
            let rows = self.stores.traffic.lock().unwrap().live_snapshot();
            rows.iter()
                .filter(|row| !searched.contains(&row.request_id))
                .map(|row| crate::scan::CapturedRequest::from(row.as_ref()))
                .collect()
        };
        let captured = || copies.get_or_init(copy).as_slice();
        scan.record_claims(
            self.tool_context
                .state::<rever_tools_browser::explore_share::ExploreShare>()
                .take_events(),
        );
        let mut actions = scan.pump_rows(&mut spawn, &captured);
        let reports = |action: &crate::scan::ScanAction| {
            matches!(action, crate::scan::ScanAction::ExportReport)
        };
        if scan.by_calls() && actions.iter().any(reports) {
            scan.leave_out_tried(captured());
        }
        // The report is the app's to write (it holds the findings), and writing it
        // ends the scan: what the scan asks for after that is asked for right here.
        // An API scan's report waits for its endpoint summaries.
        if actions.iter().any(reports) && self.scan_summaries_ready(&mut scan, cx) {
            // An API scan's sections and tables, read once for both reports.
            let api = scan.api_tables.take();
            let report = match &api {
                None => {
                    let findings = self.scan_findings(&scan);
                    scan.findings_stored(&findings);
                    let since = history::since_last_scan(&self.tool_context, &scan, &findings);
                    history::end(&self.tool_context, &scan, now_ms());
                    let findings = rever_tools_redteam::findings::export_scan_findings(
                        &self.tool_context,
                        scan.target(),
                        findings,
                    );
                    // The HTML report shows this one too.
                    Ok(since + &findings + &scan.sent_markdown(self.lang))
                }
                // An API scan's Markdown report is its map.
                Some((hosts, tables, credentials, input)) => {
                    let map = crate::scan_report::api_map_markdown(
                        &input.endpoints,
                        hosts,
                        scan.target(),
                        scan.since_ms,
                        &self.scan_summaries(&scan),
                        &crate::scan_report::LeftOut {
                            hidden: input.endpoints.iter().filter(|r| r.framework).count(),
                            ..scan.pages_left_out()
                        },
                        self.lang,
                    );
                    let sent = scan.sent_markdown(self.lang);
                    let suspected = crate::scan_analysts::markdown(&scan.analysis, self.lang);
                    let parts = crate::scan_params::markdown(hosts, tables, credentials, self.lang);
                    Ok(crate::scan_credentials::with_notice(
                        map + &sent + &suspected + &parts,
                        credentials,
                        self.lang,
                    ))
                }
            };
            actions.extend(scan.set_report(report, self.lang));
            // Built at every scan end, findings or not: the owner reads this one.
            let input = self.scan_report_input(&scan, api, cx);
            let summaries = input
                .endpoints
                .iter()
                .filter(|row| row.summary.is_some())
                .count();
            let reused = self
                .scan_summary
                .outcome(scan.since_ms)
                .map_or(0, |outcome| outcome.reused);
            scan.html_input = Some(Box::new(input));
            self.report_lang = self.lang;
            scan.close_run_log(summaries, reused);
        }
        for action in actions {
            match action {
                crate::scan::ScanAction::OpenTab(url) => {
                    // A background tab, opened through the same command the tools
                    // use. Its number goes back to the scan, which tells the page's
                    // worker instead of the worker spending a turn looking for it.
                    let (answer, opened) = oneshot::channel();
                    let _ = self.tool_tx.unbounded_send(bridge::Command::OpenTab(
                        url.clone(),
                        true,
                        answer,
                    ));
                    let _ = self.wake.unbounded_send(());
                    self.scan_tabs.push(url.clone());
                    cx.spawn(async move |this, cx| {
                        let Some(opened) = opened.await.ok() else {
                            return;
                        };
                        let _ = this.update(cx, |this, cx| this.scan_tab_opened(&url, opened, cx));
                    })
                    .detach();
                }
                crate::scan::ScanAction::AddScopeHosts(hosts) => {
                    if let Some(hold) = self.scan_fence.as_mut() {
                        hold.add_hosts(hosts);
                    }
                }
                crate::scan::ScanAction::ExportReport => {}
                // Deterministic machine-probe hits persist to the same store as
                // finding_add (atomic rename), idempotently, with no model session.
                crate::scan::ScanAction::PersistFindings(items) => {
                    let added = rever_tools_redteam::findings::persist_machine_findings(
                        &self.tool_context,
                        items,
                    );
                    scan.machine_findings_saved(added);
                }
                // The probes are tool calls; a thread runs them and the outcomes
                // wake the scan.
                crate::scan::ScanAction::RunProbes(probes) => {
                    scan.keep_requests(&probes, &self.stores.traffic.lock().unwrap());
                    let wake = self.wake.clone();
                    scan.run_probes(
                        probes,
                        self.tool_context.clone(),
                        tool_registry,
                        move || {
                            let _ = wake.unbounded_send(());
                        },
                    );
                }
                // Closing needs the window (image teardown); the wake loop
                // picks the flag up right after this pump.
                crate::scan::ScanAction::CloseScanTabs => {
                    self.close_scan_tabs = true;
                    let _ = self.wake.unbounded_send(());
                }
                crate::scan::ScanAction::CollectLinks(tab) => {
                    self.collect_scan_links(&mut scan, tab, cx);
                }
                crate::scan::ScanAction::ReadSource => self.read_scan_source(&scan),
                crate::scan::ScanAction::ReadResults => self.read_scan_results(&scan, cx),
                crate::scan::ScanAction::LoadInTab(tab, url) => {
                    self.load_scan_tab(&mut scan, tab, url, cx);
                }
                // As above. It closes before the tab opens that takes its place: the wake
                // loop runs the tools' commands after it.
                crate::scan::ScanAction::CloseTab(slot) => {
                    self.scan_tabs_done.extend(self.scan_slot_ids.get(&slot));
                    let _ = self.wake.unbounded_send(());
                }
            }
        }
        let was_running = self.redteam_running;
        self.redteam_running = scan.running();
        // Follow the newest line only while attached. `redteam_log_stick` is
        // latched by the log's scroll-wheel handler, not recomputed from the
        // offset here: a fast scan pins the view every pump, so reading the
        // offset would see "at bottom" again right after a small scroll-up and
        // never let the user detach. Once detached, we never pin.
        if self.redteam_running && self.redteam_log_stick {
            self.redteam_log_scroll.scroll_to_bottom();
        }
        if self.redteam_running && self.scan_activity_stick {
            self.scan_activity_scroll.scroll_to_bottom();
        }
        // A finished scan lands its report in the report window — after the
        // scan is back in place (open_report_window reads self.scan).
        let finished = was_running && !scan.running();
        if finished {
            self.follow_scan_target(cx);
            if scan.purpose() == ScanPurpose::RedTeam {
                self.tool_context
                    .state::<rever_tools_browser::action_marks::ActionMarks>()
                    .stop_watching();
                self.discoveries
                    .prune(u64::MAX, |image| cx.drop_image(image, None));
            } else {
                self.discoveries
                    .prune(u64::MAX, |image| cx.drop_image(image, None));
            }
            {
                let mut store = self.stores.traffic.lock().unwrap();
                store.observe_evictions(None);
                store.set_scanning(false, now_ms());
            }
            scan.capture.lock().unwrap().finish();
            scan.api_tables = None;
            self.scan_start_tab = None;
            if self.chat_fold.leave(self.chat_collapsed, true) {
                self.set_chat_folded(false);
            }
        }
        let finished_with_report = finished && !scan.report.is_empty();
        let finished_with_html = finished && scan.html_input.is_some();
        if !scan.running() {
            crate::agent::REDTEAM_SCAN.store(false, Ordering::Relaxed);
            // A page still open could send what was held back: the wake loop closes the
            // scan's tabs first.
            if !self.close_scan_tabs {
                self.release_scan_fence();
            }
        }
        self.scan = Some(scan);
        if finished_with_html {
            // The HTML report opens in a tab of its own at every scan end.
            self.open_report_html(cx);
        }
        if finished_with_report {
            // Deferred: opening mid-pump left the platform window half-drawn
            // (black, off-screen); opening on a later turn works.
            let browser = cx.entity();
            cx.defer(move |cx| browser.update(cx, |this, cx| this.open_report_window(cx)));
        }
        cx.notify();
    }

    /// Let go of what the scan held and put the scope back as it was.
    pub(super) fn release_scan_fence(&mut self) {
        // The hold is the one of a check on a finding of the scan that ended.
        if self.checks_again() {
            return;
        }
        // No mark outlives its scan.
        self.scan_marks.clear();
        let Some(hold) = self.scan_fence.take() else {
            return;
        };
        if hold.explore {
            rever_tools_browser::action_marks::stop_share(&self.tool_context);
            self.public_grace_until = Some(std::time::Instant::now() + PUBLIC_GRACE);
        }
        hold.release(&crate::agent::SCAN_TOOL_ALLOW);
    }

    /// Load the page into a scan tab an explore worker left and tell the scan, as an
    /// opened tab is told. The tab is named by its id, so no other tab is loaded when it
    /// closed or moved meanwhile, and only that tab can be the scan's again.
    fn load_scan_tab(
        &mut self,
        scan: &mut crate::scan::ScanRun,
        slot: usize,
        url: String,
        cx: &mut Context<Self>,
    ) {
        let ids: Vec<TabId> = self.tabs.iter().map(|tab| tab.id).collect();
        let Some(id) = asked_tab(&ids, &self.scan_slot_ids, scan, slot, Some(&url)) else {
            return;
        };
        let (answer, loaded) = oneshot::channel();
        let _ = self
            .tool_tx
            .unbounded_send(bridge::Command::NavigateTab(id, url.clone(), answer));
        let _ = self.wake.unbounded_send(());
        cx.spawn(async move |this, cx| {
            let loaded = loaded
                .await
                .unwrap_or_else(|_| Err("the app did not answer".to_owned()));
            let _ = this.update(cx, |this, cx| {
                this.scan_tab_loaded(&url, slot, id, &loaded, cx);
            });
        })
        .detach();
    }

    /// The scan tab `id`, the scan's `slot`, loaded the page `url`, or did not. Nothing is
    /// enrolled here: the tab was the scan's before, and a tab that closed retires the
    /// slot.
    fn scan_tab_loaded(
        &mut self,
        url: &str,
        slot: usize,
        id: TabId,
        loaded: &Result<(), String>,
        cx: &mut Context<Self>,
    ) {
        let ids: Vec<TabId> = self.tabs.iter().map(|tab| tab.id).collect();
        let outcome = load_outcome(&ids, &self.scan_slot_ids, slot, id, loaded);
        if let Some(scan) = self.scan.as_mut() {
            match outcome {
                Loaded::Opened => scan.tab_opened(url, Some(slot)),
                Loaded::Failed => scan.tab_opened(url, None),
                Loaded::Lost => scan.tab_lost(url),
            }
        }
        if outcome == Loaded::Opened {
            self.scan_probe_websockets(id, cx);
        }
        self.pump_scan(cx);
    }

    /// Read the links of the page in the scan's tab once it had a moment to settle, and
    /// hand them to the scan. A page that answers nothing leaves the scan its target.
    /// The tab is named by its id: one that closed meanwhile gives no links.
    /// A read of the target before the scan starts goes at once: the scan waited for
    /// the page to load and reads it again until its links settle.
    fn collect_scan_links(
        &mut self,
        scan: &mut crate::scan::ScanRun,
        tab: usize,
        cx: &mut Context<Self>,
    ) {
        let ids: Vec<TabId> = self.tabs.iter().map(|tab| tab.id).collect();
        let Some(id) = asked_tab(&ids, &self.scan_slot_ids, scan, tab, None) else {
            return;
        };
        let settle = scan.links_wait(tab);
        let scrolls = scan.scrolls_through(tab);
        let commands = self.tool_tx.clone();
        let wake = self.wake.clone();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(settle).await;
            if scrolls && may_ask_site(&this, cx).await {
                // What only loads when somebody scrolls to it, links among it.
                let (answer, _) = oneshot::channel();
                let script = everywhere(SCROLL_THROUGH, "");
                let _ = commands.unbounded_send(bridge::Command::EvaluateTab(id, script, answer));
                let _ = wake.unbounded_send(());
                cx.background_executor().timer(SCROLL_TIME).await;
            }
            let (answer, answered) = oneshot::channel();
            let sent = commands.unbounded_send(bridge::Command::EvaluateTab(
                id,
                everywhere(READ_LINKS, ""),
                answer,
            ));
            let _ = wake.unbounded_send(());
            // A page that never answers must not hold the scan until its time cap.
            let timer = Box::pin(cx.background_executor().timer(crate::scan::SCAN_LINKS_WAIT));
            let reply = match futures::future::select(answered, timer).await {
                futures::future::Either::Left((reply, _)) => reply.ok().and_then(Result::ok),
                futures::future::Either::Right(_) => None,
            };
            let text = if sent.is_ok() {
                match reply {
                    Some(serde_json::Value::String(text)) => text,
                    Some(other) => other.to_string(),
                    None => String::new(),
                }
            } else {
                String::new()
            };
            // The files among them are asked for from their own page, and no tab opens one.
            let files = this.update(cx, |this, _| {
                let scan = this.scan.as_mut();
                scan.map(|scan| scan.files_on(tab, &text))
            });
            let files = files.ok().flatten().unwrap_or_default();
            // So are the pieces of the site's scripts that no page needed so far.
            let search = this.update(cx, |this, _| {
                let rows = this.stores.traffic.lock().unwrap().live_snapshot();
                this.scan.as_mut()?.scripts_for_pieces(&rows)
            });
            let pieces = match search.ok().flatten() {
                Some(search) => {
                    let read = cx.background_executor();
                    let read = read.spawn(async move { (search.run(), search) });
                    let (found, search) = read.await;
                    let pieces = this.update(cx, |this, _| {
                        let scan = this.scan.as_mut();
                        scan.map(|scan| scan.pieces_found(&search, found))
                    });
                    pieces.ok().flatten().unwrap_or_default()
                }
                None => Vec::new(),
            };
            let asks = may_ask_site(&this, cx).await;
            for (script, urls) in [(ASK_FILES, &files), (READ_FILES, &pieces)] {
                if urls.is_empty() || !asks {
                    continue;
                }
                let (answer, _) = oneshot::channel();
                let script = format!("({script})({})", serde_json::json!(urls));
                let _ = commands.unbounded_send(bridge::Command::EvaluateTab(id, script, answer));
                let _ = wake.unbounded_send(());
            }
            // And once the start page, as it is without a session.
            let start = this.update(cx, |this, _| {
                let scan = this.scan.as_mut().filter(|_| asks);
                scan?.visitor_start()
            });
            let start = start.ok().flatten();
            if let Some(start) = &start {
                let (answer, _) = oneshot::channel();
                let script = format!("({READ_AS_VISITOR})({})", serde_json::json!(start));
                let _ = commands.unbounded_send(bridge::Command::EvaluateTab(id, script, answer));
                let _ = wake.unbounded_send(());
            }
            if !files.is_empty() || !pieces.is_empty() || start.is_some() {
                cx.background_executor().timer(FILES_TIME).await;
            }
            if start.is_some() {
                let (answer, answered) = oneshot::channel();
                let script = VISITOR_SAYS.to_owned();
                let _ = commands.unbounded_send(bridge::Command::EvaluateTab(id, script, answer));
                let _ = wake.unbounded_send(());
                let timer = Box::pin(cx.background_executor().timer(FILES_TIME));
                if let futures::future::Either::Left((Ok(Ok(said)), _)) =
                    futures::future::select(answered, timer).await
                {
                    let said = said.as_str().unwrap_or_default().to_owned();
                    let _ = this.update(cx, |this, _| {
                        if let Some(scan) = this.scan.as_mut() {
                            scan.visitor_links(&said);
                        }
                    });
                }
            }
            let _ = this.update(cx, |this, cx| {
                if let Some(scan) = this.scan.as_mut() {
                    scan.links_collected(tab, &text);
                }
                this.pump_scan(cx);
            });
        })
        .detach();
    }

    /// Whether the scan's report can be written: always for a Red Team scan. An API
    /// scan first has its endpoints summarized by the scan's model, on a thread. The
    /// step is started the first time the scan asks for its report and is ready once
    /// the model answered, failed or ran out of its bound (see [`crate::scan_summary`]).
    fn scan_summaries_ready(
        &mut self,
        scan: &mut crate::scan::ScanRun,
        cx: &mut Context<Self>,
    ) -> bool {
        if scan.purpose() != ScanPurpose::ApiScan {
            return true;
        }
        let since = scan.since_ms;
        if !self.scan_summary.started(since) {
            // A scan that ends early does not wait for the scripts.
            self.scan_source.stop();
            if let Some(answers) = self.scan_source.take(since) {
                scan.analysts_ended("Source analyst", answers);
            }
            let sources = self.scan_sources(scan, true, cx);
            let crate::scan_ahead::Rows {
                captured,
                calls,
                hosts,
                mut input,
                items,
                answers,
                items_of,
                names,
            } = sources.read();
            scan.site_calls = calls;
            // The readers that began beside the last agents know the most of it.
            let (unread, answers, to_summarize) = self.scan_ahead.rest(since, &items, &answers);
            if !self.scan_summary.stopped(since) {
                let mut questions = crate::scan_analysts::api_questions(&unread, self.lang);
                questions.extend(crate::scan_analysts::server_questions(answers, self.lang));
                let (agents, model, wake) =
                    (scan.agent_slots(), self.text_model(), self.wake.clone());
                let seats = scan.seats.clone();
                self.scan_analysts.start(
                    since,
                    move |stop, answers| {
                        let seats = (&*seats, 0);
                        crate::scan_analysts::ask(questions, agents, seats, &model, stop, answers);
                    },
                    move || {
                        let _ = wake.unbounded_send(());
                    },
                );
            }
            input
                .endpoints
                .extend(self.api_framework_rows(scan, &hosts, cx));
            // The files of the site that the pages of the scan fetched are no calls on the shelf
            // either. What was there before stays.
            let (files, had) = (&scan.site_calls, &scan.on_shelf);
            let new = |base_url: &str, method: &str, path: &str| {
                let key = (base_url.to_owned(), method.to_owned(), path.to_owned());
                !had.contains(&key)
            };
            let written = self.stores.client.update(cx, |store, _| {
                let forgotten = store.forget(|base_url, endpoint| {
                    let (method, path) = (&endpoint.command.method, &endpoint.command.path);
                    files.is_file_on_shelf(method, base_url, path) && new(base_url, method, path)
                });
                // And two calls with another code or name each are one there too, also when the
                // line above could not write.
                forgotten.and(store.fold_by(|base_url, method, path| {
                    let folded = items_of.fold(method, path);
                    folded.filter(|_| new(base_url, method, path))
                }))
            });
            if let Err(error) = written {
                eprintln!("[scan] the shelf was not saved: {error}");
            }
            // What only a script names stands in the list beside what the pages called.
            let seen = scan.api_seen();
            let target = scan.target().to_owned();
            let snapshot = self.stores.traffic.lock().unwrap().live_snapshot();
            let rows = crate::scan_report::source_rows(&target, &snapshot, &scan.site_calls);
            drop(snapshot);
            let mut source =
                crate::scan_report::api_source(&target, &rows, &seen, &scan.site_calls);
            crate::scan_report::leave_out_taken_forms(&mut source, &scan.taken_forms());
            // An address that takes many operations has a line for each of them.
            let does = crate::scan_params::operation_rows(&hosts, &captured, self.lang);
            input.endpoints.extend(does);
            let loads = crate::scan_report::load_rows(scan.loads(), &seen, &input.endpoints);
            input.endpoints.extend(loads);
            let read = &scan.analysis.calls;
            let listed = &input.endpoints;
            let (named, left_out) =
                crate::scan_report::named_and_left_out(&source, &target, &seen, read, listed);
            input.endpoints.extend(named);
            if !left_out.is_empty() {
                let why = left_out.iter().map(|(why, n)| format!("{n} {why}"));
                let why = why.collect::<Vec<_>>().join(", ");
                scan.note(format!("Names out of scripts that are not listed: {why}"));
            }
            type Shown = fn(&url::Url) -> String;
            let (path, takes, ends): (Shown, Shown, Shown) = (path_row, takes_row, ends_row);
            for (links, place, shown) in [
                (Vec::from_iter(scan.ends()), "apiScan.map.endsSession", ends),
                (
                    Vec::from_iter(scan.takes()),
                    "apiScan.map.readsLikeDeletion",
                    takes,
                ),
                (
                    Vec::from_iter(scan.file_links()),
                    "apiScan.map.toFile",
                    path,
                ),
            ] {
                let place = self.lang.t(place);
                let listed = &input.endpoints;
                let rows = link_rows(&links, place, shown, &captured, listed);
                input.endpoints.extend(rows);
            }
            input.source = Some(source);
            let now = crate::scan_summary::seen_now(&items);
            let total = items.len();
            scan.report_endpoints = Some(now);
            let credentials = crate::scan_credentials::credentials(
                &hosts,
                &captured.iter().collect::<Vec<_>>(),
                scan.target(),
            );
            let mut tables = crate::scan_params::endpoint_tables(&hosts, &captured, self.lang);
            crate::scan_params::note_names(&mut tables, &hosts, &names, self.lang);
            scan.api_tables = Some((hosts, tables, credentials, Box::new(input)));
            // The rows are the report's, scoped by its hosts: a summary of a host out
            // of this scan's scope is neither read nor written.
            self.scan_summary.lang = self.lang;
            self.scan_summary.store = Some(crate::summary_store::Store::new(&data_dir()));
            let (items, reused) = self.scan_summary.reuse(to_summarize);
            if (!items.is_empty() || !reused.is_empty()) && !self.scan_summary.stopped(since) {
                scan.note(crate::scan_summary::start_line(total, now, reused.len()));
            }
            let label = Some(
                self.redteam_model
                    .as_ref()
                    .filter(|(id, _)| id != "default")
                    .map_or_else(
                        || self.lang.t("scan.panel.cliModel").to_owned(),
                        |(_, name)| name.clone(),
                    ),
            );
            let model = self.text_model();
            let models = (0..scan.agent_slots()).map(|_| model()).collect();
            let wake = self.wake.clone();
            self.scan_summary.seats = scan.seats.clone();
            self.scan_summary
                .start(since, label, items, reused, models, move || {
                    let _ = wake.unbounded_send(());
                });
        }
        if self.scan_ahead.runs(since) || self.scan_summary.outcome(since).is_none() {
            return false;
        }
        self.scan_summary.ahead = self.scan_ahead.outcome(since);
        let Some(outcome) = self.scan_summary.outcome(since) else {
            return false;
        };
        // The analysts work beside the summaries. The report waits for both.
        if self.scan_analysts.started(since) {
            let Some(answers) = self.scan_analysts.take(since) else {
                return false;
            };
            scan.analysts_ended("Analysts", answers);
        }
        if outcome.asked > 0 {
            scan.note(outcome.log_line());
        }
        true
    }

    /// What the scan `scan` has now, for the rows of its report. `last`: it ends, and its
    /// capture takes nothing more. No body is copied or parsed under the traffic lock.
    fn scan_sources(
        &self,
        scan: &crate::scan::ScanRun,
        last: bool,
        cx: &Context<Self>,
    ) -> crate::scan_ahead::Sources {
        let since = scan.since_ms;
        // The map and the references are of one moment.
        let mut store = self.stores.traffic.lock().unwrap();
        if last {
            store.observe_evictions(None);
        }
        let mut capture = scan.capture.lock().unwrap();
        let live = store.live_snapshot();
        let kept = if last {
            let rows: Vec<_> = live.iter().map(std::sync::Arc::as_ref).collect();
            capture.observe(&rows, since);
            capture.finish()
        } else {
            capture.kept()
        };
        drop(store);
        crate::scan_ahead::Sources {
            target: scan.target().to_owned(),
            since,
            live,
            kept,
            tabs: capture.tabs.clone(),
            calls: scan.site_calls.clone(),
            map: capture.map.sorted(),
            shelf: self.api_shelf(scan, cx),
            pages: scan.opened_pages().to_vec(),
        }
    }

    /// Ask the readers of the report about what the scan has so far, beside its last agents.
    fn read_scan_results(&mut self, scan: &crate::scan::ScanRun, cx: &Context<Self>) {
        let sources = self.scan_sources(scan, false, cx);
        let readers = crate::scan_ahead::Readers {
            lang: self.lang,
            agents: scan.agent_slots(),
            seats: scan.seats.clone(),
            model: self.text_model(),
            store: Some(crate::summary_store::Store::new(&data_dir())),
        };
        let wake = self.wake.clone();
        self.scan_ahead
            .start(scan.since_ms, sources, readers, move || {
                let _ = wake.unbounded_send(());
            });
    }

    /// Starts the scan's own model for a session without tools, through the same CLI its
    /// workers run on: what such a session reads is the site's text.
    fn text_model(&self) -> impl Fn() -> crate::scan_summary::TextModel + Send + Sync + use<> {
        let scratch = data_dir().join("agent-scratch");
        let model = self
            .redteam_model
            .as_ref()
            .map(|(id, _)| id.clone())
            .filter(|model| model != "default");
        let env = self.redteam_cli_env.clone();
        move || {
            let (scratch, model, env) = (scratch.clone(), model.clone(), env.clone());
            crate::scan_summary::AgentModel {
                spawn: Box::new(move |wake: crate::scan_summary::Wake| {
                    crate::agent::AgentSession::spawn_text(
                        &scratch,
                        model.as_deref(),
                        &env,
                        move || wake(),
                    )
                    .map(|session| Box::new(session) as Box<dyn crate::agent::ChatAgent>)
                }),
            }
        }
    }

    /// Read the scripts the scan's pages loaded, on a thread: which calls they name that
    /// no page made ([`crate::scan_analysts::read_scripts`]).
    fn read_scan_source(&mut self, scan: &crate::scan::ScanRun) {
        // The rows are copied out first, so the network tap does not wait on the
        // traffic lock.
        let mut snapshot = self.stores.traffic.lock().unwrap().live_snapshot();
        // The script files are code whoever loaded them. What a page of the user's own tabs
        // holds and where the user went is not the scan's.
        let tabs = scan.capture.lock().unwrap().tabs.clone();
        let of_scan = |row: &rever_core::traffic::StoredRequest| {
            crate::scan_params::scan_row(row, scan.since_ms, &tabs)
        };
        snapshot.retain(|row| !row.url.contains("#inline-script-") || of_scan(row));
        let referer = |row: &rever_core::traffic::StoredRequest| {
            let headers = row.request_headers.as_ref()?;
            let (_, page) = headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("referer"))?;
            Some((row.url.clone(), page.clone()))
        };
        // The newest row comes first, and of two the map keeps the last.
        let loaded_by = snapshot
            .iter()
            .rev()
            .filter(|row| crate::scan_report::is_script_file(row) && of_scan(row))
            .filter_map(|row| referer(row))
            .collect();
        crate::scan_analysts::drop_older_scripts(&mut snapshot);
        let files = crate::scan_report::script_rows(scan.target(), &snapshot, &scan.site_calls);
        let scripts = crate::scan_analysts::Scripts {
            target: scan.target().to_owned(),
            rows: crate::scan_report::source_rows(scan.target(), &snapshot, &scan.site_calls),
            loaded_by,
            seen: scan.seen_for_scripts(),
            before: scan.calls_ahead(),
            calls: scan.site_calls.clone(),
            pieces: scan.pieces_read.clone(),
            masked: scan.masked.clone(),
            seats: scan.seats.clone(),
        };
        let pause = scan.site_pause.clone();
        drop(snapshot);
        let (agents, lang, model) = (scan.agent_slots(), self.lang, self.text_model());
        let wake = self.wake.clone();
        self.scan_source.start(
            scan.since_ms,
            move |stop, answers| {
                let originals = &scripts.calls.originals;
                originals.read(&files, &scripts.calls, stop, &pause);
                drop(files);
                crate::scan_analysts::read_scripts(&scripts, agents, lang, &model, stop, answers);
            },
            move || {
                let _ = wake.unbounded_send(());
            },
        );
    }

    /// The summaries the API scan `scan` ended with. None before its step ended.
    fn scan_summaries(&self, scan: &crate::scan::ScanRun) -> crate::scan_summary::Summaries {
        self.scan_summary
            .outcome(scan.since_ms)
            .map(|outcome| outcome.summaries)
            .unwrap_or_default()
    }

    /// The Client shelf as the API scan `scan` reads it: what the pages called, without
    /// what a Red Team sweep of the site left there.
    fn api_shelf(
        &self,
        scan: &crate::scan::ScanRun,
        cx: &Context<Self>,
    ) -> Vec<rever_cli_spec::shelf::ShelfSite> {
        crate::scan_report::api_shelf(self.stores.client.read(cx).shelf().sites(), scan.since_ms)
    }

    /// The hosts of the API scan `scan` ([`crate::scan_report::api_hosts`]): only those
    /// the pages of its target's site called ([`crate::scan::ScanRun::site_calls`], read
    /// while the scan ran, rows the capture still held from before it included).
    fn api_hosts(
        &self,
        scan: &crate::scan::ScanRun,
        cx: &Context<Self>,
    ) -> crate::scan_report::ApiHosts {
        let shelf = self.api_shelf(scan, cx);
        let seen = scan.api_seen();
        crate::scan_report::api_hosts(&shelf, &seen, &scan.site_calls, scan.target())
    }

    /// The framework files of the API scan `scan` on the hosts of its site and of
    /// `hosts` ([`crate::scan_report::framework_rows`]).
    fn api_framework_rows(
        &self,
        scan: &crate::scan::ScanRun,
        hosts: &crate::scan_report::ApiHosts,
        cx: &Context<Self>,
    ) -> Vec<rever_scan_report::EndpointRow> {
        crate::scan_report::framework_rows(
            self.stores.client.read(cx).shelf().sites(),
            &scan.api_seen_all(),
            hosts,
            scan.target(),
            scan.since_ms,
        )
    }

    /// `Copy map`: the finished API scan's map as Markdown, on the clipboard and saved
    /// as `apiscan-<host>-<date>-<time>.md`.
    pub fn copy_api_map(&mut self, cx: &mut Context<Self>) {
        let Some(scan) = self.scan.as_ref().filter(|scan| !scan.report.is_empty()) else {
            return;
        };
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(scan.report.clone()));
        if let Err(error) = crate::shell::report::save_api_map(scan.target(), &scan.report) {
            eprintln!("[report] could not write the API map: {error}");
        }
    }

    /// Write a CLI bundle folder per host of the API scan
    /// with a section to `~/Downloads/rever-api-<host>-<date>/`, copy the lines that use
    /// them and show the first in Finder. With Include my sign-in the folder of each host
    /// of the target's site carries `secrets.json`, which needs the tab's cookies of its
    /// host first. A host of another domain gets no sign-in, and the notice says so.
    pub fn export_api_scan(&mut self, cx: &mut Context<Self>) {
        let Some(scan) = self.scan.as_ref() else {
            return;
        };
        let started = scan.since_ms;
        let hosts = self.api_hosts(scan, cx).full;
        if hosts.is_empty() {
            self.scan_export_notice = Some(
                self.lang
                    .t("scan.panel.notExported")
                    .replace("{error}", self.lang.t("scan.panel.noEndpoints")),
            );
            cx.notify();
            return;
        }
        let snapshot = self.stores.traffic.lock().unwrap().live_snapshot();
        let captured: Vec<_> = snapshot
            .into_iter()
            .map(std::sync::Arc::unwrap_or_clone)
            .collect();
        let generator = format!("rever {}", env!("CARGO_PKG_VERSION"));
        let all = self.scan_summaries(scan);
        let mut bundles: Vec<rever_api_export::bundle::ApiBundle> = hosts
            .iter()
            .map(|host| {
                let summaries = crate::scan_summary::by_name(&host.site, &all);
                crate::scan_report::api_bundle(&host.site, &captured, &generator, &summaries)
            })
            .collect();
        crate::scan_report::unique_sites(&mut bundles);
        if !self.scan_sign_in {
            let bundles = bundles.into_iter().map(|bundle| (bundle, None)).collect();
            self.finish_api_export(bundles, None, cx);
            return;
        }
        // Only a host of the target's site gets the sign-in, so only its cookies are read.
        let unsigned: Vec<String> = hosts
            .iter()
            .filter(|host| host.why != crate::scan_report::Why::SameSite)
            .map(|host| host.site.title.clone())
            .collect();
        let note = crate::scan_report::unsigned_note(&unsigned, self.lang);
        let asked: Vec<_> = hosts
            .into_iter()
            .zip(bundles)
            .map(|(host, bundle)| {
                let cookies = (host.why == crate::scan_report::Why::SameSite).then(|| {
                    let (answer, cookies) = oneshot::channel();
                    let _ = self.tool_tx.unbounded_send(bridge::Command::Cookies(
                        host.site.base_url.clone(),
                        answer,
                    ));
                    cookies
                });
                (host, bundle, cookies)
            })
            .collect();
        let _ = self.wake.unbounded_send(());
        cx.spawn(async move |this, cx| {
            let mut signed = Vec::new();
            for (host, bundle, cookies) in asked {
                let cookie = match cookies {
                    Some(cookies) => cookies.await.ok().and_then(Result::ok).map(|jar| {
                        jar.iter()
                            .map(|cookie| format!("{}={}", cookie.name, cookie.value))
                            .collect::<Vec<_>>()
                            .join("; ")
                    }),
                    None => None,
                };
                let sign_in =
                    crate::scan_report::export_sign_in(&host, &captured, cookie).map(|headers| {
                        rever_api_export::folder::SignIn {
                            headers,
                            captured_at: now_ms(),
                        }
                    });
                signed.push((bundle, sign_in));
            }
            let _ = this.update(cx, |this, cx| {
                if this.scan.as_ref().is_some_and(|scan| {
                    scan.since_ms == started && scan.purpose() == ScanPurpose::ApiScan
                }) {
                    this.finish_api_export(signed, note, cx);
                }
            });
        })
        .detach();
    }

    fn finish_api_export(
        &mut self,
        bundles: Vec<(
            rever_api_export::bundle::ApiBundle,
            Option<rever_api_export::folder::SignIn>,
        )>,
        note: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let rever = std::env::current_exe().unwrap_or_else(|_| "rever".into());
        let downloads =
            std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default()).join("Downloads");
        let (mut lines, mut dirs, mut shown) = (Vec::new(), Vec::new(), None);
        let rows = self.stores.traffic.lock().unwrap().live_snapshot();
        for (bundle, sign_in) in bundles {
            let released = rever_api_export::capture::released_count(
                rows.iter().map(|row| &**row),
                &bundle.base_url,
            );
            let mut export = rever_api_export::folder::Export::of_bundle(
                bundle,
                now_ms(),
                &downloads,
                &rever,
                sign_in,
            );
            export.note_released(released);
            if let Err(error) = export.write() {
                self.scan_export_notice = Some(
                    self.lang
                        .t("scan.panel.notExported")
                        .replace("{error}", &error.to_string()),
                );
                cx.notify();
                return;
            }
            lines.push(export.files.call_command);
            shown.get_or_insert_with(|| export.dir.join(rever_api_export::folder::API_CURL_SH));
            dirs.push(export.dir.display().to_string());
        }
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(lines.join("\n")));
        #[cfg(target_os = "macos")]
        if let Some(shown) = &shown {
            std::process::Command::new("open")
                .arg("-R")
                .arg(shown)
                .spawn()
                .ok();
        }
        #[cfg(not(target_os = "macos"))]
        let _ = shown;
        let saved = self
            .lang
            .t("scan.panel.exported")
            .replace("{path}", &dirs.join("\n"));
        self.scan_export_notice = Some(match note {
            Some(note) => format!("{saved} {note}"),
            None => saved,
        });
        cx.notify();
    }

    /// The tab the scan asked for is open, or was refused: the page's worker can start,
    /// or the page is dropped.
    /// Only the tab the app opened, by its id, is enrolled.
    fn scan_tab_opened(
        &mut self,
        url: &str,
        opened: Result<(usize, TabId), String>,
        cx: &mut Context<Self>,
    ) {
        // The tab is enrolled already, where its command was handled.
        if opened.is_ok() && !self.scan_tabs.iter().any(|asked| asked == url) {
            // The scan closed its tabs before this one opened: it closes too.
            self.close_scan_tabs = true;
            let _ = self.wake.unbounded_send(());
            return;
        }
        let ids: Vec<TabId> = self.tabs.iter().map(|tab| tab.id).collect();
        let opened = opened_tab(&ids, opened);
        if let Ok((tab, id)) = opened {
            self.scan_slot_ids.insert(slot_of(id), id);
            if self
                .scan
                .as_ref()
                .is_some_and(|scan| scan.running() && scan.purpose() == ScanPurpose::RedTeam)
            {
                rever_tools_browser::action_marks::watch_tab(&self.tool_context, slot_of(id));
            } else {
                self.tool_context
                    .state::<rever_tools_browser::explore_share::ExploreShare>()
                    .add_worker(tab, slot_of(id));
            }
        }
        if let Some(scan) = self.scan.as_mut() {
            scan.tab_opened(url, opened.as_ref().ok().map(|&(_, id)| slot_of(id)));
        }
        if let Ok((_, id)) = opened {
            self.scan_probe_websockets(id, cx);
        }
        self.pump_scan(cx);
    }

    /// After a scan tab lands, open any WebSocket endpoints the page points at so
    /// the servo-net tap captures each handshake (which feeds `websocket_probe`).
    /// A normal crawl never opens a socket to the target, so the probe would
    /// otherwise never be scheduled. Loopback/lab targets only — the fence inside
    /// [`crate::scan::ws_candidates`] drops every other host, so this never
    /// auto-opens a socket against an external server.
    fn scan_probe_websockets(&mut self, tab: TabId, cx: &mut Context<Self>) {
        let Some(target) = self.scan.as_ref().map(|scan| scan.target().to_owned()) else {
            return;
        };
        // The ws:// handshakes the tap already holds, so a page that opened its
        // own socket is not opened a second time.
        let captured: Vec<String> = self
            .stores
            .traffic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .list(&ListFilter {
                limit: Some(500),
                ..ListFilter::default()
            })
            .into_iter()
            .map(|request| request.url.clone())
            .collect();
        let commands = self.tool_tx.clone();
        let wake = self.wake.clone();
        cx.spawn(async move |this, cx| {
            // Let the page settle so its inline scripts (and any ws:// it opens
            // itself) are present before we read the html.
            cx.background_executor()
                .timer(Duration::from_millis(2500))
                .await;
            let (answer, answered) = oneshot::channel();
            if commands
                .unbounded_send(bridge::Command::EvaluateTab(
                    tab,
                    "document.documentElement.outerHTML".to_owned(),
                    answer,
                ))
                .is_err()
            {
                return;
            }
            let _ = wake.unbounded_send(());
            let html = answered
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_default();
            let cap_refs: Vec<&str> = captured.iter().map(String::as_str).collect();
            let candidates = crate::scan::ws_candidates(&target, &html, &cap_refs, 8);
            if candidates.is_empty() {
                return;
            }
            // Only the ones this scan has not opened yet.
            let Ok(fresh) = this.update(cx, |this, _| {
                candidates
                    .into_iter()
                    .filter(|url| this.ws_probed.insert(url.clone()))
                    .collect::<Vec<_>>()
            }) else {
                return;
            };
            for url in fresh {
                if !may_ask_site(&this, cx).await {
                    return;
                }
                // Brief open-then-close: the handshake is all the tap needs.
                let js = format!(
                    "(function(){{try{{var w=new WebSocket({});\
                     w.onopen=function(){{try{{w.close()}}catch(e){{}}}};\
                     setTimeout(function(){{try{{w.close()}}catch(e){{}}}},1500);}}catch(e){{}}}})()",
                    serde_json::Value::String(url),
                );
                let (answer, _) = oneshot::channel();
                let _ = commands.unbounded_send(bridge::Command::EvaluateTab(tab, js, answer));
                let _ = wake.unbounded_send(());
            }
        })
        .detach();
    }
}

/// Waits for the end of a pause that the site of the scan wants, with what a page asks for in the
/// name of the scan. Says no when the scan was stopped or ended by then.
async fn may_ask_site(browser: &WeakEntity<Browser>, cx: &mut AsyncApp) -> bool {
    loop {
        let may = browser.update(cx, |this, _| this.scan.as_ref()?.may_ask());
        match may.ok().flatten() {
            Some(false) => cx.background_executor().timer(STEP).await,
            may => return may.is_some(),
        }
    }
}

/// The Scan tab's model chip: the scan's own choice over the CLI's models.
pub(super) fn scan_picker_props(browser: &WeakEntity<Browser>, cx: &App) -> ModelPickerProps {
    let (agent_id, (model_name, chip_name), running) = browser
        .read_with(cx, |this, _| {
            let names = model_names(this, this.redteam_agent, this.redteam_model.as_ref());
            (this.redteam_agent, names, this.redteam_running)
        })
        .unwrap_or((AcpAgentId::ClaudeCode, (None, None), false));
    ModelPickerProps {
        agent_id,
        model_name,
        chip_name,
        // A running scan already spawned its sessions on a model.
        disabled: running,
        new_tab: false,
        column: None,
    }
}

/// What the scan and its ledger call the tab `id`: its number, never its place in the tab
/// strip. A tab that opens where another one was gets a number of its own.
pub(super) fn slot_of(id: TabId) -> usize {
    id.0 as usize
}

/// The scan's tab `slot` ([`slot_of`]), one of the tabs the scan was `given`, while it is
/// open: a tab in front of it may have closed since. A page never loads into a tab that
/// is not the scan's.
pub(super) fn slot_tab(
    tabs: &[TabId],
    given: &std::collections::HashMap<usize, TabId>,
    slot: usize,
) -> Option<TabId> {
    given.get(&slot).copied().filter(|id| tabs.contains(id))
}

/// [`slot_tab`] for a tab that `scan` asks to `load` a page into, or to read the links of.
/// It waits for the answer, so a tab that closed is told to it here: while its actions run
/// the scan is in the hands of [`Browser::pump_scan`] and not in [`Browser::scan`]. The
/// next pump goes on with it.
fn asked_tab(
    tabs: &[TabId],
    given: &std::collections::HashMap<usize, TabId>,
    scan: &mut crate::scan::ScanRun,
    slot: usize,
    load: Option<&str>,
) -> Option<TabId> {
    let id = slot_tab(tabs, given, slot);
    match load {
        _ if id.is_some() => {}
        Some(url) => scan.tab_lost(url),
        None => scan.links_collected(slot, ""),
    }
    id
}

/// Where the tab `id` is among `tabs`, or [`bridge::TAB_GONE`] when it closed.
pub(super) fn tab_position(tabs: &[TabId], id: TabId) -> Result<usize, String> {
    tabs.iter()
        .position(|tab| *tab == id)
        .ok_or_else(|| bridge::TAB_GONE.to_owned())
}

/// The answer to the setup page's question about `asked`, taken once: `Some(yes)` starts
/// a scan of `target` with it. A target edited since the question starts nothing.
pub(super) fn answered(asked: &mut Option<String>, yes: bool, target: &str) -> Option<bool> {
    let asked = asked.take()?;
    (asked == target).then_some(yes)
}

/// Whether Start asks before the scan: an API scan that explores (`explore`) a public
/// or lab target off loopback ([`crate::scan::explore_asks`]), whose answer only the
/// user can give.
pub(super) fn asks_first(purpose: ScanPurpose, explore: bool, target: &str) -> bool {
    purpose == ScanPurpose::ApiScan && explore && crate::scan::explore_asks(target)
}

/// How long agents' page commands keep to scan tabs after an exploration gave back
/// its hold. A killed worker's `revb` can still be running, and its next command
/// would land on an owner's tab once the scan tabs close.
pub(super) const PUBLIC_GRACE: Duration = Duration::from_secs(15);

/// Whether agents' page commands keep to scan tabs at `now`: while a target is
/// explored (`exploring`), and until `grace_until` after.
pub(super) fn public_guard(
    exploring: bool,
    grace_until: Option<std::time::Instant>,
    now: std::time::Instant,
) -> bool {
    exploring || grace_until.is_some_and(|until| now < until)
}

/// Whether agents' page commands keep to the tabs of `scan`: while it explores with
/// model workers, on any host. A loopback or lab host has no fence, and a worker
/// that names a tab by an old index would act in the owner's signed in tab there.
pub(super) fn keeps_to_scan_tabs(scan: &crate::scan::ScanRun) -> bool {
    scan.running() && scan.explores()
}

/// Why an exploring scan refuses an agent's command that acts on `reach`: a page
/// command must name one of the scan's tabs (`scan_tabs`), whose place among `tabs` is
/// looked up when it runs, so a tab that moved is never taken for another.
pub(super) fn public_refusal(
    reach: bridge::Reach,
    tabs: &[TabId],
    active: usize,
    scan_tabs: &[TabId],
) -> Option<String> {
    use bridge::Reach;
    let scan = |index: usize| tabs.get(index).is_some_and(|id| scan_tabs.contains(id));
    let allowed = match reach {
        Reach::Free => true,
        Reach::Index(Some(index)) => scan(index),
        Reach::Active => scan(active),
        Reach::Index(None) | Reach::Switch => false,
    };
    if allowed {
        return None;
    }
    let own: Vec<String> = (0..tabs.len())
        .filter(|index| scan(*index))
        .map(|index| format!("t{}", tabs[index].0))
        .collect();
    Some(format!(
        "While this scan explores, a page tool may act only on one of the scan's own \
        tabs. A scan worker passes \"tab\" with the id from its instructions \
        (the scan's tabs are now {}). Any other caller waits for the scan to end \
        and does not retry.",
        own.join(", ")
    ))
}

/// Where the tab the app opened for the scan (`opened`, its index then and its id) is
/// among `tabs` now. A tab that closed meanwhile is gone; one that moved is found by
/// its id, so no other tab is taken for it.
fn opened_tab(
    tabs: &[TabId],
    opened: Result<(usize, TabId), String>,
) -> Result<(usize, TabId), String> {
    let (_, id) = opened?;
    tab_position(tabs, id).map(|index| (index, id))
}

/// What a page load in a scan tab means for the scan.
#[derive(Debug, PartialEq)]
enum Loaded {
    /// The scan's tab at its slot has the page.
    Opened,
    /// The page did not load (a bad URL, or the app did not answer); the tab stays.
    Failed,
    /// The tab closed: the slot is retired.
    Lost,
}

/// The load of a page in the scan tab `id`, the scan's `slot`, answered `loaded`.
fn load_outcome(
    tabs: &[TabId],
    given: &std::collections::HashMap<usize, TabId>,
    slot: usize,
    id: TabId,
    loaded: &Result<(), String>,
) -> Loaded {
    if slot_tab(tabs, given, slot) != Some(id) {
        return Loaded::Lost;
    }
    match loaded {
        Ok(()) => Loaded::Opened,
        Err(error) if error == bridge::TAB_GONE => Loaded::Lost,
        Err(_) => Loaded::Failed,
    }
}

/// The tab whose session storage a tab opened by [`bridge::Command::OpenTab`] starts
/// with: the tab the scan was started from (`start`) for the scan's own tab
/// (`scan_tab`), and none for a tab anybody else opens.
pub(super) fn session_source(scan_tab: bool, start: Option<TabId>) -> Option<TabId> {
    start.filter(|_| scan_tab)
}

/// An open ownership-verification challenge for one external host. The user
/// publishes [`Self::token`] on the host (a file or a DNS TXT record) and the app
/// does a plain read to confirm it before trusting the host.
#[derive(Clone, Debug)]
pub struct TrustVerify {
    /// The exact-host key being verified (hostname, with its port if given).
    pub host: String,
    /// The random token the user must publish.
    pub token: String,
    /// Which proof the user is publishing.
    pub method: rever_scope::owned::VerifyMethod,
    /// Where the last check got to.
    pub status: VerifyStatus,
}

/// The state of the open challenge's last check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyStatus {
    /// Not checked yet.
    Idle,
    /// A read is in flight.
    Checking,
    /// The read worked but the token was not there yet.
    NotFound,
    /// The read itself failed.
    Failed(&'static str, String),
}

impl Browser {
    /// Open the verification card for the current external target: pick its exact
    /// host and show a fresh token. Nothing happens when the target has no host.
    pub fn open_trust_verify(&mut self, cx: &mut Context<Self>) {
        let target = self.views.redteam_target.read(cx).text().trim().to_owned();
        let Some(host) = rever_scope::owned::owned_key(&target) else {
            return;
        };
        self.trust_verify = Some(TrustVerify {
            host,
            token: rever_scope::owned::new_challenge_token(),
            method: rever_scope::owned::VerifyMethod::WellKnown,
            status: VerifyStatus::Idle,
        });
        cx.notify();
    }

    pub fn close_trust_verify(&mut self, cx: &mut Context<Self>) {
        self.trust_verify = None;
        cx.notify();
    }

    pub fn set_verify_method(
        &mut self,
        method: rever_scope::owned::VerifyMethod,
        cx: &mut Context<Self>,
    ) {
        if let Some(verify) = self.trust_verify.as_mut() {
            verify.method = method;
            verify.status = VerifyStatus::Idle;
        }
        cx.notify();
    }

    /// Fetch the published proof and, on a match, add the host to the verified set.
    /// The read runs off the UI thread; the result updates the card.
    pub fn check_trust_verify(&mut self, cx: &mut Context<Self>) {
        let Some(verify) = self.trust_verify.clone() else {
            return;
        };
        if verify.status == VerifyStatus::Checking {
            return;
        }
        if let Some(open) = self.trust_verify.as_mut() {
            open.status = VerifyStatus::Checking;
        }
        cx.notify();
        let (host, token, method) = (verify.host.clone(), verify.token.clone(), verify.method);
        cx.spawn(async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move { crate::trusted_hosts::verify(&host, &token, method) })
                .await;
            let _ = this.update(cx, |this, cx| this.finish_trust_verify(&outcome, cx));
        })
        .detach();
    }

    fn finish_trust_verify(
        &mut self,
        outcome: &crate::trusted_hosts::VerifyOutcome,
        cx: &mut Context<Self>,
    ) {
        use crate::trusted_hosts::VerifyOutcome;
        // The card may have been closed, or its host changed, while the read ran.
        let Some(verify) = self.trust_verify.as_mut() else {
            return;
        };
        match outcome {
            VerifyOutcome::Verified => {
                let (host, method) = (verify.host.clone(), verify.method);
                let hosts = rever_scope::owned::OwnedHostStore::new(&data_dir());
                let saved = hosts.add(&host, method, now_ms()).is_ok();
                // The card says that it was not saved.
                crate::panels::tell_hosts(&self.stores.tell, &hosts, Ok(()));
                if saved {
                    self.trust_verify = None;
                    self.refresh_pages_placeholder(cx);
                } else {
                    verify.status = VerifyStatus::Failed("scan.trust.notSaved", String::new());
                }
            }
            VerifyOutcome::TokenNotFound => verify.status = VerifyStatus::NotFound,
            VerifyOutcome::Failed(key, error) => {
                verify.status = VerifyStatus::Failed(key, error.clone());
            }
        }
        cx.notify();
    }

    /// Drop a verified-owned host, re-fencing it.
    pub fn remove_trusted_host(&mut self, host: String, cx: &mut Context<Self>) {
        let hosts = rever_scope::owned::OwnedHostStore::new(&data_dir());
        let removed = hosts.remove(&host);
        crate::panels::tell_hosts(&self.stores.tell, &hosts, removed);
        self.refresh_pages_placeholder(cx);
        cx.notify();
    }

    /// The verified-owned hosts, newest first.
    pub fn trusted_hosts(&self) -> Vec<rever_scope::owned::OwnedHost> {
        rever_scope::owned::OwnedHostStore::new(&data_dir()).list()
    }

    /// The trust tier of the current target, for the panel's badge.
    pub fn target_trust_tier(&self, cx: &Context<Self>) -> rever_scope::fence::TrustTier {
        let target = self.views.redteam_target.read(cx).text().trim().to_owned();
        rever_scope::fence::trust_tier(&rever_core::address::normalize_address(&target))
    }

    /// Set the Pages placeholder to the budget the current target and purpose start
    /// with: a number for a Red Team scan, `all` for an API Scan.
    pub(super) fn refresh_pages_placeholder(&mut self, cx: &mut Context<Self>) {
        let target = self.views.redteam_target.read(cx).text().trim().to_owned();
        let placeholder = match self.redteam_purpose {
            ScanPurpose::RedTeam => crate::scan::redteam_pages_placeholder(&target),
            // Without a limit it takes them all.
            ScanPurpose::ApiScan => self.lang.t("scan.bar.allPages").to_owned(),
        };
        self.views
            .redteam_pages
            .update(cx, |input, cx| input.set_placeholder(placeholder, cx));
    }
}

#[cfg(test)]
mod slot_tests {
    use super::*;
    use rever_ui_kit::i18n::Lang;

    #[test]
    fn a_red_team_report_says_each_note_once_and_in_the_language_of_the_app() {
        for (lang, other) in [(Lang::Ko, Lang::En), (Lang::En, Lang::Ko)] {
            let mut scan = crate::scan::ScanRun::new("http://localhost:8099/", 1, "full");
            scan.ui_shot_notes();
            scan.set_report(Ok("# Findings".to_owned()), lang);
            let html =
                rever_scan_report::render(&red_team_input(&scan, &[], &[], Vec::new(), lang));
            let notes = scan.notes(lang);
            assert_eq!(notes.len(), 3);
            for note in notes {
                assert_eq!(html.matches(&note).count(), 1, "{note}");
            }
            for note in scan.notes(other) {
                assert!(!html.contains(&note), "{note}");
            }
        }
    }

    #[test]
    fn a_red_team_page_says_above_its_map_that_the_site_refused_the_start_page() {
        let target = "http://localhost:8099/";
        for lang in [Lang::Ko, Lang::En] {
            let scan = crate::scan::ScanRun::new(target, 1, "full");
            let row = rever_core::traffic::StoredRequest {
                method: "GET".to_owned(),
                url: target.to_owned(),
                resource_type: "Document".to_owned(),
                status: Some(401),
                started_at: now_ms() + 1,
                tab_id: Some(7),
                ..Default::default()
            };
            scan.hear_answers(&[&row], &[7].into());
            let html =
                rever_scan_report::render(&red_team_input(&scan, &[], &[], Vec::new(), lang));
            let note = html.find(&scan.start_note(lang).unwrap());
            assert!(note.is_some() && note < html.find("<section id=\"map\">"));
        }
    }

    #[test]
    fn a_tool_that_asks_for_a_second_scan_is_told_which_one_runs_and_since_when() {
        let mut scan = crate::scan::ScanRun::new("http://127.0.0.1:8099/shop?key=1", 1, "full");
        scan.started_ms = 1_798_000_000_000;
        assert_eq!(
            already_runs(Some(&scan)),
            "a Red Team scan of localhost:8099 is already running since 2026-12-23 04:26 UTC. It goes on as it was started. Stop it or wait for its end"
        );
        let api = crate::scan::ScanRun::api_scan("https://www.shop.test/", None);
        assert!(already_runs(Some(&api)).starts_with("an API Scan of shop.test is"));
    }

    #[test]
    fn only_a_scan_tab_starts_with_the_start_tabs_session_storage() {
        assert_eq!(session_source(true, Some(TabId(3))), Some(TabId(3)));
        // A tab a tool, a menu or the owner opens while the scan runs.
        assert_eq!(session_source(false, Some(TabId(3))), None);
        // A Red Team scan has no start tab.
        assert_eq!(session_source(true, None), None);
    }

    #[test]
    fn a_public_worker_command_acts_only_on_a_scan_tab() {
        use bridge::Reach;
        // The owner's tabs 0 and 2 and the scan's tabs 1 and 3; the owner looks at 0.
        let tabs = [TabId(10), TabId(11), TabId(12), TabId(13)];
        let scan = [TabId(11), TabId(13)];
        let refused = |reach| public_refusal(reach, &tabs, 0, &scan);
        assert_eq!(refused(Reach::Index(Some(1))), None);
        assert_eq!(refused(Reach::Free), None);
        for reach in [
            Reach::Index(None),
            Reach::Index(Some(2)),
            Reach::Index(Some(9)),
            Reach::Active,
            Reach::Switch,
        ] {
            let error = refused(reach).unwrap_or_default();
            assert!(error.contains("now t11, t13"), "{reach:?}: {error}");
        }
        // The owner closed tab 0: the scan's tab 11 is at index 0 now, and index 1 is
        // the owner's tab 12.
        let moved = [TabId(11), TabId(12), TabId(13)];
        assert!(public_refusal(Reach::Index(Some(1)), &moved, 0, &scan).is_some());
        assert_eq!(
            public_refusal(Reach::Index(Some(0)), &moved, 1, &scan),
            None
        );
    }

    /// A worker can name a tab by its index. When the owner closes a tab before the
    /// scan's, that index is past the end, which the app would take for the owner's active
    /// tab: on a loopback or lab host too it is refused.
    #[test]
    fn a_loopback_exploration_refuses_an_index_past_the_last_tab() {
        use bridge::Reach;
        let mut scan = crate::scan::ScanRun::api_scan("http://127.0.0.1:8205/", 5);
        scan.set_explore(true, false);
        assert!(scan.explores() && !scan.holds_fence());
        assert!(keeps_to_scan_tabs(&scan));
        // The owner's tab 10 is shown. The scan's tab 11 was at index 2 and is at 1.
        let (tabs, own) = ([TabId(10), TabId(11)], [TabId(11)]);
        let error = public_refusal(Reach::Index(Some(2)), &tabs, 0, &own).unwrap_or_default();
        assert!(error.contains("now t11"), "{error}");
        assert!(!error.contains("public"), "{error}");
        // A caller that is no worker is not sent to a scan tab.
        assert!(error.contains("waits for the scan to end"), "{error}");
        // The worker in its own tab goes on exploring.
        assert_eq!(public_refusal(Reach::Index(Some(1)), &tabs, 0, &own), None);
        assert_eq!(public_refusal(Reach::Free, &tabs, 0, &own), None);
        // A scan with no workers holds nobody.
        let sweep = crate::scan::ScanRun::api_scan("http://127.0.0.1:8205/", 5);
        assert!(!keeps_to_scan_tabs(&sweep));
    }

    #[test]
    fn page_commands_keep_to_scan_tabs_for_the_grace_after_a_public_exploration() {
        let released = std::time::Instant::now();
        let grace = Some(released + PUBLIC_GRACE);
        assert!(public_guard(true, None, released));
        assert!(public_guard(false, grace, released));
        assert!(public_guard(
            false,
            grace,
            released + PUBLIC_GRACE - Duration::from_millis(1)
        ));
        assert!(!public_guard(false, grace, released + PUBLIC_GRACE));
        assert!(!public_guard(false, None, released));
    }

    #[test]
    fn a_yes_never_outlives_its_question() {
        let target = "https://shop.example.com/";
        let mut asked = Some(target.to_owned());
        assert_eq!(
            answered(&mut asked, true, "https://other.example.com/"),
            None
        );
        assert_eq!(answered(&mut asked, true, target), None);
        let mut asked = Some(target.to_owned());
        assert_eq!(answered(&mut asked, true, target), Some(true));
        assert_eq!(answered(&mut asked, true, target), None);
        // An agent's launch and the Start of a scan nobody asked about never explore a
        // public target.
        assert!(!crate::scan::may_explore(target, false));
    }

    #[test]
    fn an_api_scan_of_a_public_target_asks_first() {
        assert!(asks_first(
            ScanPurpose::ApiScan,
            true,
            "https://shop.example.com/"
        ));
    }

    #[test]
    fn an_api_scan_of_a_lab_host_off_loopback_asks_first() {
        let _lab = crate::scan::lab_hosts_for_test(&[crate::scan::LAB_OFF_LOOPBACK]);
        assert!(asks_first(
            ScanPurpose::ApiScan,
            true,
            crate::scan::LAB_OFF_LOOPBACK
        ));
    }

    #[test]
    fn an_api_scan_of_a_loopback_lab_host_explores_without_asking() {
        let target = "http://127.0.0.1:8099/";
        let _lab = crate::scan::lab_hosts_for_test(&[target]);
        assert!(
            !asks_first(ScanPurpose::ApiScan, true, target)
                && crate::scan::may_explore(target, false)
        );
    }

    #[test]
    fn an_api_scan_of_a_loopback_or_private_target_starts_without_asking() {
        assert!(
            !asks_first(ScanPurpose::ApiScan, true, "http://127.0.0.1:8099/")
                && !asks_first(ScanPurpose::ApiScan, true, "http://192.168.0.10/")
        );
    }

    #[test]
    fn a_red_team_scan_or_an_api_scan_without_explore_does_not_ask() {
        assert!(
            !asks_first(ScanPurpose::RedTeam, true, "https://shop.example.com/")
                && !asks_first(ScanPurpose::ApiScan, false, "https://shop.example.com/")
        );
    }

    #[test]
    fn a_scan_of_an_own_site_asks_first_for_both_purposes() {
        let _own = crate::scan::own_hosts_for_test(&["notes.own-site.test"]);
        let target = "https://notes.own-site.test/";
        assert!(asks_first(ScanPurpose::ApiScan, true, target));
        assert!(crate::scan::asks_for_checks("redteam", target));
        // Its question shows for both kinds of scan, a foreign site's for an API scan only.
        let mut asked = ScanTarget {
            source: TargetSource::Page,
            page: None,
            pending_page: None,
            ask: Some(target.to_owned()),
        };
        for purpose in [ScanPurpose::RedTeam, ScanPurpose::ApiScan] {
            assert_eq!(asked.visible_ask(purpose), Some(target));
        }
        asked.ask = Some("https://shop.example.com/".to_owned());
        assert_eq!(asked.visible_ask(ScanPurpose::RedTeam), None);
    }

    #[test]
    fn a_scan_tab_is_loaded_wherever_it_is_now() {
        let given = [(7, TabId(7))].into();
        for tabs in [&[TabId(5), TabId(7)][..], &[TabId(7), TabId(8)]] {
            assert_eq!(slot_tab(tabs, &given, 7), Some(TabId(7)));
        }
    }

    #[test]
    fn a_scan_tab_that_closed_is_not_loaded() {
        let given = [(7, TabId(7))].into();
        assert_eq!(slot_tab(&[TabId(5)], &given, 7), None);
    }

    #[test]
    fn a_scan_that_asks_for_a_closed_tab_is_told_and_waits_no_more() {
        let given = [(7, TabId(7)), (8, TabId(8))].into();
        let page = "http://127.0.0.1:8205/orders";
        // One tab was to load a page and the other to give its links. The owner closed both.
        let mut scan = crate::scan::waiting_for_tabs_for_test(7, page, 8);
        assert_eq!(
            asked_tab(&[TabId(5)], &given, &mut scan, 7, Some(page)),
            None
        );
        assert!(scan.waits_for_a_tab(), "tab 8 is still to answer");
        assert_eq!(asked_tab(&[TabId(5)], &given, &mut scan, 8, None), None);
        assert!(!scan.waits_for_a_tab());

        // A tab that is open answers later.
        let mut scan = crate::scan::waiting_for_tabs_for_test(7, page, 8);
        let open = [TabId(7), TabId(8)];
        assert_eq!(
            asked_tab(&open, &given, &mut scan, 7, Some(page)),
            Some(TabId(7))
        );
        assert_eq!(asked_tab(&open, &given, &mut scan, 8, None), Some(TabId(8)));
        assert!(scan.waits_for_a_tab());
    }

    #[test]
    fn the_links_of_the_target_are_read_at_once_and_those_of_a_later_page_after_a_moment() {
        let page = "http://127.0.0.1:8205/orders";
        let later = crate::scan::waiting_for_tabs_for_test(7, page, 8);
        let mut start = crate::scan::ScanRun::api_scan("http://127.0.0.1:8205/", 5);
        start.pump(&mut |_| Err("no session in a test".to_owned()), &[]);
        assert_eq!(
            [start.links_wait(7), later.links_wait(8)],
            [Duration::ZERO, Duration::from_millis(2500)]
        );
    }

    #[test]
    fn a_tab_that_is_not_the_scans_is_not_loaded() {
        // The owner's tab 1 is at the place the scan's tab 7 had.
        let given = [(7, TabId(7))].into();
        let tabs = [TabId(7), TabId(1)];
        assert_eq!(
            [0, 1].map(|slot| slot_tab(&tabs, &given, slot)),
            [None, None]
        );
    }

    #[test]
    fn a_tab_closed_before_its_load_is_handled_answers_that_it_is_gone() {
        assert_eq!(
            tab_position(&[TabId(5), TabId(8)], TabId(7)),
            Err(bridge::TAB_GONE.to_owned())
        );
    }

    #[test]
    fn a_scan_tab_that_moved_is_still_found_by_its_id() {
        assert_eq!(tab_position(&[TabId(7), TabId(8)], TabId(7)), Ok(0));
    }

    #[test]
    fn a_scan_tab_that_moved_or_closed_while_it_loaded() {
        // The scan's tab 7 at index 1 loaded and then index 0 closed: the owner's
        // tab 8 now sits at index 1.
        let given = [(7, TabId(7))].into();
        assert_eq!(
            [&[TabId(7), TabId(8)][..], &[TabId(5), TabId(8)]].map(|tabs| load_outcome(
                tabs,
                &given,
                7,
                TabId(7),
                &Ok(())
            )),
            [Loaded::Opened, Loaded::Lost]
        );
    }

    #[test]
    fn a_load_answered_for_a_closed_tab_retires_the_slot() {
        let given = [(7, TabId(7))].into();
        let gone = Err(bridge::TAB_GONE.to_owned());
        assert_eq!(
            load_outcome(&[TabId(5), TabId(7)], &given, 7, TabId(7), &gone),
            Loaded::Lost
        );
    }

    #[test]
    fn an_opened_tab_that_moved_before_its_answer_is_found_by_its_id() {
        // The app opened tab 7 at index 1, then index 0 closed: the owner's tab 8
        // now sits after it.
        assert_eq!(
            opened_tab(&[TabId(7), TabId(8)], Ok((1, TabId(7)))),
            Ok((0, TabId(7)))
        );
    }

    #[test]
    fn an_opened_tab_that_closed_before_its_answer_enrols_nothing() {
        // The owner's tab 8 slid into index 1 where tab 7 was opened.
        assert_eq!(
            opened_tab(&[TabId(5), TabId(8)], Ok((1, TabId(7)))),
            Err(bridge::TAB_GONE.to_owned())
        );
    }

    #[test]
    fn a_refused_open_stays_refused() {
        let refused = Err("invalid URL: empty host".to_owned());
        assert_eq!(opened_tab(&[TabId(5)], refused.clone()), refused);
    }

    #[test]
    fn a_bad_url_keeps_the_scan_tab() {
        let given = [(7, TabId(7))].into();
        let bad = Err("invalid URL: relative URL without a base".to_owned());
        assert_eq!(
            [Ok(()), bad].map(|loaded| load_outcome(
                &[TabId(5), TabId(7)],
                &given,
                7,
                TabId(7),
                &loaded
            )),
            [Loaded::Opened, Loaded::Failed]
        );
    }
}

#[cfg(test)]
mod hold_tests {
    use super::*;
    use crate::scan::{EXPLORE_TOOLS, EXPLORE_TOOLS_PUBLIC, ScanRun};
    use rever_scope::fence::{OwnSiteScan, is_fence_active, is_strict_fence_active};

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        crate::intercept::fence_serial()
    }

    #[test]
    fn a_public_exploration_scopes_the_target_site_alone_until_it_ends() {
        let _serial = serial();
        rever_scope::scope::set_scope(&["before.example"]);
        let (allow, mut slot) = (ToolAllow::new(None), None);
        ScanHold::take(&mut slot, &mut public_yes(), &allow);
        let during = rever_scope::scope::get_scope().domains;
        slot.take().unwrap().release(&allow);
        let after = rever_scope::scope::get_scope().domains;
        rever_scope::scope::clear_scope();
        assert_eq!(
            (during, after),
            (
                vec!["example.test".to_owned()],
                vec!["before.example".to_owned()]
            )
        );
    }

    #[test]
    fn a_red_team_scan_scopes_its_target_alone_until_it_ends() {
        let _serial = serial();
        rever_scope::scope::set_scope(&["before.example"]);
        let (allow, mut slot) = (ToolAllow::new(None), None);
        // What an earlier scan still holds is given back first.
        ScanHold::take(&mut slot, &mut public_yes(), &allow);
        let mut scan = ScanRun::new("http://127.0.0.1:8099/shop", 5, "full");
        ScanHold::take(&mut slot, &mut scan, &allow);
        let during = rever_scope::scope::get_scope().domains;
        let held = (
            is_fence_active(),
            is_strict_fence_active(),
            *lock_allow(&allow),
        );
        let hold = slot.take().unwrap();
        // The hosts that the target's pages call come in while it runs.
        let grows = !hold.exact_scope;
        // Its rule for the hosts the user proved holds its tools too, also off such a host.
        let own_site = || {
            use rever_scope::fence::{judges_tools, own_site_scan};
            (own_site_scan(), judges_tools())
        };
        let own_during = own_site();
        hold.release(&allow);
        let own_after = own_site();
        let after = rever_scope::scope::get_scope().domains;
        rever_scope::scope::clear_scope();
        assert_eq!(during, ["localhost:8099"]);
        assert_eq!((held, grows), ((false, false, None), true));
        assert_eq!(own_during, (Some(OwnSiteScan::Held), true));
        assert_eq!(own_after, (None, false));
        assert_eq!(after, ["before.example"]);
    }

    /// What the scope tools ask for may not pass it, in every kind of scan.
    #[test]
    fn the_scope_of_every_scan_is_the_limit_of_its_calls() {
        use rever_scope::scope::{
            clear_scope, get_scope, outside_scan_limit, scan_limit, set_scope, widen_scan_scope,
        };
        let _serial = serial();
        let red_team = || ScanRun::new("http://127.0.0.1:8099/shop", 5, "full");
        let explores = || {
            let mut scan = ScanRun::api_scan("http://127.0.0.1:8099/", 5);
            scan.set_explore(true, false);
            scan
        };
        let lab = vec!["before.example".to_owned(), "localhost:8099".to_owned()];
        for (mut scan, limit) in [
            (red_team(), lab[1..].to_vec()),
            (explores(), lab.clone()),
            (public_yes(), vec!["example.test".to_owned()]),
        ] {
            set_scope(&["before.example"]);
            let (allow, mut slot) = (ToolAllow::new(None), None);
            ScanHold::take(&mut slot, &mut scan, &allow);
            let held = (scan_limit(), get_scope().domains);
            let refused = outside_scan_limit("http://127.0.0.1:8098/");
            // The app saw the pages call it.
            widen_scan_scope(&["127.0.0.1:8098"]);
            let added = !outside_scan_limit("http://127.0.0.1:8098/");
            slot.take().unwrap().release(&allow);
            let after = (scan_limit(), get_scope().domains);
            clear_scope();
            assert_eq!(held, (Some(limit.clone()), limit));
            assert!(refused && added);
            assert_eq!(after, (None, vec!["before.example".to_owned()]));
        }
    }

    /// The scope editor shows the stored rules. The target of a scan is in none, and a host
    /// that the app saw its pages call is not either.
    #[test]
    fn a_saved_scope_editor_never_takes_the_target_from_a_scan() {
        use rever_scope::scope::{clear_scope, get_scope, scan_limit};
        use rever_scope::scope_rules::{ScopeRules, clear_rules, get_rules};
        let _serial = serial();
        let list =
            |hosts: &[&str]| -> Vec<String> { hosts.iter().map(|h| h.to_string()).collect() };
        let rules = |include: &[&str], exclude: &[&str]| ScopeRules {
            include: list(include),
            exclude: list(exclude),
        };
        let red_team = || ScanRun::new("http://127.0.0.1:8099/shop", 5, "full");
        // The scan, the stored list, the saved one, the limit of the scan and the scope of
        // the owner after it.
        for (mut scan, stored, saved, during, after) in [
            // Only an exclude rule is new.
            (
                red_team(),
                &["a.test"][..],
                &["a.test"][..],
                &["localhost:8099", "localhost:8098"][..],
                &["a.test"][..],
            ),
            (
                red_team(),
                &[],
                &[],
                &["localhost:8099", "localhost:8098"],
                &[],
            ),
            (public_yes(), &[], &[], &["example.test"], &[]),
            // The include list is another one.
            (
                red_team(),
                &["a.test"],
                &["b.test"],
                &["b.test", "localhost:8099", "localhost:8098"],
                &["b.test"],
            ),
            (
                public_yes(),
                &[],
                &["b.test"],
                &["b.test", "example.test"],
                &["b.test"],
            ),
            // Emptied, it does not open every host to the scan.
            (
                red_team(),
                &["a.test"],
                &[],
                &["localhost:8099", "localhost:8098"],
                &[],
            ),
        ] {
            Browser::apply_scope(rules(stored, &[]));
            let (allow, mut slot) = (ToolAllow::new(None), None);
            ScanHold::take(&mut slot, &mut scan, &allow);
            let mut hold = slot.take().unwrap();
            hold.add_hosts(vec!["localhost:8098".to_owned()]);
            hold.owner_saved(rules(saved, &["a.test/logout"]));
            let held = (scan_limit(), get_scope().domains);
            hold.release(&allow);
            let left = (scan_limit(), get_scope().domains, get_rules());
            clear_scope();
            clear_rules();
            assert_eq!(
                held,
                (Some(list(during)), list(during)),
                "{stored:?} {saved:?}"
            );
            let kept = rules(saved, &["a.test/logout"]);
            assert_eq!(left, (None, list(after), kept), "{stored:?} {saved:?}");
        }
    }

    /// The rules of the Scope editor hold for a scan too. Only one of a site they say nothing
    /// about starts past an include rule: the user typed its address.
    #[test]
    fn a_scan_starts_where_the_rules_of_the_user_leave_its_first_page_open() {
        use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};
        let _serial = serial();
        let list = |rules: &[&str]| rules.iter().map(|rule| rule.to_string()).collect();
        let (kept, unread) = (
            Some("scan.panel.outOfScope"),
            Some("scan.panel.scopeUnread"),
        );
        let mine = ["shop.test/a/*", "b.test"];
        let starts: [(&[&str], &[&str], &str); 5] = [
            (&mine, &[], "https://shop.test/a/"),
            (&mine, &[], "http://localhost:3000/"),
            (&mine, &[], "https://shop.test/"),
            (&mine, &["b.test/x*"], "https://b.test/x"),
            (&["!"], &[], "https://shop.test/a/"),
        ];
        let mut said = Vec::new();
        for (include, exclude, target) in starts {
            set_rules(ScopeRules {
                include: list(include),
                exclude: list(exclude),
            });
            said.push(ruled_out(target));
        }
        clear_rules();
        assert_eq!(said, [None, None, kept, kept, unread]);
        for key in ["scan.panel.outOfScope", "scan.panel.scopeUnread"] {
            assert_ne!(rever_ui_kit::i18n::Lang::Ko.t(key), key);
        }
    }

    /// What the scan opens by itself, and what its pages send.
    #[test]
    fn a_running_scan_keeps_out_of_what_the_user_excluded() {
        use rever_scope::fence::{FenceReason, Sender, rule_hold_reason};
        use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};
        let _serial = serial();
        // A page no other test of this process opens.
        set_rules(ScopeRules {
            include: Vec::new(),
            exclude: vec!["w4.example.test/pay*".to_owned()],
        });
        let (allow, mut slot) = (ToolAllow::new(None), None);
        let mut scan = ScanRun::api_scan("https://w4.example.test/", 5);
        ScanHold::take(&mut slot, &mut scan, &allow);
        let pages = r#"["https://w4.example.test/cart","https://w4.example.test/pay"]"#;
        let site = rever_scope::scope::port_key(scan.target()).unwrap();
        let opened = crate::scan::parse_links(pages, &site, 5, false);
        let sender = Sender {
            scan: true,
            page_request: true,
            websocket: false,
        };
        let held = ["cart", "pay"].map(|page| {
            let url = format!("https://w4.example.test/{page}");
            rule_hold_reason(None, None, &url, sender, true)
        });
        slot.take().unwrap().release(&allow);
        clear_rules();
        rever_scope::scope::clear_scope();
        assert_eq!(opened, ["https://w4.example.test/cart"]);
        assert_eq!(held, [None, Some(FenceReason::OutOfScope)]);
    }

    /// Which scan keeps its pages from an address that reads like a deletion by the rule of the
    /// scans that only watch: that of a public site, for as long as it runs.
    #[test]
    fn only_a_scan_that_watches_a_public_site_holds_deletions_in_its_tabs() {
        use rever_scope::fence::{FenceReason, Sender, watch_hold_reason};
        let _serial = serial();
        let sender = Sender {
            scan: true,
            page_request: true,
            websocket: false,
        };
        let holds = |mut scan: ScanRun| {
            let (allow, mut slot) = (ToolAllow::new(None), None);
            // Links of a public site stand on pages of the lab too.
            let held = || {
                let url = "https://watched.example.test/account/delete";
                watch_hold_reason(Some(58_301), url, [None; 2], sender)
            };
            ScanHold::take(&mut slot, &mut scan, &allow);
            let before = held();
            rever_scope::fence::add_scan_tab(58_301);
            let during = held();
            slot.take().unwrap().release(&allow);
            rever_scope::scope::clear_scope();
            (before, during, held())
        };
        let watching = |target: &str| ScanRun::api_scan(target, 5);
        let public = "https://watched.example.test/";
        let destructive = Some(FenceReason::DestructivePath);
        assert_eq!(holds(watching(public)), (None, destructive, None));
        for scan in [
            watching("http://127.0.0.1:8099/"),
            ScanRun::new(public, 5, "full"),
        ] {
            assert_eq!(holds(scan), (None, None, None));
        }
    }

    /// The scope closes again at the end of a scan, unless the user saved an empty one while
    /// it ran.
    #[test]
    fn a_scan_does_not_open_a_scope_that_could_not_be_read() {
        use rever_scope::scope::{clear_scope, scope_block_for_url};
        use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};
        let _serial = serial();
        for saves in [false, true] {
            set_rules(ScopeRules::from_saved("null").0);
            let (allow, mut slot) = (ToolAllow::new(None), None);
            // A site no other test of this process scans: these rules close all of it.
            let mut scan = ScanRun::new("http://127.0.0.1:8197/shop", 5, "full");
            ScanHold::take(&mut slot, &mut scan, &allow);
            let mut hold = slot.take().unwrap();
            if saves {
                hold.owner_saved(ScopeRules::default());
            }
            let own = scope_block_for_url(Some(scan.target()));
            let other = scope_block_for_url(Some("https://a.test/"));
            hold.release(&allow);
            let after = scope_block_for_url(Some("https://a.test/"));
            clear_scope();
            clear_rules();
            assert_eq!((own.is_some(), after.is_some()), (!saves, !saves));
            assert!(other.is_some());
        }
    }

    #[test]
    fn a_scan_reaches_its_target_and_no_other_port_of_it() {
        use rever_scope::scope::{clear_scope, scan_limit, scope_block_for_url};
        let _serial = serial();
        for (target, limit) in [
            ("http://localhost/shop", "localhost:80"),
            ("https://127.0.0.1/", "localhost:443"),
            // As typed, without a scheme.
            ("localhost", "localhost:80"),
            ("http://localhost.:3000/", "localhost:3000"),
            ("http://my_app.local:3000/", "my_app.local"),
            ("https://example.com./", "example.com"),
        ] {
            let (allow, mut slot) = (ToolAllow::new(None), None);
            let mut scan = ScanRun::new(target, 5, "full");
            ScanHold::take(&mut slot, &mut scan, &allow);
            let held = scan_limit();
            let own = scope_block_for_url(Some(scan.target()));
            let other = scope_block_for_url(Some("http://localhost:5432/"));
            slot.take().unwrap().release(&allow);
            clear_scope();
            assert_eq!(held, Some(vec![limit.to_owned()]));
            assert_eq!(own, None);
            assert!(other.is_some(), "{target}");
        }
    }

    #[test]
    fn a_scan_that_only_watches_a_local_target_leaves_the_scope_alone() {
        use rever_scope::scope::{clear_scope, get_scope, scan_limit, set_scope};
        use rever_scope::scope_rules::{ScopeRules, clear_rules};
        let _serial = serial();
        for owner in [&[][..], &["before.example".to_owned()][..]] {
            set_scope(owner);
            let (allow, mut slot) = (ToolAllow::new(None), None);
            let mut scan = ScanRun::api_scan("http://127.0.0.1:8099/", 5);
            ScanHold::take(&mut slot, &mut scan, &allow);
            let during = (scan_limit(), get_scope().domains);
            // The scope editor works as without a scan, and the end does not undo it.
            let mut hold = slot.take().unwrap();
            hold.owner_saved(ScopeRules {
                include: vec!["owner.example".to_owned()],
                exclude: Vec::new(),
            });
            hold.release(&allow);
            let after = (scan_limit(), get_scope().domains);
            clear_scope();
            clear_rules();
            assert_eq!(during, (None, owner.to_vec()));
            assert_eq!(after, (None, vec!["owner.example".to_owned()]));
        }
    }

    fn public_yes() -> ScanRun {
        let mut scan = ScanRun::api_scan("https://shop.example.test/", 5);
        scan.set_explore(true, true);
        scan
    }

    #[test]
    fn a_confirmed_public_scan_holds_both_fences_and_six_tools_before_its_first_pump() {
        let _serial = serial();
        let (allow, mut slot) = (ToolAllow::new(None), None);
        let mut scan = public_yes();
        ScanHold::take(&mut slot, &mut scan, &allow);
        let held = (
            is_fence_active(),
            is_strict_fence_active(),
            *lock_allow(&allow),
            scan.explores(),
        );
        slot.take().unwrap().release(&allow);
        assert_eq!(held, (true, true, Some(EXPLORE_TOOLS_PUBLIC), true));
    }

    #[test]
    fn a_released_hold_gives_back_both_fences_the_tools_and_the_scope() {
        let _serial = serial();
        rever_scope::scope::set_scope(&["before.example"]);
        let (allow, mut slot) = (ToolAllow::new(None), None);
        ScanHold::take(&mut slot, &mut public_yes(), &allow);
        slot.take().unwrap().release(&allow);
        let after = (
            is_fence_active(),
            is_strict_fence_active(),
            *lock_allow(&allow),
            rever_scope::scope::get_scope().domains,
        );
        rever_scope::scope::clear_scope();
        assert_eq!(
            after,
            (false, false, None, vec!["before.example".to_owned()])
        );
    }

    #[test]
    fn a_stale_hold_is_given_back_before_the_next_one() {
        let _serial = serial();
        let (allow, mut slot) = (ToolAllow::new(None), None);
        ScanHold::take(&mut slot, &mut public_yes(), &allow);
        ScanHold::take(&mut slot, &mut public_yes(), &allow);
        slot.take().unwrap().release(&allow);
        assert_eq!(
            (is_fence_active(), is_strict_fence_active()),
            (false, false)
        );
    }

    #[test]
    fn a_lab_exploration_holds_the_strict_fence_and_seven_tools_only() {
        let _serial = serial();
        let (allow, mut slot) = (ToolAllow::new(None), None);
        let mut scan = ScanRun::api_scan("http://127.0.0.1:8099/", 5);
        scan.set_explore(true, false);
        ScanHold::take(&mut slot, &mut scan, &allow);
        let held = (
            is_fence_active(),
            is_strict_fence_active(),
            *lock_allow(&allow),
        );
        slot.take().unwrap().release(&allow);
        assert_eq!(held, (false, true, Some(EXPLORE_TOOLS)));
    }

    #[test]
    fn a_public_scan_without_a_yes_holds_the_write_fence_and_does_not_explore() {
        let _serial = serial();
        let (allow, mut slot) = (ToolAllow::new(None), None);
        let mut scan = ScanRun::api_scan("https://shop.example.test/", 5);
        scan.set_explore(true, false);
        ScanHold::take(&mut slot, &mut scan, &allow);
        let held = (
            is_fence_active(),
            is_strict_fence_active(),
            *lock_allow(&allow),
            scan.explores(),
        );
        slot.take().unwrap().release(&allow);
        assert_eq!(held, (true, false, None, false));
    }

    const OWN: &str = "https://notes.own-site.test/";
    /// Another host the user proved.
    const OWN_API: &str = "https://api.own-site.test/";

    /// Whether the request hook holds a write to `url` of a scan's tab, or of the owner's.
    fn holds_write(url: &str, scan: bool) -> bool {
        use rever_scope::fence::{Sender, hold_reason, own_site_hold_reason, strict_hold_reason};
        let sender = Sender {
            scan,
            page_request: true,
            websocket: false,
        };
        hold_reason("POST", url)
            .or_else(|| strict_hold_reason(None, url, [None; 2], sender))
            .or_else(|| own_site_hold_reason("POST", url, None, sender))
            .is_some()
    }

    fn own_hosts() -> impl Sized {
        crate::scan::own_hosts_for_test(&["notes.own-site.test", "api.own-site.test"])
    }

    /// Whether a write of the scan is held while a scan of the own site runs that got
    /// `answer`, and one to the own site after it: a write to the own site, to its orders,
    /// to the other host of the user, to a foreign host and to loopback.
    fn writes_during(answer: Option<bool>) -> ([bool; 5], bool) {
        let held = |url: &str| holds_write(url, true);
        let (allow, mut slot) = (ToolAllow::new(None), None);
        let mut scan = ScanRun::api_scan(OWN, 5);
        scan.set_explore(true, crate::scan::explore_confirmed(OWN, answer));
        if answer == Some(true) {
            scan.allow_own_site();
        }
        ScanHold::take(&mut slot, &mut scan, &allow);
        let during = [
            OWN,
            "https://notes.own-site.test/api/orders",
            OWN_API,
            "https://pay.example.com/",
            "http://127.0.0.1:8099/",
        ]
        .map(held);
        assert!(
            !holds_write(OWN, false),
            "the owner saves in a tab of theirs"
        );
        slot.take().unwrap().release(&allow);
        rever_scope::scope::clear_scope();
        (during, held(OWN))
    }

    #[test]
    fn an_own_site_gets_writes_only_from_a_scan_with_a_yes() {
        let _serial = serial();
        let _own = own_hosts();
        let yes = ([false, true, true, true, false], false);
        let no = ([true, true, true, true, false], false);
        assert_eq!(writes_during(Some(true)), yes);
        assert_eq!(writes_during(Some(false)), no);
        // The lab mark an agent can set opens nothing.
        rever_scope::fence::set_lab_hosts(&[OWN]);
        assert_eq!(writes_during(Some(false)), no);
        // Nobody asked: the scan only watches, and the write fence is the plain one.
        assert_eq!(
            writes_during(None),
            ([true, true, true, false, false], false)
        );
    }

    #[test]
    fn a_scan_of_another_target_holds_its_writes_to_an_own_site() {
        let _serial = serial();
        let _own = own_hosts();
        rever_scope::scope::set_scope(&["before.example"]);
        for target in [
            "https://shop.example.test/",
            "http://127.0.0.1:8099/",
            // It neither explores nor holds a fence.
            "http://192.168.0.10/",
        ] {
            let (allow, mut slot) = (ToolAllow::new(None), None);
            let mut scan = ScanRun::api_scan(target, 5);
            scan.set_explore(true, true);
            ScanHold::take(&mut slot, &mut scan, &allow);
            let held = [holds_write(OWN, true), holds_write(OWN, false)];
            slot.take().unwrap().release(&allow);
            assert_eq!(held, [true, false], "{target}");
            assert!(!holds_write(OWN, true), "{target}");
        }
        let after = rever_scope::scope::get_scope().domains;
        rever_scope::scope::clear_scope();
        assert_eq!(after, ["before.example"]);
    }

    /// What a Red Team scan of `target` that starts with `answer` holds: whether a write of
    /// a page and one of a tool are held, to the own site, to its orders, to the other host
    /// of the user, to a foreign host and to loopback.
    fn red_team_writes(target: &str, answer: Option<bool>) -> ([bool; 5], [bool; 5]) {
        use rever_scope::own_send::{Outgoing, refusal};
        let (allow, mut slot) = (ToolAllow::new(None), None);
        let dir = crate::scan::Scratch::new("red-team-writes");
        let ctx = start_tests::context(&dir);
        // As Start begins it, with the setup page's name for the intensity.
        begin_red_team_scan(&mut slot, &allow, &ctx, target, Some(5), "redteam", answer);
        let urls = [
            OWN,
            "https://notes.own-site.test/api/orders",
            OWN_API,
            "https://pay.example.com/",
            "http://127.0.0.1:8099/",
        ];
        let tool = |url: &str| refusal(&Outgoing::new::<str>("POST", url, [], None)).is_some();
        let held = (urls.map(|url| holds_write(url, true)), urls.map(tool));
        assert!(
            !holds_write(OWN, false),
            "the owner saves in a tab of theirs"
        );
        // It has no fence and no tool list, as before.
        assert_eq!(
            (
                is_fence_active(),
                is_strict_fence_active(),
                *lock_allow(&allow)
            ),
            (false, false, None)
        );
        slot.take().unwrap().release(&allow);
        assert!(!tool(OWN) && !holds_write(OWN, true));
        held
    }

    #[test]
    fn a_red_team_scan_writes_to_an_own_site_by_the_same_list_with_pages_and_tools() {
        let _serial = serial();
        let _own = own_hosts();
        rever_scope::scope::set_scope(&["before.example"]);
        let yes = [false, true, true, false, false];
        let no = [true, true, true, false, false];
        assert_eq!(red_team_writes(OWN, Some(true)), (yes, yes));
        assert_eq!(red_team_writes(OWN, Some(false)), (no, no));
        // The lab mark an agent can set opens nothing.
        rever_scope::fence::set_lab_hosts(&[OWN]);
        assert_eq!(red_team_writes(OWN, None), (no, no));
        // Nor does a scan of another target.
        for target in ["https://shop.example.test/", "http://127.0.0.1:8099/"] {
            assert_eq!(red_team_writes(target, Some(true)), (no, no), "{target}");
        }
        let after = rever_scope::scope::get_scope().domains;
        rever_scope::scope::clear_scope();
        assert_eq!(after, ["before.example"]);
    }

    #[test]
    fn a_yes_leaves_the_workers_on_the_site_with_six_tools() {
        let _serial = serial();
        let _own = own_hosts();
        for answer in [true, false] {
            rever_scope::scope::set_scope(&["before.example"]);
            let (allow, mut slot) = (ToolAllow::new(None), None);
            let mut scan = ScanRun::api_scan(OWN, 5);
            scan.set_explore(true, true);
            if answer {
                scan.allow_own_site();
            }
            ScanHold::take(&mut slot, &mut scan, &allow);
            let hold = slot.take().unwrap();
            let during = (
                hold.exact_scope,
                rever_scope::scope::get_scope().domains,
                *lock_allow(&allow),
            );
            hold.release(&allow);
            rever_scope::scope::clear_scope();
            assert_eq!(
                during,
                (
                    true,
                    vec!["own-site.test".to_owned()],
                    Some(EXPLORE_TOOLS_PUBLIC)
                ),
                "{answer}"
            );
        }
    }

    #[test]
    fn an_exploration_is_not_in_place_without_its_fences() {
        let _serial = serial();
        let allow = ToolAllow::new(Some(EXPLORE_TOOLS_PUBLIC));
        assert!(!ScanHold::in_place(true, &allow));
    }
}

#[cfg(test)]
mod start_tests {
    use std::sync::Arc;

    use gpui::TestAppContext;
    use rever_core::traffic::RequestPatch;
    use rever_tools_api::tool::{BoxFuture, Browser, NoBrowser};
    use rever_tools_redteam::findings::{MachineFinding, list_findings, persist_machine_findings};
    use rever_ui_kit::text_input::TextInput;
    use rstest::rstest;
    use serde_json::{Value, json};

    use super::*;
    use crate::scan::{ScanRun, Scratch};

    pub(super) fn context(dir: &Scratch) -> ToolContext {
        ToolContext::new(Arc::default(), Arc::new(NoBrowser), dir.path().to_owned())
    }

    /// The scan that Start begins with `typed` in the target field.
    pub(super) fn started(ctx: &ToolContext, typed: &str) -> ScanRun {
        let target = TestAppContext::single().update(|cx| {
            let field = cx.new(|cx| TextInput::new("", cx));
            field.update(cx, |input, cx| input.set_text(typed, cx));
            typed_target(&field, cx)
        });
        let pages = crate::scan::redteam_default_pages(&target);
        red_team_scan(ctx, &target, pages, "redteam", None)
    }

    /// A machine check of the scan that runs fires at `url`.
    pub(super) fn fires(ctx: &ToolContext, check: &str, url: &str) {
        let path = url::Url::parse(url).unwrap().path().to_owned();
        let hit = MachineFinding {
            url: url.to_owned(),
            title: format!("Machine probe fired: {check} (GET {path})"),
            body: format!("Target: GET {url}"),
            category: "vuln".to_owned(),
            severity: "high".to_owned(),
            check: check.to_owned(),
            endpoint: Some(format!("GET {path}")),
            param: None,
            tags: vec!["machine-probe".to_owned(), check.to_owned()],
            confirmed: true,
            token_kind: None,
            request: None,
            disputed: None,
        };
        persist_machine_findings(ctx, vec![hit]);
    }

    #[rstest]
    #[case("localhost:3000", "24")]
    #[case("shop.example.test", "24")]
    fn the_scan_runs_with_the_page_number_of_the_setup_page(
        #[case] typed: &str,
        #[case] shown: &str,
    ) {
        let dir = Scratch::new(&format!("pages-{}", typed.replace(':', "-")));
        assert_eq!(crate::scan::redteam_pages_placeholder(typed), shown);
        let scan = started(&context(&dir), typed);
        let runs = scan.pages().map_or("all".to_owned(), |n| n.to_string());
        assert_eq!(runs, shown);
    }

    #[rstest]
    #[case("localhost:3000")]
    #[case("127.0.0.1:8099")]
    fn target_without_scheme_clears_old_findings(#[case] typed: &str) {
        let dir = Scratch::new(&format!("clears-{}", typed.replace(':', "-")));
        let ctx = context(&dir);
        fires(&ctx, "sqli", &format!("http://{typed}/search?q=1"));
        fires(&ctx, "sqli", "http://localhost:4000/search?q=1");
        started(&ctx, typed);
        let left: Vec<String> = list_findings(&ctx)
            .iter()
            .map(|f| f.text("origin").to_owned())
            .collect();
        assert_eq!(left, ["localhost:4000"]);
    }

    #[rstest]
    #[case("localhost:3000")]
    #[case("127.0.0.1:8099")]
    fn target_without_scheme_is_not_fenced(#[case] typed: &str) {
        let dir = Scratch::new(&format!("fence-{}", typed.replace(':', "-")));
        let scan = started(&context(&dir), typed);
        assert_eq!(
            (scan.fenced(), scan.target()),
            (false, format!("http://{typed}").as_str())
        );
    }

    /// The page in front, which sends what a tool fetches in it, and calls of its own meanwhile.
    struct Front {
        traffic: Arc<std::sync::Mutex<rever_core::traffic::TrafficStore>>,
        asked: std::sync::atomic::AtomicU64,
    }

    impl Front {
        /// The page signs in to its calls, and a tool does not.
        fn sends(&self, id: String, url: &str, tab: u64) {
            let own = id.starts_with("page");
            let token = ("Authorization".to_owned(), "Bearer test".to_owned());
            let patch = RequestPatch {
                request_id: id,
                status: Some(if own { 200 } else { 404 }),
                request_headers: own.then(|| [token].into()),
                method: Some("GET".to_owned()),
                url: Some(url.to_owned()),
                resource_type: Some("XHR".to_owned()),
                tab_id: Some(tab),
                ..RequestPatch::default()
            };
            self.traffic.lock().unwrap().upsert(patch, now_ms());
        }
    }

    impl Browser for Front {
        fn evaluate<'a>(&'a self, script: &'a str) -> BoxFuture<'a, Result<Value, String>> {
            let n = self.asked.fetch_add(1, Ordering::Relaxed);
            // The user goes to another tab after some addresses.
            let tab = 3 + u64::from(n > 2);
            let asked = script.split('"').nth(1).unwrap();
            self.sends(format!("tool-{n}"), asked, tab);
            let own = match n {
                0 => "api/orders",
                2 => "health",
                4 => "admin",
                _ if asked.ends_with("/status") => "status",
                _ => "",
            };
            if !own.is_empty() {
                self.sends(format!("page-{n}"), &format!("{SITE}{own}"), 3);
            }
            Box::pin(async { Ok(Value::Null) })
        }
    }

    const SITE: &str = "http://127.0.0.1:8099/";

    #[test]
    fn a_scan_knows_what_the_sessions_of_the_one_before_it_sent() {
        let _serial = crate::intercept::fence_serial();
        let dir = Scratch::new("sent-before");
        let ctx = context(&dir);
        let [first, second] = [(); 2].map(|()| started(&ctx, SITE).session_calls);
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn a_scan_leaves_out_what_a_search_before_it_sent_and_nothing_the_pages_sent() {
        let _serial = crate::intercept::fence_serial();
        let dir = Scratch::new("searched-before");
        let traffic: Arc<std::sync::Mutex<rever_core::traffic::TrafficStore>> = Arc::default();
        let front = Arc::new(Front {
            traffic: traffic.clone(),
            asked: Default::default(),
        });
        let ctx = ToolContext::new(traffic, front.clone(), dir.path().to_owned());
        let tool = tool_registry().find("path_probe").unwrap();
        let search = |args: Value| {
            let mut runtime = tokio::runtime::Builder::new_current_thread();
            let runtime = runtime.enable_time().build().unwrap();
            runtime.block_on(tool.call(&ctx, args));
        };
        front.sends("page-before".to_owned(), &format!("{SITE}healthz"), 3);
        // Words of the caller alone. The page asks for /health in the same moment.
        let words = ["old-desk", "health", "admin/", ".git/HEAD", "backup"];
        search(json!({ "baseUrl": SITE, "wordlist": words, "useDefault": false }));
        // The builtin list below a folder and at another host.
        search(json!({ "baseUrl": format!("{SITE}app/") }));
        search(json!({ "baseUrl": "http://127.0.0.1:8100" }));
        for path in ["status", "admin", "api/health/"] {
            front.sends(format!("page-after-{path}"), &format!("{SITE}{path}"), 4);
        }

        let scan = started(&ctx, SITE);
        let rows = ctx.traffic.lock().unwrap().live_snapshot();
        let of_tool = |row: &&Arc<rever_core::traffic::StoredRequest>| row.status == Some(404);
        let stay = rows
            .iter()
            .filter(|row| !scan.searched_before.contains(&row.request_id));
        let (guessed, own): (Vec<_>, Vec<_>) = stay.partition(of_tool);
        assert!(own.iter().all(|row| row.request_headers.is_some()));
        let mut own: Vec<&str> = own.iter().map(|row| row.url.as_str()).collect();
        own.sort_unstable();
        let calls = "admin admin api/health/ api/orders health healthz status status status";
        let calls = calls.split(' ').map(|path| format!("{SITE}{path}"));
        assert_eq!(own, calls.collect::<Vec<_>>());
        // The search asked for /health in the same moment, so that row stays too.
        let guessed: Vec<&str> = guessed.iter().map(|row| row.url.as_str()).collect();
        assert_eq!(guessed, [format!("{SITE}health")]);
        let left_out = scan.searched_before.len() as u64;
        assert_eq!(left_out + 1, front.asked.load(Ordering::Relaxed));
    }
}
