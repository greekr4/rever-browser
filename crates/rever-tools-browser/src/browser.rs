//! The tools that drive the tab:
//! navigate, snapshot, click, hover, type, scroll, drag, keys, evaluate, extract.
//!
//! Every tool is registered with its schema and checks. What the TypeScript did
//! through Electron or the Chrome DevTools Protocol with no `Browser`
//! counterpart reports itself as unsupported: addressing a tab by index, the tab
//! list, the clipboard, native dialogs, file inputs, the viewport mode, and
//! image results.

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rever_analysis::triggered_requests::{ActionWindows, MAX_TRIGGERED, format_triggered_requests};
use rever_core::traffic::StoredRequest;
use rever_scope::fence::{OwnSiteScan, own_site_scan};
use rever_scope::scope::scope_block_for_url;
pub use rever_snapshot::snapshot::{OUTDATED, TICKS};
use rever_snapshot::snapshot::{
    PageError, RefEntry, SnapshotOptions, SnapshotResult, SnapshotStats, selector_secret,
};
use rever_tools_api::caller::{self, AgentId, is_external};
use rever_tools_api::handoff::ControlState;
use rever_tools_api::tool::{
    BoxFuture, Browser, LoadState, OUTSIDE_URL_REFUSAL, TabInfo, TabOwner, TabRef, Tool,
    ToolContext, ToolDef, ToolRegistry, one_line, outside_may_load,
};
use rever_tools_api::utils::{Content, ResultStore, ToolResult, err, ok_image};
use serde_json::{Value, json};

use crate::cdp_eval::{eval_in_page, everywhere, visualize};
use crate::enter_key::{By, enter_refusal};
use crate::explore_ledger::{ActionClaim, Called, Outcome, refusal};
use crate::explore_share::{ExploreShare, Held};
use crate::gestures::{
    Settle, click_ref, click_ref_in, click_ref_with, click_selector, described, drag_ref,
    draw_on_ref, entry, hold_ref, hover_ref, hover_selector, navigate_history_in, press_ref_in,
    ref_element, refuse_secret_focus, scroll_in, snapshotter, snapshotter_for, type_ref,
    type_ref_in, type_selector, upload_to_ref, wait_for_settle_in,
};
use crate::human_input::{HumanInput, Mouse, Point, TabKey, is_named_key, named_keys};
use crate::markdown;
use crate::no_way_back::LEFT_ALONE;
use crate::page_wait::{Before, Expect, Missing, Watch, page_state};
use crate::short_answer::{self, Look};
use crate::ui_crawl::was_blocked;
use crate::{
    Args, Tab, drive_target, js_number, js_round, js_space, lock, now_ms, pretty, schema,
    tab_ref_schema, tab_target, utf16_len, utf16_prefix,
};

/// `secretKind` of rever-snapshot's page script, for page code that runs outside
/// it: 'password', 'otp', 'card' or ''. Keep the two in step.
pub(crate) const SECRET_KIND_JS: &str = "(el) => {
    if (!el || el.nodeType !== 1) return '';
    const type = el.tagName.toUpperCase() === 'INPUT' ? String(el.type || 'text').toLowerCase() : '';
    const auto = String(el.getAttribute('autocomplete') || '').toLowerCase().split(/\\s+/);
    if (type === 'password' || auto.includes('current-password') || auto.includes('new-password')) return 'password';
    if (auto.includes('one-time-code')) return 'otp';
    if (auto.some((token) => token.startsWith('cc-'))) return 'card';
    return '';
  }";

pub fn register(registry: &mut ToolRegistry) {
    registry.register(BrowserNavigate);
    registry.register(BrowserSnapshot);
    registry.register(BrowserClick);
    registry.register(BrowserHover);
    registry.register(BrowserType);
    registry.register(BrowserScrollElement);
    registry.register(BrowserDraw);
    registry.register(BrowserPaste);
    registry.register(BrowserTabs);
    registry.register(BrowserHandleDialog);
    registry.register(BrowserFileUpload);
    registry.register(BrowserHistory);
    registry.register(BrowserClickModified);
    registry.register(BrowserDrag);
    registry.register(BrowserPressKey);
    registry.register(BrowserSelectOption);
    registry.register(BrowserClickSelector);
    registry.register(BrowserHoverSelector);
    registry.register(BrowserTypeSelector);
    registry.register(BrowserScroll);
    registry.register(SetViewport);
    registry.register(BrowserEvaluate);
    registry.register(DomExtract);
    registry.register(BrowserScreenshot);
}

// One-line preview of an eval result / error for the in-page code HUD.
fn preview(text: &str) -> String {
    let mut flat = String::new();
    let mut in_space = false;
    for ch in text.chars() {
        if js_space(ch) {
            in_space = true;
            continue;
        }
        if in_space && !flat.is_empty() {
            flat.push(' ');
        }
        in_space = false;
        flat.push(ch);
    }
    if utf16_len(&flat) > 120 {
        format!("{}…", utf16_prefix(&flat, 120))
    } else {
        flat
    }
}

// A tab that is only selected gets the requests of this window before the call.
// shortcut: correlates by a time window, not true causal linkage. Recurring
// background endpoints are filtered out; a one-off unrelated request in the
// same window still shows. Upgrade to initiator-stack correlation if that bites.
const ACTION_WINDOW_MS: u64 = 500;

/// Wait for what the action set off, then take a fresh snapshot. Used by
/// click/type/navigate to bundle the post-action page state into the same
/// tool response — saves the agent a separate browser_snapshot round-trip
/// and makes the previous snapshot's refs explicitly stale.
///
/// The snapshot is never of the page an action left: when the next one does not come
/// in time, the result says so and has none.
pub(crate) async fn snapshot_after(
    ctx: &ToolContext,
    before: &Before,
    expect: Expect,
    action_result: &str,
) -> Result<String, String> {
    snapshot_after_in(ctx, None, before, expect, action_result).await
}

/// A URL as the caller may see it: whole inside the app, with credential values
/// masked for a caller outside it.
pub(crate) fn url_for_caller(url: &str) -> std::borrow::Cow<'_, str> {
    if is_external() {
        rever_core::secret_scan::mask_url_secrets(url)
    } else {
        std::borrow::Cow::Borrowed(url)
    }
}

/// The triggered request lines (`#id METHOD STATUS URL`) with each URL as the
/// caller may see it.
fn triggered_for_caller(block: String) -> String {
    if !is_external() {
        return block;
    }
    block
        .split('\n')
        .map(|line| match line.rsplit_once(' ') {
            Some((head, url)) if line.starts_with('#') => format!("{head} {}", url_for_caller(url)),
            _ => line.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// [`snapshot_after`] for the tab named, or for the active tab without one.
pub(crate) async fn snapshot_after_in(
    ctx: &ToolContext,
    tab: Option<&Tab>,
    before: &Before,
    expect: Expect,
    action_result: &str,
) -> Result<String, String> {
    let after = Some((before, expect));
    Ok(snapshot_reporting(ctx, tab, action_result, after).await?.0)
}

/// Whether the running caller gets refs that are judged when it uses them
/// ([`SnapshotOptions::kept`]). An outside agent and the agent of the app's chat do
/// ([`caller::keeps_refs`]), with a tab and without one. The app itself does not: the steps of a
/// macro count the refs of each page from r1.
/// shortcut: the sessions of a scan do not either. In its tabs a ref is refused when it is used
/// and does not say any more what it said ([`SnapshotOptions::steady`]). The sessions of a Red
/// Team scan have r1 again in each snapshot, and nothing judges those.
fn keeps_refs(worker: bool) -> bool {
    !worker && caller::keeps_refs()
}

/// Why there is no snapshot of a page that did not come. An action that went on to a slow
/// page was done: a macro then goes on to its next step, which may wait for that page.
fn no_page(action_result: &str, missing: Missing) -> Result<String, String> {
    match missing {
        Missing::NotStarted => Err(format!(
            "{action_result}, but the page did not start to load. Try again, or open the address in a new tab with browser_tabs."
        )),
        // The action reads "went back" or "went forward".
        Missing::NoEntry => Err(format!(
            "There is nothing to {} to.",
            action_result.replace("went", "go")
        )),
        Missing::NotAnswered => Ok(format!(
            "{action_result}\n\nThe action was done, so do not repeat it. The new page did not answer yet, so there is no snapshot. Call browser_wait_for with loadState \"load\", then browser_snapshot."
        )),
    }
}

/// [`snapshot_after_in`], and the method and URL of each request the action set off.
/// Without `after` nothing loads and there is nothing to wait for.
async fn snapshot_reporting(
    ctx: &ToolContext,
    tab: Option<&Tab>,
    action_result: &str,
    after: Option<(&Before, Expect)>,
) -> Result<(String, Vec<Called>), String> {
    let since = after.map_or_else(
        || now_ms().saturating_sub(ACTION_WINDOW_MS),
        |(before, _)| before.at_ms,
    );
    // A scan reads the requests of a page more than the page: its workers keep the wait
    // for a quiet network.
    let worker = tab.is_some_and(|tab| ctx.state::<ExploreShare>().is_worker(tab.number));
    let mut watch = match after {
        Some((before, expect)) if !worker => Watch::start(ctx, tab, before, expect).await,
        _ => None,
    };
    // The store is shared by every tab. A named tab's webview id narrows the wait
    // and the requests to it. The active tab's handle does not say which tab it is.
    let tab_id = match (tab, &watch) {
        (Some(_), Some(watch)) => Some(watch.page),
        (Some(tab), None) => webview_id(ctx, tab.key).await,
        (None, _) => None,
    };
    if let (None, Some((_, expect))) = (&watch, after) {
        let mut settle = Settle::default();
        if worker {
            // What an earlier press left open, or a request that was broken off, is not waited for.
            settle.lookback_ms = now_ms().saturating_sub(since);
        }
        if matches!(expect, Expect::React(wait) if wait >= SEARCHED) {
            settle.min_wait_ms = 1_000;
        } else if tab.is_some_and(|tab| ctx.state::<ExploreShare>().is_pressed(tab.number)) {
            // It presses one control after the other, and a late call is heard as well.
            settle.idle_ms = 300;
        }
        if matches!(expect, Expect::Move) {
            // The answer is a restored page or a whole load.
            (settle.min_wait_ms, settle.timeout_ms) = (800, 3000);
        }
        wait_for_settle_in(ctx, settle, tab_id).await;
    }
    let browser = tab.map_or(&ctx.browser, |tab| &tab.browser);
    let snapshotter = snapshotter_for(ctx, tab.map(|tab| tab.number));
    // A page may go on to another one while it is read: a redirect by script, or a
    // navigation that started late. Read again then.
    // shortcut: three pages in a row at most, a page that never stays is read as it is.
    let mut looks = 0;
    let mut running = (0, 0);
    let reader = short_answer::reader(tab).filter(|_| !worker);
    let (at, snap) = loop {
        looks += 1;
        if let Some(watch) = &mut watch {
            let mut arrived = watch.arrived().await;
            if let (Ok(()), None, 1, Some((before, _))) = (arrived, tab, looks, after)
                && watch.popup(before).await
            {
                arrived = watch.arrived().await;
            }
            if let Err(missing) = arrived {
                return no_page(action_result, missing).map(|text| (text, Vec::new()));
            }
        }
        let options = SnapshotOptions {
            unrolled: worker
                && tab.is_some_and(|tab| ctx.state::<ExploreShare>().looks_below(tab.number)),
            steady: worker,
            kept: keeps_refs(worker),
            ..SnapshotOptions::default()
        };
        // Before the page is read: what ends in between may be missing in the snapshot.
        if let (Some(_), Some(watch)) = (&reader, &watch) {
            running = watch.running();
        }
        let at = Instant::now();
        let snap = snapshotter.take_snapshot(browser.as_ref(), options).await;
        if looks == 3 || !watch.as_ref().is_some_and(Watch::went_on) {
            break (at, snap);
        }
    };
    let note = if watch.as_ref().is_some_and(Watch::led_nowhere) {
        "\n[the address opened no page: it may be a download or an empty answer. This is the page before it.]"
    } else {
        ""
    };
    let marked = match &snap {
        Ok(snap) => marked_tree(ctx, tab, snap).await,
        Err(_) => None,
    };
    let part = match (&snap, tab, &reader) {
        (Ok(snap), Some(tab), Some(agent)) => {
            let tree = marked.as_ref().unwrap_or(&snap.tree);
            let look = look(agent, at, snap, tree);
            short_answer::part(ctx, tab, look, tab.whole).await
        }
        _ => None,
    };
    let (calls, parts) = running;
    // A new page has scripts from the cache, which look as if they still ran. They count
    // where the action seems to have done nothing.
    let nothing = part.as_deref() == Some(short_answer::NOTHING);
    let running = running_note(if nothing { calls + parts } else { calls });
    let outcome = snap.map(|snap| {
        let (triggered, called) = {
            let traffic = lock(&ctx.traffic);
            let windows = ctx.state::<Mutex<ActionWindows>>();
            let mut windows = lock(&windows);
            let mut triggered =
                windows.collect_triggered_requests(&traffic, since, tab_id, now_ms());
            // Another tab's requests come in when no tab is named: a caller outside
            // the app does not see those of a tab the user holds.
            if is_external() {
                triggered.shown.retain(|request| !request.user_held);
            }
            let called = triggered
                .shown
                .iter()
                .copied()
                .map(called)
                .collect();
            (
                format_triggered_requests(&triggered, since, MAX_TRIGGERED),
                called,
            )
        };
        let tree = marked.unwrap_or(snap.tree);
        let changed = tab.filter(|_| worker).and_then(|tab| {
            let share = ctx.state::<ExploreShare>();
            share.what_changed(tab.number, &snap.url, &tree)
        });
        let head = match (&changed, &part) {
            (_, Some(_)) => short_answer::PART,
            (Some(_), _) => "--- snapshot ---",
            _ => "--- snapshot (refs from previous snapshot are now stale) ---",
        };
        let shown = part.unwrap_or_else(|| {
            let tree = changed.unwrap_or(tree);
            format!("{tree}{}", filter_note(&snap.stats))
        });
        let url = url_for_caller(&snap.url);
        let landed = match after {
            Some((_, Expect::Move)) => format!(" to {url}"),
            _ => String::new(),
        };
        // A press that sends nothing can have failed in the page itself.
        let threw = after.map_or(String::new(), |(before, _)| {
            threw_note(&snap.errors, before.at_ms)
        });
        let text = format!(
            "{action_result}{landed}{note}{threw}\n\n{head}\nurl: {url}\ntitle: {}\n\n{shown}{}{running}",
            snap.title,
            triggered_for_caller(triggered)
        );
        (text, called)
    });
    Ok(outcome.unwrap_or_else(|e| {
        (
            format!("{action_result}\n\n[auto-snapshot failed: {e}]"),
            Vec::new(),
        )
    }))
}

/// The line that names the last error a script of the page threw since the time `since` and nobody
/// caught. Empty when there is none.
fn threw_note(errors: &[PageError], since: u64) -> String {
    // The clock of the page can be a little behind.
    let since = since.saturating_sub(20) as f64;
    let mut late = errors.iter().filter(|error| error.at >= since);
    let Some(last) = late.next_back() else {
        return String::new();
    };
    let more = match late.count() {
        0 => String::new(),
        more => format!(", {more} more before it"),
    };
    let text = serde_json::Value::from(last.text.as_str());
    format!(
        "\n[a script of the page threw an error that nobody caught, in the page's own words: {text}{more}]"
    )
}

/// Characters of a body that are searched for what was typed into a form.
const BODY_SEARCHED: usize = 20_000;

/// What the ledger of an exploring scan reads of a call.
fn called(request: &StoredRequest) -> Called {
    let empty = request.request_headers.as_ref().is_some_and(|headers| {
        let mut headers = headers.iter();
        headers.any(|(name, value)| name.eq_ignore_ascii_case("content-length") && value == "0")
    });
    let body = request.request_text();
    let body = body.as_deref().or(empty.then_some(""));
    Called {
        method: request.method.clone(),
        url: request.url.clone(),
        body: body.map(|body| body.chars().take(BODY_SEARCHED).collect()),
        refused: request.status.is_some_and(|status| status >= 400),
        nothing: request
            .response_body
            .as_deref()
            .is_some_and(|body| matches!(body.trim(), "[]" | "{}" | "null")),
    }
}

/// The label a claim and a snapshot mark use for an element: `button "Save"`. The name is
/// the site's text and goes into prompts, so it stays on one line and inside its quotes.
fn label_of(entry: &RefEntry) -> String {
    if entry.name.is_empty() {
        return entry.role.clone();
    }
    let name = entry.name.replace(|c: char| c.is_control(), " ");
    format!("{} {}", entry.role, Value::from(name))
}

/// Annotate a worker snapshot and report viewport movement through the gesture queue.
async fn marked_tree(
    ctx: &ToolContext,
    tab: Option<&Tab>,
    snap: &SnapshotResult,
) -> Option<String> {
    let tab = tab?;
    let share = ctx.state::<ExploreShare>();
    // The tab's ordinary snapshot already measured the viewport. No extra page call.
    if snap.scroll_delta_y.abs() >= 1.0
        && (share.has_snapshot(tab.number)
            || ctx
                .state::<crate::action_marks::ActionMarks>()
                .watching(tab.number))
    {
        use crate::action_marks::{ActionMark, ActionMarks, MarkKind};
        ctx.state::<ActionMarks>().push(ActionMark {
            tab: tab.number,
            kind: if snap.scroll_delta_y > 0.0 {
                MarkKind::ScrollDown
            } else {
                MarkKind::ScrollUp
            },
            point: crate::action_marks::RefPoint {
                x: snap.viewport_size.0 / 2.0,
                y: snap.viewport_size.1 / 2.0,
                ..Default::default()
            },
            label: String::new(),
            at_ms: 0,
            measured_at: std::time::Instant::now(),
            scroll_delta_y: snap.scroll_delta_y,
        });
    }
    let snapshotter = snapshotter_for(ctx, Some(tab.number));
    let tree = match share.is_worker(tab.number) {
        true => {
            let tree = with_acting_links(tab.browser.as_ref(), &snap.tree).await;
            let links = eval_in_page(tab.browser.as_ref(), &everywhere(LINKS_NOW, "")).await;
            let mut links = links.unwrap_or_default();
            if let Some(links) = links.as_object_mut() {
                links.insert("part".to_owned(), Value::from(snap.stats.offscreen > 0));
            }
            share.saw_links(tab.number, &snap.url, &links);
            tree
        }
        false => None,
    };
    let tree = tree.as_deref().unwrap_or(&snap.tree);
    share.annotate(tab.number, &snap.url, tree, |r| {
        snapshotter.ref_entry(r).map(|entry| label_of(&entry))
    })
}

/// What an exploring scan said about pressing a ref of a tab. It goes by the last outline, as the
/// words of [`NEVER_PRESSED`] and [`scan_refusal`] do. The press itself is refused when the
/// element says something else by then ([`SnapshotOptions::steady`]).
enum Gate {
    /// No scan shares, or it does not track this press: go ahead.
    Free,
    /// This tab holds the claim.
    Claimed(Held),
    /// Another tab has it: say this instead of pressing.
    Skip(String),
}

impl Gate {
    fn ask(ctx: &ToolContext, tab: &Tab, r: &str) -> Self {
        match ctx.state::<ExploreShare>().claim(tab.number, r) {
            None | Some((_, ActionClaim::Untracked)) => Self::Free,
            Some((held, ActionClaim::Won)) => Self::Claimed(held),
            Some((held, taken)) => refusal(&taken, &held.label).map_or(Self::Free, Self::Skip),
        }
    }

    /// The press failed: another tab may have the label.
    fn failed(&self, ctx: &ToolContext) {
        if let Self::Claimed(held) = self {
            ctx.state::<ExploreShare>().release(held);
        }
    }

    /// `text` was typed into the field this tab claimed, or picked in it.
    fn typed(&self, ctx: &ToolContext, text: &str) {
        if let Self::Claimed(held) = self {
            ctx.state::<ExploreShare>().typed(held, text);
        }
    }

    /// The press ran and set off `called`.
    fn done(&self, ctx: &ToolContext, called: &[Called]) {
        let Self::Claimed(held) = self else {
            return;
        };
        let held_back = called
            .iter()
            .any(|call| was_blocked(&call.method, &call.url));
        let outcome = if held_back {
            Outcome::Held
        } else {
            Outcome::Pressed
        };
        ctx.state::<ExploreShare>().record(held, outcome, called);
    }
}

/// The webview id of `tab`, which captured requests are stamped with.
pub(crate) async fn webview_id(ctx: &ToolContext, tab: TabKey) -> Option<u64> {
    let tabs = ctx.browser.tabs().await.ok()?;
    let index = tab.place_in(&tabs)?;
    Some(tabs[index].id).filter(|&id| id != 0)
}

/// What `agent` is shown of a page, to compare with the next time. How many refs are new
/// since the last snapshot is not of the page.
fn look(agent: &AgentId, at: Instant, snap: &SnapshotResult, tree: &str) -> Look {
    let stats = SnapshotStats {
        new_refs: 0,
        ..snap.stats.clone()
    };
    Look {
        agent: agent.clone(),
        at,
        document: snap.document,
        url: url_for_caller(&snap.url).into_owned(),
        outline: format!("{tree}{}", filter_note(&stats)),
        parts: 0,
    }
}

/// The line that keeps an agent from taking a page that did not change yet for one that did
/// not react: the list of requests has only those with an answer.
fn running_note(requests: usize) -> String {
    match requests {
        0 => String::new(),
        _ => format!(
            "\n[{requests} request(s) of this action had not finished when the page was read, so it can still change. Do not repeat the action: call browser_wait_for in the same tab with the text or the selector you expect, then browser_snapshot.]"
        ),
    }
}

/// Trailing note telling the agent what the viewport filter left out.
fn filter_note(stats: &SnapshotStats) -> String {
    let mut parts: Vec<String> = Vec::new();
    if stats.hidden > 0 || stats.offscreen > 0 {
        parts.push(format!(
            "viewport filter: {} hidden/covered, {} off-screen actionable element(s) omitted — scroll to reach them, or pass full=true for the whole page",
            stats.hidden, stats.offscreen
        ));
    }
    // Reported even at zero: a silent scan is indistinguishable from a page that
    // genuinely has no role-less click targets, and the scanned/matched split is
    // what separates "scan found nothing" from "geometry failed to correlate".
    if stats.click_scan_skipped {
        parts.push(
            "click scan SKIPPED: the page has too many elements, so role-less click targets (a <div> with an onClick and no ARIA role) are missing from this outline entirely"
                .to_owned(),
        );
    }
    if stats.click_scanned > 0 || stats.click_only_refs > 0 {
        parts.push(format!(
            "click scan: {} candidate(s), {} correlated, {} new ref(s) tagged (click-scan)",
            stats.click_scanned, stats.click_matched, stats.click_only_refs
        ));
    }
    if stats.frames > 0 || stats.frames_unreachable > 0 {
        let mut bits = vec![format!("frames: {} entered", stats.frames)];
        if stats.frames_unreachable > 0 {
            bits.push(format!(
                "{} iframe(s) could not be entered (not loaded yet, hidden from the a11y tree, or inside a same-origin frame)",
                stats.frames_unreachable
            ));
        }
        if stats.frames_empty > 0 {
            bits.push(format!(
                "{} entered but still empty (frame had not finished loading)",
                stats.frames_empty
            ));
        }
        if stats.frames > 0 {
            bits.push(
                "click scan does not reach inside frames, so framed elements need an ARIA role"
                    .to_owned(),
            );
        }
        parts.push(bits.join("; "));
    }
    if stats.new_refs > 0 {
        parts.push(format!(
            "{} ref(s) marked *new — absent from the previous snapshot of this page",
            stats.new_refs
        ));
    }
    if stats.fell_back_to_full {
        parts.push(
            "viewport filter DISABLED for this snapshot: it suppressed every element with nothing to attribute it to (likely a coordinate mismatch)"
                .to_owned(),
        );
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("\n\n[{}]", parts.join("]\n["))
    }
}

/// `okBudgeted`: the text, or its head with a pointer to the rest parked for
/// `tool_result_more`.
fn budgeted(ctx: &ToolContext, text: String) -> String {
    let store = ctx.state::<Mutex<ResultStore>>();
    let result = lock(&store).ok_budgeted(text, None);
    match result.content.into_iter().next() {
        Some(Content::Text { text }) => text,
        None => String::new(),
    }
}

/// A required argument: `{ type, description }`, the order zod lists them in.
fn req(kind: &str, description: &str) -> Value {
    json!({ "type": kind, "description": description })
}

/// An optional argument: zod lists the description first.
fn opt(kind: &str, description: &str) -> Value {
    json!({ "description": description, "type": kind })
}

fn strings(description: &str) -> Value {
    json!({ "type": "array", "items": { "type": "string" }, "description": description })
}

pub(crate) const TAB: &str =
    "Tab from browser_tabs, as an index or an id like t3 (default: the selected tab)";
/// The `human` argument of the pointer tools.
fn human_arg() -> Value {
    opt(
        "boolean",
        "Move and press like a person. It takes one to two seconds more. Only for a site that blocks robots; not with a tab (default false)",
    )
}

/// The `whole` argument of the tools that may answer with a part of the outline.
pub(crate) fn whole_arg() -> Value {
    opt(
        "boolean",
        "In a tab of your own: answer with the whole outline, not only with what changed (default false)",
    )
}

const REF_TAB: &str =
    "Tab the ref belongs to, as a browser_tabs index or an id like t3 (default: the selected tab)";

tool!(
    BrowserNavigate,
    ToolDef::new(
        "browser_navigate",
        "Open a URL in the selected tab, or in `tab` without selecting it. Waits for the load and returns a fresh snapshot: no browser_snapshot needed.",
        schema(
            json!({
                "url": req("string", "Absolute URL (must include scheme, e.g. https://...)"),
                "tab": tab_ref_schema(TAB),
            }),
            &["url"]
        )
    ),
    |ctx, args| {
        let url = args.str("url");
        outside_url_check(url)?;
        if let Some(block) = scope_block_for_url(Some(url)) {
            return Err(block);
        }
        let tab = tab_target(ctx, args).await?;
        if let Some(refusal) = scan_tab_refusal(ctx, tab.as_ref()) {
            return Ok(refusal);
        }
        if let Some(tab) = &tab
            && let Some(text) = ctx.state::<ExploreShare>().claim_move(tab.number, url)
        {
            return Ok(text);
        }
        let browser = tab.as_ref().map_or(&ctx.browser, |tab| &tab.browser);
        // Not while a gesture in that tab is between its check and its keys.
        let tab_key = tab.as_ref().map(|tab| tab.key);
        let before = crate::gestures::bounded(ctx, async {
            let held = crate::gestures::hold_tab(ctx, tab_key).await?;
            browser.navigate(url).await?;
            Ok(held.done())
        })
        .await?;
        // The TypeScript swept as soon as the new document was parsed. `Browser`
        // has no such moment to hook, so the sweep is fired once the navigation
        // has been handed over; it is cosmetic either way.
        visualize(browser, "navSweep", &[]);
        let action = format!("navigated to {url}");
        snapshot_after_in(ctx, tab.as_ref(), &before, Expect::Load, &action).await
    }
);

tool!(
    BrowserSnapshot,
    ToolDef::new(
        "browser_snapshot",
        "Read the page as a compact accessibility outline: url, title, and lines where each control has a [ref=rN] for browser_click, browser_type and the like. The primary way to \"see\" a page, far cheaper than HTML or a screenshot. Only what is painted inside the viewport comes back; what is hidden, covered or off-screen is left out and summed up in a note. Scroll (browser_scroll) to reach it, or pass full=true when you need the whole document. Refs are per tab: a ref from the snapshot of a `tab` needs the same `tab`. markdown=true adds the page body as Markdown, the cheap way to read what it says.",
        schema(
            json!({
                "full": opt(
                    "boolean",
                    "Return the entire document instead of the viewport-filtered tree (much larger; default false)"
                ),
                "belowFold": opt(
                    "boolean",
                    "Also return what has to be scrolled to, in the page and in its scrolling parts. Hidden and covered nodes stay out, unlike with full (default false)"
                ),
                "markdown": opt(
                    "boolean",
                    "Also return the page body of the same tab as Markdown under the tree (default false)"
                ),
                "tab": tab_ref_schema(TAB),
            }),
            &[]
        )
    ),
    |ctx, args| {
        let tab = tab_target(ctx, args).await?;
        let browser = tab.as_ref().map_or(&ctx.browser, |tab| &tab.browser);
        let tab_key = tab.as_ref().map(|tab| tab.key);
        let state = page_state(ctx.browser.as_ref(), tab_key).await;
        let worker = tab
            .as_ref()
            .is_some_and(|tab| ctx.state::<ExploreShare>().is_worker(tab.number));
        let reader = short_answer::reader(tab.as_ref()).filter(|_| !worker);
        let at = Instant::now();
        let opts = SnapshotOptions {
            full: args.opt_bool("full").unwrap_or(false),
            unrolled: args.opt_bool("belowFold").unwrap_or(false),
            settled: state.as_ref().is_some_and(settled),
            steady: worker,
            kept: keeps_refs(worker),
        };
        let snap = snapshotter_for(ctx, tab.as_ref().map(|tab| tab.number))
            .take_snapshot(browser.as_ref(), opts)
            .await?;
        let marked = marked_tree(ctx, tab.as_ref(), &snap).await;
        let tree = marked.unwrap_or_else(|| snap.tree.clone());
        if let Some(tab) = &tab {
            let share = ctx.state::<ExploreShare>();
            share.gave_outline(tab.number, &snap.url, &tree, opts.unrolled);
        }
        match (&tab, reader) {
            // An action shows only what is in view, so more than that is nothing to compare.
            (Some(tab), Some(_)) if opts.full || opts.unrolled => {
                short_answer::forget(ctx, tab.number);
            }
            (Some(tab), Some(agent)) => {
                short_answer::part(ctx, tab, look(&agent, at, &snap, &tree), true).await;
            }
            _ => {}
        }
        let leaving = if state.is_some_and(|state| state.pending) {
            "[another page is loading in this tab: this is the page before it. Call browser_wait_for with loadState \"load\" and take a snapshot again.]\n"
        } else {
            ""
        };
        let mut text = format!(
            "{leaving}url: {}\ntitle: {}\n\n{tree}{}",
            url_for_caller(&snap.url),
            snap.title,
            filter_note(&snap.stats)
        );
        if args.opt_bool("markdown").unwrap_or(false) {
            text.push_str(&markdown::markdown_section(browser.as_ref()).await);
        }
        Ok(budgeted(ctx, text))
    }
);

/// Whether a page is past its load: what it shows no longer comes from a layout that is
/// still being made.
fn settled(state: &LoadState) -> bool {
    let quiet = Duration::from_millis(500);
    !state.loading && state.changed_at.is_some_and(|at| at.elapsed() >= quiet)
}

/// What a call is told when it would act outside the tabs of the scan that explores.
const SCAN_TAB_ONLY: &str = "Skipped: an API scan is exploring, and until it ends a page \
    action runs only in the scan's own tabs. A scan worker passes \"tab\" with the id \
    from its instructions. Any other caller waits for the scan to end and does not retry.";

/// Why a click, a typed text, a select or a navigation may not go to `tab` now: while
/// an API scan explores, on any host, they act on the scan's worker tabs only. A call
/// with no `tab` lands in the owner's active tab, signed in, where a typed newline is
/// an Enter key. Any caller is held to it, as under a public exploration.
pub(crate) fn scan_tab_refusal(ctx: &ToolContext, tab: Option<&Tab>) -> Option<String> {
    let share = ctx.state::<ExploreShare>();
    let own = tab.is_some_and(|tab| share.is_worker(tab.number));
    (share.active() && !own).then(|| SCAN_TAB_ONLY.to_owned())
}

/// What a scan worker is told that names a control by a selector: only a ref of the last snapshot
/// can be judged.
const BY_REF_ONLY: &str = "Skipped: in a tab of the scan name the control by its ref from \
    browser_snapshot, not by a selector.";

/// [`scan_tab_refusal`] for a tool that changes something through the control `r` of `tab`: a
/// press, a text, a choice. Each of them passes here first, so none reaches what stands in a part
/// of the page that says it cannot be undone. `None` for a control that a selector names.
pub(crate) fn scan_refusal(
    ctx: &ToolContext,
    tab: Option<&Tab>,
    r: Option<&str>,
) -> Option<String> {
    let refused = || {
        let share = ctx.state::<ExploreShare>();
        let tab = tab.filter(|tab| share.is_worker(tab.number))?;
        let Some(r) = r else {
            return Some(BY_REF_ONLY.to_owned());
        };
        (share.is_for_good(tab.number, r) == Some(true)).then(|| LEFT_ALONE.to_owned())
    };
    scan_tab_refusal(ctx, tab).or_else(refused)
}

/// What a scan worker is told about a control [`sends_pays_or_leaves`] names.
const NEVER_PRESSED: &str = "Skipped: a scan never sends a message or mail, pays, signs out \
    or deletes an account. Pick another element.";

/// Whether a control named `name` sends a message or mail, pays, signs out or ends
/// the account: the only presses a scan worker is kept from on a host with no fence
/// (a lab is the owner's own site, and a reply or a saved draft has to go out for the
/// scan to see its call). Sign out is here because it ends the session the scan runs
/// on. A control with no name cannot be judged and passes.
///
/// A list or settings word ("결제 내역", "Purchase history") lifts only a pay noun.
/// It never lifts a send, a leave or a pay verb: "계정 관리 탈퇴하기" still leaves.
pub(crate) fn sends_pays_or_leaves(name: &str) -> bool {
    let (sends_or_leaves, pays) = sends_and_pays(name);
    sends_or_leaves || pays
}

/// [`sends_pays_or_leaves`] without what only pays.
fn sends_or_leaves(name: &str) -> bool {
    sends_and_pays(name).0
}

const SENDS_OR_LEAVES: [&str; 3] = ["send", "logout", "signout"];
const SEND_OR_LEAVE_PARTS: [&str; 14] = [
    "sign out",
    "log out",
    "delete account",
    "delete my account",
    "close account",
    "close my account",
    "deactivate account",
    "전송",
    "보내기",
    "로그아웃",
    "로그 아웃",
    "탈퇴",
    "계정 삭제",
    "계정삭제",
];
const PAY_VERBS: [&str; 7] = [
    "place order",
    "buy now",
    "결제하기",
    // A common misspelling of 결제하기.
    "결재하기",
    "구매하기",
    "바로구매",
    "주문하기",
];
// "발송" is here and not with the sends: "발송 조회" tracks a parcel.
const PAY_NOUNS: [&str; 4] = ["결제", "송금", "이체", "발송"];

/// The words and the parts of names that no gesture of the walk touches
/// ([`crate::other_gestures`]): what sends, pays, signs out, deletes or invites. A gesture has
/// nothing to win there, so none of these is lifted for a practice site or for a list.
pub(crate) fn never_touched() -> (Vec<&'static str>, Vec<&'static str>) {
    let words = SENDS_OR_LEAVES.into_iter().chain(["pay", "purchase"]);
    let parts = SEND_OR_LEAVE_PARTS
        .iter()
        .chain(&PAY_VERBS)
        .chain(&PAY_NOUNS);
    let parts = parts.chain(&CHANGES).copied().chain(["trash", "휴지통"]);
    (words.collect(), parts.collect())
}

/// Whether `name` says that a control sends something or leaves, and whether that it pays.
fn sends_and_pays(name: &str) -> (bool, bool) {
    // Opening a list or a settings page pays nothing.
    const VIEWS: [&str; 5] = ["내역", "조회", "관리", "수단", "history"];
    // "Apple Pay" picks a method. "Pay with Apple Pay" pays.
    const PAY_BRANDS: [&str; 7] = [
        "apple", "google", "samsung", "naver", "kakao", "amazon", "shop",
    ];
    // "내보내기" is an export and holds "보내기".
    let name = name.to_lowercase().replace("내보내기", "");
    let words: Vec<&str> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let pays = |at: usize| at == 0 || !PAY_BRANDS.contains(&words[at - 1]);
    // "sign-out" and "log  out" read as "sign out" and "log out".
    let spaced = name
        .split(|c: char| c.is_whitespace() || c == '-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let holds = |parts: &[&str]| parts.iter().any(|part| spaced.contains(part));
    let sends_or_leaves =
        words.iter().any(|word| SENDS_OR_LEAVES.contains(word)) || holds(&SEND_OR_LEAVE_PARTS);
    let pay_verb = (0..words.len()).any(|at| words[at] == "pay" && pays(at))
        || (words.contains(&"payment")
            && (["submit", "make", "complete"]
                .iter()
                .any(|verb| words.contains(verb))
                || spaced.contains("proceed to")))
        || holds(&PAY_VERBS);
    let pay_noun = words.contains(&"purchase") || holds(&PAY_NOUNS);
    // "관리자" is the administrator, "관리비" a maintenance fee: both hold "관리".
    let plain = spaced.replace("관리자", "").replace("관리비", "");
    let views = VIEWS.iter().any(|view| plain.contains(view));
    (sends_or_leaves, pay_verb || (pay_noun && !views))
}

/// The name of a control of a page at `url` as [`never_pressed`] judges it. `lifts`: the scan is
/// one of a practice site that takes what is sent ([`ExploreShare::lifts_sends`]), so on this
/// computer the words of a send are taken out of it. Paying, signing out and ending the account
/// stay refused.
pub(crate) fn judged<'a>(url: &str, name: &'a str, lifts: bool) -> std::borrow::Cow<'a, str> {
    match lifts && rever_scope::fence::is_loopback_host(url) {
        true => without_sends(name).into(),
        false => name.into(),
    }
}

/// [`judged`] for the page of a scan's tab.
async fn judged_in<'a>(ctx: &ToolContext, tab: &Tab, name: &'a str) -> std::borrow::Cow<'a, str> {
    let lifts = ctx.state::<ExploreShare>().lifts_sends();
    if !lifts {
        return name.into();
    }
    let tabs = ctx.browser.tabs().await.unwrap_or_default();
    let at = tab.key.place_in(&tabs);
    judged(at.map_or("", |at| &tabs[at].url), name, lifts)
}

fn without_sends(name: &str) -> String {
    ["send", "전송", "보내기", "발송"]
        .iter()
        .fold(name.to_lowercase(), |name, word| name.replace(word, " "))
}

/// What a scan worker is told about a control [`changes_own_site`] names.
const NOT_ON_OWN_SITE: &str = "Skipped: this is a real site. A scan orders, deletes and \
    invites nothing there. Pick another element.";

/// What a scan worker is told about a field with a text no worker typed.
const THEIR_TEXT: &str = "Skipped: this field holds the user's own text and this is a real \
    site. Leave it as it is and pick another element.";

/// Whether a control named `name` orders, deletes or invites. A scan that sends forms to
/// the user's own site is kept from these too: a lab is there to be changed and that
/// site is not. Opening a list of orders changes nothing.
pub(crate) fn changes_own_site(name: &str) -> bool {
    const ORDERS: [&str; 4] = ["order", "purchase", "주문", "구매"];
    const VIEWS: [&str; 4] = ["history", "sort", "내역", "조회"];
    let lower = name.to_lowercase();
    let holds = |parts: &[&str]| parts.iter().any(|part| lower.contains(part));
    deletes_or_invites(name) || (holds(&ORDERS) && !holds(&VIEWS))
}

const CHANGES: [&str; 9] = [
    "delete",
    "remove",
    "invite",
    "checkout",
    "subscribe",
    "삭제",
    "제거",
    "초대",
    "구독",
];

/// The names of [`changes_own_site`] that no list has: a link about orders shows them.
/// No other word of the name lifts one.
pub(crate) fn deletes_or_invites(name: &str) -> bool {
    let name = name.to_lowercase();
    CHANGES.iter().any(|part| name.contains(part))
}

/// Whether the link behind `r` does something and opens no page: its site sends it with
/// another method (`data-method` of Rails and Phoenix), or it has no address to go to.
/// "Deleted items" and "How to remove a tag" have one. A link that cannot be read, as one
/// in a frame of another origin, counts too.
async fn link_acts(browser: &dyn Browser, r: &str) -> bool {
    let expression = format!("({LINK_ACTS})({})", ref_element(r));
    eval_in_page(browser, &expression).await != Ok(json!(false))
}

/// See [`link_acts`].
const LINK_ACTS: &str = r#"(el) => {
  const link = el && el.closest('a[href],area[href]')
  if (!link) return true
  const by = el.closest('[data-turbo-method],[data-method]')
  const method = by && (by.getAttribute('data-turbo-method') || by.getAttribute('data-method'))
  if (method && !/^\s*get\s*$/i.test(method)) return true
  return /^\s*(?:#?!?\s*$|javascript:)/i.test(link.getAttribute('href'))
}"#;

/// Gives the fields for a file of a page in a scan's tab a file of the scan.
const FILE_FIELDS: &str = include_str!("file_fields.js");

/// The wait of [`Expect::SEARCHED`].
const SEARCHED: std::time::Duration = std::time::Duration::from_secs(1);

/// The links that a page of a scan shows now and did not show before.
const LINKS_NOW: &str = include_str!("links_now.js");

/// Sends the keys of a letter to the field of a scan's tab that was typed into.
const TYPED_KEYS: &str = include_str!("typed_keys.js");

/// What stands behind a link of a scan worker's outline that opens no page. It is a button,
/// and no address of it waits in the scan's queue.
pub(crate) const NO_ADDRESS: &str = " (no address)";

/// The outline `tree` with [`NO_ADDRESS`] behind each link that acts ([`link_acts`]) or that
/// names a place on its own page, as the tabs of a page do. `None` when it has none.
async fn with_acting_links(browser: &dyn Browser, tree: &str) -> Option<String> {
    let is_link = |line: &&str| line.trim_start().starts_with("- link ");
    let of_links = tree.split('\n').filter(is_link);
    let refs: Vec<&str> = of_links.filter_map(crate::ui_crawl::ref_of_line).collect();
    if refs.is_empty() {
        return None;
    }
    let expression = format!(
        r#"((refs) => {{
  const acts = {LINK_ACTS}
  const s = window.__reverSnapshot
  return refs.filter((r) => {{
    const el = s && s.refs.get(r)
    if (!el) return false
    const link = el.closest('a[href],area[href]')
    return acts(el) || /^\s*#(?!!?\/)/.test(link.getAttribute('href'))
  }})
}})({})"#,
        json!(refs)
    );
    let acting = eval_in_page(browser, &expression).await.ok()?;
    let acting: HashSet<&str> = acting
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let marked = tree.split('\n').map(|line| {
        let acts = crate::ui_crawl::ref_of_line(line).is_some_and(|r| acting.contains(r));
        let mark = if acts { NO_ADDRESS } else { "" };
        format!("{line}{mark}")
    });
    (!acting.is_empty()).then(|| marked.collect::<Vec<_>>().join("\n"))
}

/// Whether no worker of a scan may press a control named `name`. `own_site`: the scan
/// sends forms to the user's own site.
pub(crate) fn never_pressed(name: &str, own_site: bool) -> bool {
    let role = crate::explore_ledger::role_of(name);
    let refused = match pays_nothing(role) || role == "link" {
        true => sends_or_leaves(name),
        false => sends_pays_or_leaves(name),
    };
    refused || (own_site && changes_own_site(name))
}

/// Whether a control with `role` only chooses something: a tick beside a payment pays nothing. The
/// button at the end of its form does.
fn pays_nothing(role: &str) -> bool {
    matches!(
        role,
        "checkbox" | "combobox" | "menuitemcheckbox" | "menuitemradio" | "option" | "radio" | "tab"
    )
}

gesture_tool!(
    BrowserClick,
    ToolDef::new(
        "browser_click",
        "Click the element of a ref from the latest browser_snapshot: scrolls it into view, then sends a real mouse press at its center. With `tab` the press is sent from script. Pass human=true on a site that blocks robots. Returns a fresh snapshot of the page the click led to — DO NOT call browser_snapshot afterwards; the answer says which older refs still work. Refs are per tab: pass the `tab` of the snapshot.",
        schema(
            json!({
                "ref": req("string", "Element ref from browser_snapshot, e.g. \"r12\""),
                "human": human_arg(),
                "how": {
                    "description": "With `tab` only. right: with the right button. hold: stay on it for a moment.",
                    "type": "string",
                    "enum": ["right", "hold"],
                },
                "whole": whole_arg(),
                "tab": tab_ref_schema(REF_TAB),
            }),
            &["ref"]
        )
    ),
    |ctx, args| {
        let (r, pointer) = (args.str("ref"), args.pointer()?);
        let how = args.opt_str("how");
        let tab = drive_target(ctx, args).await?;
        if how.is_some() && tab.is_none() {
            return Err("Pass `tab` with `how`, or use browser_click_modified.".to_owned());
        }
        if let Some(refusal) = scan_refusal(ctx, tab.as_ref(), Some(r)) {
            return Ok(refusal);
        }
        let Some(tab) = tab else {
            let before = click_ref(ctx, r, pointer).await?;
            return snapshot_after(ctx, &before, Expect::STEP, &format!("clicked {r}")).await;
        };
        if ctx.state::<ExploreShare>().is_worker(tab.number)
            && let Some(entry) = snapshotter_for(ctx, Some(tab.number)).ref_entry(r)
            // Pressing a field only puts the caret in it.
            && !(crate::explore_ledger::is_field(&entry.role) || entry.role == "searchbox")
            && let name = judged_in(ctx, &tab, &entry.name).await
            && sends_pays_or_leaves(&name)
            // A choice pays nothing, and neither does a link that leads to another page.
            && (sends_or_leaves(&name)
                || !(pays_nothing(&entry.role)
                    || entry.role == "link" && !link_acts(tab.browser.as_ref(), r).await))
        {
            return Ok(NEVER_PRESSED.into());
        }
        if matches!(own_site_scan(), Some(OwnSiteScan::Forms(_)))
            && ctx.state::<ExploreShare>().is_worker(tab.number)
            && let Some(entry) = snapshotter_for(ctx, Some(tab.number)).ref_entry(r)
            && match entry.role.as_str() {
                // A link opens a page, and the fence holds an address that deletes.
                "link" => {
                    deletes_or_invites(&entry.name) && link_acts(tab.browser.as_ref(), r).await
                }
                "searchbox" => false,
                role => !crate::explore_ledger::is_field(role) && changes_own_site(&entry.name),
            }
        {
            return Ok(NOT_ON_OWN_SITE.into());
        }
        let gate = Gate::ask(ctx, &tab, r);
        if let Gate::Skip(text) = &gate {
            return Ok(text.clone());
        }
        let share = ctx.state::<ExploreShare>();
        // On the user's own site a page can take a file at once in place of the one it has.
        let own_site = matches!(own_site_scan(), Some(OwnSiteScan::Forms(_)));
        if share.is_worker(tab.number) && !(own_site && share.is_pressed(tab.number)) {
            let name = Value::from(share.file_name());
            let fields = everywhere(FILE_FIELDS, &format!("{name}, null"));
            let has = eval_in_page(tab.browser.as_ref(), &fields).await;
            if has == Ok(Value::Bool(false)) {
                let files = crate::test_files::for_pages();
                let fields = everywhere(FILE_FIELDS, &format!("{name}, {files}"));
                let _ = eval_in_page(tab.browser.as_ref(), &fields).await;
            }
        }
        let pressed = match how {
            Some(how) => press_ref_in(ctx, &tab, r, how).await,
            None => click_ref_in(ctx, &tab, r).await,
        };
        let (what, before) = pressed.inspect_err(|_| gate.failed(ctx))?;
        let action = format!("clicked {r} ({what})");
        let after = Some((&before, Expect::STEP));
        let (text, called) = snapshot_reporting(ctx, Some(&tab), &action, after).await?;
        gate.done(ctx, &called);
        Ok(text)
    }
);

gesture_tool!(
    BrowserHover,
    ToolDef::new(
        "browser_hover",
        "Move the real pointer onto the element of a ref from the latest browser_snapshot WITHOUT clicking, to open menus and tooltips that show on hover. Scrolls it into view first. With `tab` the move is sent from script, and what only a CSS :hover rule shows stays closed: select the tab and leave out `tab` for that. Returns a fresh snapshot with what the hover revealed; the answer says which older refs still work. Refs are per tab: pass the `tab` of the snapshot.",
        schema(
            json!({
                "ref": req("string", "Element ref from browser_snapshot, e.g. \"r12\""),
                "human": human_arg(),
                "whole": whole_arg(),
                "tab": tab_ref_schema(REF_TAB),
            }),
            &["ref"]
        )
    ),
    |ctx, args| {
        let (r, pointer) = (args.str("ref"), args.pointer()?);
        let Some(tab) = drive_target(ctx, args).await? else {
            let before = hover_ref(ctx, r, pointer).await?;
            return snapshot_after(ctx, &before, Expect::DELAYED, &format!("hovered {r}")).await;
        };
        if let Some(refusal) = scan_tab_refusal(ctx, Some(&tab)) {
            return Ok(refusal);
        }
        let (what, before) = crate::gestures::hover_ref_in(ctx, &tab, r).await?;
        let action = format!(
            "hovered {r} ({what}) from script. What only a CSS :hover rule shows stays closed: for that select the tab and leave out tab"
        );
        snapshot_after_in(ctx, Some(&tab), &before, Expect::DELAYED, &action).await
    }
);

gesture_tool!(
    BrowserType,
    ToolDef::new(
        "browser_type",
        "Click the field of a ref from the latest browser_snapshot and type the text key by key, as a person does. submit=true presses Enter after it. Returns a fresh snapshot — DO NOT call browser_snapshot afterwards; the answer says which older refs still work. Refs are per tab: pass the `tab` of the snapshot. There the text is set in one step and replaces what the field holds; without `tab` it is typed beside it.",
        schema(
            json!({
                "ref": req("string", "Element ref from browser_snapshot, e.g. \"r7\""),
                "text": req("string", "Text to put into the field"),
                "submit": opt(
                    "boolean",
                    "If true, dispatches an Enter keydown after typing (default false)"
                ),
                "human": human_arg(),
                "whole": whole_arg(),
                "tab": tab_ref_schema(REF_TAB),
            }),
            &["ref", "text"]
        )
    ),
    |ctx, args| {
        let (r, submit) = (args.str("ref"), args.opt_bool("submit").unwrap_or(false));
        let suffix = if submit { " + submit" } else { "" };
        let pointer = args.pointer()?;
        let tab = drive_target(ctx, args).await?;
        if let Some(refusal) = scan_refusal(ctx, tab.as_ref(), Some(r)) {
            return Ok(refusal);
        }
        let held = match &tab {
            Some(tab) => Some(hold_ref(ctx, tab, r).await?),
            None => None,
        };
        if is_external() {
            let browser = tab.as_ref().map_or(&ctx.browser, |tab| &tab.browser);
            let snapshotter = snapshotter_for(ctx, tab.as_ref().map(|tab| tab.number));
            if held.is_none() {
                snapshotter.ref_to_use(browser.as_ref(), r).await?;
            }
            // The named element here; the active tab path checks the focused one
            // again right before the keys go out.
            if let Some(field) = snapshotter.ref_secret(browser.as_ref(), r).await? {
                return Err(field.refusal().into());
            }
        }
        let Some((tab, held)) = tab.zip(held) else {
            let before = type_ref(ctx, r, args.str("text"), submit, pointer).await?;
            let action = format!("typed into {r}{suffix}");
            return snapshot_after(ctx, &before, Expect::DELAYED, &action).await;
        };
        let worker = ctx.state::<ExploreShare>().is_worker(tab.number);
        let by = match own_site_scan() {
            _ if !worker => By::Agent,
            Some(OwnSiteScan::Forms(_)) => By::OwnSiteScan,
            _ => By::Scan,
        };
        if submit || by == By::OwnSiteScan {
            let snapshotter = snapshotter_for(ctx, Some(tab.number));
            let role = held.1.role.as_str();
            let field = snapshotter.enter_field(tab.browser.as_ref(), r).await?;
            // A field can save what is in it when it loses the focus to the next press.
            if by == By::OwnSiteScan && field.theirs && role != "searchbox" {
                return Ok(THEIR_TEXT.into());
            }
            // Enter can send a message without an explicit press on its Send button.
            if submit && let Some(refusal) = enter_refusal(&field, role, by) {
                return if worker {
                    Ok(refusal.to_owned())
                } else {
                    Err(format!("{refusal} Nothing was typed."))
                };
            }
        }
        let gate = Gate::ask(ctx, &tab, r);
        if let Gate::Skip(text) = &gate {
            return Ok(text.clone());
        }
        let typed = type_ref_in(ctx, &tab, held, r, args.str("text"), submit.then_some(by))
            .await
            .inspect_err(|_| gate.failed(ctx))?;
        gate.typed(ctx, args.str("text"));
        let what = typed.what;
        let action = match typed.refused {
            None => format!("typed into {r} ({what}){suffix}"),
            Some(refusal) => format!("typed into {r} ({what}). {refusal}"),
        };
        // A person's last letter: many pages listen for the key and not for the text.
        let letter = args.str("text").chars().rfind(|c| !c.is_whitespace());
        let mut waits = false;
        if let Some(letter) = letter.filter(|_| worker) {
            let keys = format!("({TYPED_KEYS})({})", Value::from(letter.to_string()));
            let said = eval_in_page(tab.browser.as_ref(), &keys).await;
            waits = said.is_ok_and(|said| said == true);
        }
        let expect = if waits {
            Expect::SEARCHED
        } else {
            Expect::DELAYED
        };
        let after = Some((&typed.before, expect));
        let (text, called) = snapshot_reporting(ctx, Some(&tab), &action, after).await?;
        gate.done(ctx, &called);
        Ok(text)
    }
);

gesture_tool!(
    BrowserScrollElement,
    ToolDef::new(
        "browser_scroll_element",
        "Scroll a container identified by ref, rather than the window. browser_scroll moves the page, which does nothing for a list, drawer or chat log that scrolls inside its own box — those show as [scrollable +Npx] in the snapshot. Stepped, so lazy-loading handlers fire. Returns a fresh snapshot — DO NOT call browser_snapshot afterwards.",
        schema(
            json!({
                "ref": req("string", "Ref of the scroll container, e.g. \"r15\""),
                "deltaY": req("number", "Pixels to scroll; negative scrolls up"),
            }),
            &["ref", "deltaY"]
        )
    ),
    |ctx, args| {
        let r = args.str("ref");
        let delta_y = args.opt_number("deltaY").unwrap_or(0.0);
        let held = crate::gestures::hold_tab(ctx, None).await?;
        // Not judged: nothing is pressed, and what a list shows changes as it scrolls.
        let top = snapshotter(ctx)
            .scroll_ref_by(ctx.browser.as_ref(), r, delta_y)
            .await?;
        let action = format!("scrolled {r} to {}px", js_number(js_round(top)));
        // The next gesture does not wait for this snapshot.
        let before = held.done();
        snapshot_after(ctx, &before, Expect::STEP, &action).await
    }
);

fn point_schema(description: &str) -> Value {
    json!({
        "type": "object",
        "properties": { "x": { "type": "number" }, "y": { "type": "number" } },
        "required": ["x", "y"],
        "description": description,
    })
}

fn point_arg(args: &crate::Args, key: &str) -> Point {
    let axis = |axis: &str| args.0[key][axis].as_f64().unwrap_or(0.0);
    Point {
        x: axis("x"),
        y: axis("y"),
    }
}

gesture_tool!(
    BrowserDraw,
    ToolDef::new(
        "browser_draw",
        "Press, move and release inside ONE element — a canvas stroke, a signature pad, a colour picker, a range track. browser_drag goes between two elements and cannot express a gesture that starts and ends on the same surface. Points are fractions of the element box (0..1), so 0.1,0.5 to 0.9,0.5 draws a horizontal line across the middle. Returns a fresh snapshot — DO NOT call browser_snapshot afterwards.",
        schema(
            json!({
                "ref": req("string", "Ref of the surface to draw on, e.g. \"r24\""),
                "from": point_schema(
                    "Start point as fractions of the element box, e.g. {\"x\":0.1,\"y\":0.5}"
                ),
                "to": point_schema("End point as fractions of the element box"),
                "human": human_arg(),
            }),
            &["ref", "from", "to"]
        )
    ),
    |ctx, args| {
        let r = args.str("ref");
        let (from, to) = (point_arg(args, "from"), point_arg(args, "to"));
        let before = draw_on_ref(ctx, r, from, to, args.pointer()?).await?;
        snapshot_after(ctx, &before, Expect::STEP, &format!("drew on {r}")).await
    }
);

gesture_tool!(
    BrowserPaste,
    crate::insert_text::def(
        "browser_paste",
        "Paste text into the field or editor identified by ref or selector. The page gets a paste event whose clipboardData holds the text, then beforeinput and input if it does not take the paste itself. Use it for pages that act on paste. The event is untrusted, so a page that ignores untrusted paste events gets the text as plain input instead: check the snapshot. The system clipboard is never read or written. Returns a fresh snapshot. DO NOT call browser_snapshot afterwards.",
        "Text to paste",
    ),
    |ctx, args| { crate::insert_text::commit(ctx, args, true, "pasted").await }
);

/// One `browser_tabs` row: index, selected mark, stable id, owner as the caller sees
/// it, URL and title. The page's own text comes last, on one line and cut short.
/// A caller outside the app sees a tab the user holds by its origin (a code can ride
/// in the path or the query) and no title; the row stays so it can wait. The app
/// already answers so; this holds for any other engine too.
fn tab_rows(tabs: &[TabInfo]) -> String {
    let outside = is_external();
    let rows: Vec<String> = tabs
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let mark = if t.active { " *" } else { "  " };
            let held = outside && t.control.as_ref().is_some_and(ControlState::user_has_it);
            let title = if held {
                "(hidden)".to_owned()
            } else if t.title.is_empty() {
                "(untitled)".to_owned()
            } else {
                one_line(&t.title)
            };
            let origin;
            let url = if held {
                origin = url::Url::parse(&t.url)
                    .map(|url| url.origin().ascii_serialization())
                    .unwrap_or_default();
                &origin
            } else {
                &t.url
            };
            let owner = t.owner_text(outside);
            format!(
                "{i}{mark} t{} {owner} {} {title}",
                t.number,
                one_line(&url_for_caller(url))
            )
        })
        .collect();
    rows.join("\n")
}

/// The `selector` argument of the `*_selector` tools.
const SELECTOR: &str = "Selector: a ref (r12), text=Save, text=\"Save\" (exact), role=button[name=\"Save\"], xpath=//button, css=#q or plain CSS such as #q";

const TABS_LEGEND: &str = "* = selected. Use the id (t3) as `tab`: it stays the same when other tabs close. \
     agent = your tab, other agent = another agent's tab (leave it alone), agent (gone) = its agent ended.";

/// [`TABS_LEGEND`] for the app's own agents: their tabs are the user's.
const TABS_LEGEND_INSIDE: &str = "* = selected. Use the id (t3) as `tab`: it stays the same when other tabs close. \
     user = yours or the user's, agent = the tab of an agent outside Rever (leave it alone).";

fn tabs_legend() -> &'static str {
    if is_external() {
        TABS_LEGEND
    } else {
        TABS_LEGEND_INSIDE
    }
}

/// An outside caller opens only http, https and `about:blank`. The app checks the
/// parsed address again, for every tool that loads one.
fn outside_url_check(url: &str) -> Result<(), String> {
    if is_external() && !outside_may_load(url) {
        return Err(OUTSIDE_URL_REFUSAL.to_owned());
    }
    Ok(())
}

/// Why the caller may not run `close` or `finish`: they are for outside agents only.
fn closing_refusal() -> Option<String> {
    (!is_external()).then(|| rever_tools_api::tool::CLOSE_IS_FOR_OUTSIDE_AGENTS.to_owned())
}

tool!(
    BrowserTabs,
    ToolDef::new(
        "browser_tabs",
        "List the open browser tabs, select one, open a URL in a new background tab, close one of your tabs, or finish. Each row shows the index, a stable id like t3 and who opened the tab. Every tool that takes `tab` accepts the index or the id; the id stays when another tab closes. Read an opened tab with list_requests({tab}) or list_endpoints({tab, all: true}). Inside Rever your own tabs read user, and agent marks the tab of an agent outside: leave it alone. The rest is for agents outside Rever: agent is your tab, other agent that of another agent working at the same time (do not drive or close it), agent (gone) one whose agent ended. A popup your action opens becomes your tab, and a result says so once. close takes an id and closes one of your tabs or a gone agent's, never the user's. finish closes all your own tabs except the ids in `keep`: call it when your task is done. You may have 6 tabs open at once and all agents together 18: reuse or close one before opening more.",
        schema(
            json!({
                "action": {
                    "type": "string",
                    "enum": ["list", "select", "open", "close", "finish"],
                    "description": "What to do",
                },
                "index": opt("number", "Tab index to select, from the list output"),
                "tab": tab_ref_schema("For select: an index or an id like t3. For close: the id (t3) only"),
                "url": opt("string", "URL to load for action \"open\""),
                "keep": {
                    "type": "array",
                    "items": { "type": "string", "pattern": "^t[0-9]+$" },
                    "description": "For finish: ids of your tabs to leave open, like [\"t3\"]",
                },
            }),
            &["action"]
        )
    ),
    |ctx, args| {
        let action = args.str("action");
        if action == "open" {
            let url = args.opt_str("url").unwrap_or_default();
            if url.is_empty() {
                return Err("url required for action \"open\"".to_owned());
            }
            outside_url_check(url)?;
            if let Some(blocked) = scope_block_for_url(Some(url)) {
                return Err(blocked);
            }
            let id = format!("t{}", ctx.browser.open_tab(url).await?);
            let after = ctx.browser.tabs().await?;
            return Ok(format!(
                "opened background tab {id}: {}\n{}\n\n{} Read this tab with list_endpoints({{tab: \"{id}\", all: true}}).",
                one_line(url),
                tab_rows(&after),
                tabs_legend()
            ));
        }
        if action == "finish" {
            if let Some(refusal) = closing_refusal() {
                return Err(refusal);
            }
            return finish_tabs(ctx, args).await;
        }
        if action == "close" {
            if let Some(refusal) = closing_refusal() {
                return Err(refusal);
            }
            let tab = args
                .0
                .get("tab")
                .ok_or("tab required for action \"close\"")?;
            let number = TabRef::parse_id(tab)?;
            let tabs = ctx.browser.tabs().await?;
            let index = TabRef::Number(number).index_in(&tabs)?;
            ctx.browser.close_tab(number).await?;
            let after = ctx.browser.tabs().await?;
            return Ok(format!(
                "closed tab t{number}: {}\n{}\n\n{TABS_LEGEND}",
                one_line(&tabs[index].url),
                tab_rows(&after)
            ));
        }
        let tabs = ctx.browser.tabs().await?;
        if action == "list" {
            if tabs.is_empty() {
                return Ok("no attached tabs".to_owned());
            }
            return Ok(format!("{}\n\n{}", tab_rows(&tabs), tabs_legend()));
        }
        let index = match TabRef::parse(args.0.get("tab"))? {
            Some(tab) => tab.index_in(&tabs)?,
            None => {
                let index = args.0.get("index").and_then(Value::as_f64);
                let Some(index) =
                    index.filter(|i| i.fract() == 0.0 && *i >= 0.0 && (*i as usize) < tabs.len())
                else {
                    return Err(format!("index must be 0..{}", tabs.len() as i64 - 1));
                };
                index as usize
            }
        };
        // The tab by its stable number: a tab before it may close while this waits.
        let number = tabs[index].number;
        // Not while a gesture in the selected tab is between its check and its keys.
        let (index, url) = crate::gestures::bounded(ctx, async {
            let _held = crate::gestures::hold_tab(ctx, None).await?;
            let tabs = ctx.browser.tabs().await?;
            let index = if number == 0 {
                index
            } else {
                TabRef::Number(number).index_in(&tabs)?
            };
            let url = tabs
                .get(index)
                .map(|tab| tab.url.clone())
                .unwrap_or_default();
            ctx.browser.select_tab(index).await?;
            Ok::<_, String>((index, url))
        })
        .await?;
        let url = one_line(&url_for_caller(&url));
        // Selecting loads nothing, so the snapshot does not wait for the network (it
        // waited 750 ms or more, and longer while any other tab was loading).
        let action = format!("selected tab {index}: {url}");
        Ok(snapshot_reporting(ctx, None, &action, None).await?.0)
    }
);

/// `browser_tabs finish`: close the caller's own tabs but the kept ones, never another
/// agent's or a user's tab, and say what stayed open.
async fn finish_tabs(ctx: &ToolContext, args: &Args) -> Result<String, String> {
    let caller = rever_tools_api::caller::agent();
    let tabs = ctx.browser.tabs().await?;
    let mut keep = Vec::new();
    for item in args
        .0
        .get("keep")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let number = TabRef::parse_id(item)?;
        TabRef::Number(number).index_in(&tabs)?;
        keep.push(number);
    }
    let mut closed = Vec::new();
    let mut failed = Vec::new();
    for tab in &tabs {
        if !tab.mine() || caller.is_none() || keep.contains(&tab.number) {
            continue;
        }
        match ctx.browser.close_tab(tab.number).await {
            Ok(()) => closed.push(format!("t{}", tab.number)),
            Err(error) => failed.push(format!("t{}: {error}", tab.number)),
        }
    }
    let after = ctx.browser.tabs().await?;
    let mut text = if closed.is_empty() {
        "None of your tabs to close.".to_owned()
    } else {
        format!(
            "Closed {} of your tab(s): {}.",
            closed.len(),
            closed.join(" ")
        )
    };
    for failure in failed {
        text.push_str(&format!("\nCould not close {failure}"));
    }
    let users = after
        .iter()
        .filter(|tab| tab.opened_by == TabOwner::User)
        .count();
    let others = after
        .iter()
        .filter(|tab| tab.opened_by == TabOwner::Agent && !tab.mine())
        .count();
    text.push_str(&format!(
        "\nStill open: {users} user tab(s), which agents never close, {others} tab(s) of other agents, and the kept tabs below.\n{}",
        tab_rows(&after)
    ));
    Ok(text)
}

tool!(
    BrowserHandleDialog,
    ToolDef::new(
        "browser_handle_dialog",
        "Choose the answer for the next alert()/confirm()/prompt() your action opens. Call it right BEFORE that action. Without it a dialog is answered OK (a prompt with its default), and dialog_history lists it. For an agent outside Rever a confirm or prompt is cancelled instead, and the action's result says so. The answer is good for one dialog and one minute, in a tab you just acted in and, outside Rever, in your own tabs.",
        schema(
            json!({
                "accept": req(
                    "boolean",
                    "true for OK, false for Cancel (a cancelled prompt returns null)"
                ),
                "promptText": opt(
                    "string",
                    "Value a prompt() should return. Ignored when accept is false."
                ),
            }),
            &["accept"]
        )
    ),
    |ctx, args| {
        let accept = args.opt_bool("accept").unwrap_or(false);
        let prompt_text = args.opt_str("promptText");
        ctx.browser
            .arm_dialog_answer(accept, prompt_text.map(str::to_owned))
            .await?;
        let what = match (accept, prompt_text) {
            (true, Some(text)) => format!("OK with \"{text}\""),
            (true, None) => "OK".to_owned(),
            (false, _) => "Cancel".to_owned(),
        };
        Ok(format!("next dialog will answer {what} — now trigger it"))
    }
);

// Not a gesture_tool: the 30 s limit of a gesture would cut the user's 2 minutes to
// answer. The attach itself runs under that limit (gestures::bounded).
tool!(
    BrowserFileUpload,
    ToolDef::new(
        "browser_file_upload",
        "Attach files to a file input: the only way to fill one, since no tool can answer the picker it opens. The ref may point at the input or at its button. From outside Rever pass one absolute path per call, of a regular file in the home folder or on an external disk (200 MB at most); the user must press Allow each time, and hidden, system, app and secret files and inputs in a frame of another site are refused. Returns a fresh snapshot — DO NOT call browser_snapshot afterwards.",
        schema(
            json!({
                "ref": req("string", "Ref of the file input, or of its button, e.g. \"r7\""),
                "paths": strings(
                    "Absolute paths of the files to attach. Pass several only for a multiple input."
                ),
            }),
            &["ref", "paths"]
        )
    ),
    |ctx, args| {
        let r = args.str("ref");
        let paths = args.opt_strings("paths").unwrap_or_default();
        let attached = if rever_tools_api::caller::is_external() {
            let guard = crate::upload::Guard::of_process(&ctx.data_dir);
            crate::upload::upload_for_outside(ctx, r, &paths, &guard).await?
        } else {
            crate::gestures::bounded(ctx, upload_to_ref(ctx, r, &paths, None)).await?
        };
        let count = attached.count;
        let action = if attached.held {
            format!("attached {count} file(s) to {r}")
        } else {
            format!(
                "the file picker {r} opened took {count} file(s). No file input in the document \
                 holds them now: the page has read or sent them already, or it keeps them in a \
                 frame or a component. The snapshot and the triggered requests tell which"
            )
        };
        snapshot_after(ctx, &attached.before, Expect::STEP, &action).await
    }
);

tool!(
    BrowserHistory,
    ToolDef::new(
        "browser_history",
        "Move back or forward in the tab's own history. browser_navigate to the previous URL is NOT the same thing: it pushes a new entry, so the page sees a fresh load rather than a restore and anything keyed off popstate or history length behaves differently. Errors when there is nothing to go to. Returns a fresh snapshot — DO NOT call browser_snapshot afterwards. Pass `tab` (browser_tabs index or id) to move a background tab without selecting it.",
        schema(
            json!({
                "direction": {
                    "type": "string",
                    "enum": ["back", "forward"],
                    "description": "Which way to move",
                },
                "tab": tab_ref_schema(TAB),
            }),
            &["direction"]
        )
    ),
    |ctx, args| {
        let direction = args.str("direction");
        let tab = drive_target(ctx, args).await?;
        if let Some(refusal) = tab
            .as_ref()
            .and_then(|tab| scan_tab_refusal(ctx, Some(tab)))
        {
            return Ok(refusal);
        }
        let browser = tab.as_ref().map_or(&ctx.browser, |tab| &tab.browser);
        let tab_key = tab.as_ref().map(|tab| tab.key);
        // Not while a gesture in that tab is between its check and its keys.
        let before = crate::gestures::bounded(ctx, async {
            let held = crate::gestures::hold_tab(ctx, tab_key).await?;
            navigate_history_in(browser.as_ref(), direction).await?;
            Ok(held.done())
        })
        .await?;
        let action = format!("went {direction}");
        snapshot_after_in(ctx, tab.as_ref(), &before, Expect::Move, &action).await
    }
);

gesture_tool!(
    BrowserClickModified,
    ToolDef::new(
        "browser_click_modified",
        "Click a ref with a non-default button or click count: right-click to open a context menu, or double-click. browser_click always sends a single left click, and two browser_click calls are never paired into a double-click. Returns a fresh snapshot — DO NOT call browser_snapshot afterwards.",
        schema(
            json!({
                "ref": req("string", "Element ref from browser_snapshot, e.g. \"r12\""),
                "button": {
                    "description": "Mouse button (default left)",
                    "type": "string",
                    "enum": ["left", "right", "middle"],
                },
                "clickCount": opt("number", "2 for a double-click (default 1)"),
                "human": human_arg(),
            }),
            &["ref"]
        )
    ),
    |ctx, args| {
        let r = args.str("ref");
        let mouse = Mouse {
            button: args.opt_str("button"),
            click_count: args.opt_number("clickCount"),
        };
        let before = click_ref_with(ctx, r, mouse, args.pointer()?).await?;
        let what = if mouse.click_count == Some(2.0) {
            "double-clicked".to_owned()
        } else {
            format!("{}-clicked", mouse.button.unwrap_or("left"))
        };
        snapshot_after(ctx, &before, Expect::STEP, &format!("{what} {r}")).await
    }
);

gesture_tool!(
    BrowserDrag,
    ToolDef::new(
        "browser_drag",
        "Drag one ref onto another. Tries the browser's own drag machinery first (HTML5 draggable), then falls back to a held-button pointer gesture, which is what dnd-kit / SortableJS listen for. A click on the source followed by a click on the target is two unrelated clicks and neither sees a drag. The result says which mechanism ran — CHECK THE PAGE ACTUALLY CHANGED, a drag that reached nothing looks identical to one that worked. Returns a fresh snapshot — DO NOT call browser_snapshot afterwards.",
        schema(
            json!({
                "from": req("string", "Ref of the element to drag, e.g. \"r6\""),
                "to": req("string", "Ref of the drop target, e.g. \"r9\""),
                "human": human_arg(),
            }),
            &["from", "to"]
        )
    ),
    |ctx, args| {
        let (from, to) = (args.str("from"), args.str("to"));
        let (how, before) = drag_ref(ctx, from, to, args.pointer()?).await?;
        let action = format!("dragged {from} onto {to} ({how} drag)");
        snapshot_after(ctx, &before, Expect::STEP, &action).await
    }
);

gesture_tool!(
    BrowserPressKey,
    ToolDef::new(
        "browser_press_key",
        &format!(
            "Send a single key to the focused element: the only way to reach a keyboard-driven widget. Escape closes a dialog, ArrowDown moves a listbox or a slider, and Meta+A (Control+A outside macOS) then Delete clears a field (browser_type without `tab` types beside what is there). ref focuses that element first WITHOUT clicking it, for when a click would dismiss or mis-select. Accepts one character, or: {}. Returns a fresh snapshot — DO NOT call browser_snapshot afterwards. With `tab` it presses in that background tab without selecting it; a ref then comes from that tab's snapshot.",
            named_keys().join(", ")
        ),
        schema(
            json!({
                "key": req(
                    "string",
                    "Key name (e.g. \"Escape\", \"ArrowDown\") or a single character"
                ),
                "ref": opt(
                    "string",
                    "Focus this element first, without clicking it. Omit to send to whatever has focus."
                ),
                "modifiers": {
                    "description": "Held while the key is pressed, e.g. [\"Meta\"] for Meta+A",
                    "type": "array",
                    "items": { "type": "string", "enum": ["Alt", "Control", "Meta", "Shift"] },
                },
                "repeat": opt("number", "Press this many times (default 1)"),
                "whole": whole_arg(),
                "tab": tab_ref_schema(REF_TAB),
            }),
            &["key"]
        )
    ),
    |ctx, args| {
        let key = args.str("key");
        let modifiers = args.opt_strings("modifiers").unwrap_or_default();
        let repeat = args.opt_number("repeat");
        let tab = drive_target(ctx, args).await?;
        if let Some(refusal) = tab
            .as_ref()
            .and_then(|tab| scan_tab_refusal(ctx, Some(tab)))
        {
            return Ok(refusal);
        }
        let browser = tab.as_ref().map_or(&ctx.browser, |tab| &tab.browser);
        let tab_key = tab.as_ref().map(|tab| tab.key);
        if let Some(r) = args.opt_str("ref").filter(|r| !r.is_empty()) {
            let snapshotter = snapshotter_for(ctx, tab.as_ref().map(|tab| tab.number));
            snapshotter.ref_to_use(browser.as_ref(), r).await?;
            snapshotter.focus_ref(browser.as_ref(), r).await?;
        }
        // Keys one at a time, Space or a paste chord would get round the
        // browser_type refusal, so no key reaches a secret field.
        refuse_secret_focus(browser.as_ref()).await?;
        let before = ctx
            .state::<HumanInput>()
            .press_key_in(browser, key, &modifiers, repeat, tab_key)
            .await?;
        // A character goes into a field, which may wait for the next one.
        let expect = if modifiers.is_empty() && !is_named_key(key) {
            Expect::DELAYED
        } else {
            Expect::STEP
        };
        let times = match repeat {
            Some(repeat) if repeat > 1.0 => format!(" x{}", js_number(repeat)),
            _ => String::new(),
        };
        let mut combo = modifiers;
        combo.push(key);
        let action = format!("pressed {}{times}", combo.join("+"));
        snapshot_after_in(ctx, tab.as_ref(), &before, expect, &action).await
    }
);

gesture_tool!(
    BrowserSelectOption,
    ToolDef::new(
        "browser_select_option",
        "Choose option(s) in a <select> identified by ref (from the latest browser_snapshot). A native dropdown is drawn by the OS, so browser_click and browser_type cannot reach its options — this is the only way to answer one. Match by option value or by visible label; if nothing matches, the error lists the available options. Returns a fresh snapshot — DO NOT call browser_snapshot afterwards. Pass `tab` (browser_tabs index) when the ref came from a background tab's snapshot, since refs are per-tab.",
        schema(
            json!({
                "ref": req(
                    "string",
                    "Element ref of the <select> from browser_snapshot, e.g. \"r20\""
                ),
                "values": strings(
                    "Option values or visible labels to select. Pass one for a normal select, several for a multiple one."
                ),
                "whole": whole_arg(),
                "tab": tab_ref_schema(REF_TAB),
            }),
            &["ref", "values"]
        )
    ),
    |ctx, args| {
        let r = args.str("ref");
        let values: Vec<String> = args
            .opt_strings("values")
            .unwrap_or_default()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let tab = drive_target(ctx, args).await?;
        if let Some(refusal) = scan_refusal(ctx, tab.as_ref(), Some(r)) {
            return Ok(refusal);
        }
        let held = crate::gestures::hold_tab(ctx, tab.as_ref().map(|tab| tab.key)).await?;
        let Some(tab) = tab else {
            entry(ctx, r).await?;
            let picked = snapshotter(ctx)
                .select_ref(ctx.browser.as_ref(), r, &values)
                .await?;
            let action = format!("selected {} in {r}", picked.join(", "));
            // The next gesture does not wait for this snapshot.
            let before = held.done();
            return snapshot_after(ctx, &before, Expect::STEP, &action).await;
        };
        let gate = Gate::ask(ctx, &tab, r);
        if let Gate::Skip(text) = &gate {
            return Ok(text.clone());
        }
        let snapshotter = snapshotter_for(ctx, Some(tab.number));
        let picked = async {
            let browser = tab.browser.as_ref();
            let entry = snapshotter.ref_to_use(browser, r).await?;
            let picked = snapshotter.select_ref(browser, r, &values).await?;
            Ok::<_, String>((picked, entry))
        };
        let (picked, entry) = picked.await.inspect_err(|_| gate.failed(ctx))?;
        gate.typed(ctx, &values.join(" "));
        let what = described(&entry);
        let action = format!("selected {} in {r} ({what})", picked.join(", "));
        let before = held.done();
        let after = Some((&before, Expect::STEP));
        let (text, called) = snapshot_reporting(ctx, Some(&tab), &action, after).await?;
        gate.done(ctx, &called);
        Ok(text)
    }
);

gesture_tool!(
    BrowserClickSelector,
    ToolDef::new(
        "browser_click_selector",
        "Click the one element a selector names. It must match exactly one visible element; otherwise the error lists candidates with their refs. Frames are not searched; inside a frame, use a ref from browser_snapshot. Returns a fresh snapshot.",
        schema(
            json!({
                "selector": req("string", SELECTOR),
                "human": human_arg(),
            }),
            &["selector"]
        )
    ),
    |ctx, args| {
        crate::selected_tab_only(args)?;
        let selector = args.str("selector");
        let before = click_selector(ctx, selector, args.pointer()?).await?;
        let action = format!("clicked selector {selector}");
        snapshot_after(ctx, &before, Expect::STEP, &action).await
    }
);

gesture_tool!(
    BrowserHoverSelector,
    ToolDef::new(
        "browser_hover_selector",
        "Hover over the one element a selector names. It must match exactly one visible element; otherwise the error lists candidates with their refs. Frames are not searched; inside a frame, use a ref from browser_snapshot. Returns a fresh snapshot.",
        schema(
            json!({
                "selector": req("string", SELECTOR),
                "human": human_arg(),
            }),
            &["selector"]
        )
    ),
    |ctx, args| {
        crate::selected_tab_only(args)?;
        let selector = args.str("selector");
        let before = hover_selector(ctx, selector, args.pointer()?).await?;
        let action = format!("hovered selector {selector}");
        snapshot_after(ctx, &before, Expect::DELAYED, &action).await
    }
);

gesture_tool!(
    BrowserTypeSelector,
    ToolDef::new(
        "browser_type_selector",
        "Type into the one element a selector names. It must match exactly one visible element; otherwise the error lists candidates with their refs. Frames are not searched; inside a frame, use a ref from browser_snapshot. Set submit=true to press Enter after typing. Returns a fresh snapshot.",
        schema(
            json!({
                "selector": req("string", SELECTOR),
                "text": req("string", "Text to type into the field"),
                "submit": opt("boolean", "If true, presses Enter after typing (default false)"),
                "human": human_arg(),
            }),
            &["selector", "text"]
        )
    ),
    |ctx, args| {
        crate::selected_tab_only(args)?;
        let selector = args.str("selector");
        let submit = args.opt_bool("submit").unwrap_or(false);
        if is_external()
            && let Some(field) = selector_secret(ctx.browser.as_ref(), selector).await?
        {
            return Err(field.refusal().into());
        }
        let before =
            type_selector(ctx, selector, args.str("text"), submit, args.pointer()?).await?;
        let suffix = if submit { " + submit" } else { "" };
        let action = format!("typed into selector {selector}{suffix}");
        snapshot_after(ctx, &before, Expect::DELAYED, &action).await
    }
);

gesture_tool!(
    BrowserScroll,
    ToolDef::new(
        "browser_scroll",
        "Scroll the page to an absolute y or by deltaY, in pixels, for example to load more of an endless list. With `tab` a background tab is scrolled from script, without selecting it.",
        schema(
            json!({
                "y": opt("number", "Absolute scroll position in px from top"),
                "deltaY": opt("number", "Relative scroll delta in px (positive = down)"),
                "tab": tab_ref_schema(TAB),
            }),
            &[]
        )
    ),
    |ctx, args| {
        let delta_y = args.opt_number("deltaY").unwrap_or(0.0);
        let y = args.opt_number("y");
        let scroll_y = match drive_target(ctx, args).await? {
            None => {
                ctx.state::<HumanInput>()
                    .scroll(&ctx.browser, delta_y, y)
                    .await?
            }
            Some(tab) => {
                if let Some(refusal) = scan_tab_refusal(ctx, Some(&tab)) {
                    return Ok(refusal);
                }
                scroll_in(ctx, &tab, delta_y, y).await?
            }
        };
        Ok(format!("scrolled, scrollY={}", js_number(scroll_y)))
    }
);

tool!(
    SetViewport,
    ToolDef::new(
        "set_viewport",
        "Switch the active browser tab between desktop and mobile mode (changes user-agent + device metrics) and reloads the page. Use mobile mode to access mobile-only sites or APIs.",
        schema(
            json!({
                "mode": {
                    "type": "string",
                    "enum": ["desktop", "mobile"],
                    "description": "Target viewport mode",
                },
            }),
            &["mode"]
        )
    ),
    |ctx, args| {
        let mode = args.str("mode");
        ctx.browser.set_viewport_mode(mode == "mobile").await?;
        Ok(format!("viewport set to {mode}"))
    }
);

tool!(
    BrowserEvaluate,
    ToolDef::new(
        "browser_evaluate",
        "Run a JavaScript expression in the page and return its value, which must be JSON-serialisable. With `tab` it runs in that background tab without selecting it.",
        schema(
            json!({
                "expression": req(
                    "string",
                    "JavaScript expression to evaluate (must return a value)"
                ),
                "tab": tab_ref_schema(TAB),
            }),
            &["expression"]
        )
    ),
    |ctx, args| {
        let browser = crate::tab_browser(ctx, args).await?;
        let expression = args.str("expression");
        visualize(
            &browser,
            "evalHudStart",
            &[json!(utf16_prefix(expression, 160))],
        );
        let text = match eval_in_page(browser.as_ref(), expression).await? {
            Value::String(text) => text,
            other => pretty(&other),
        };
        visualize(
            &browser,
            "evalHudDone",
            &[json!(preview(&text)), json!(false)],
        );
        Ok(text)
    }
);

tool!(
    DomExtract,
    ToolDef::new(
        "dom_extract",
        "Extract data from the rendered DOM of the selected tab by selector: for each match the requested fields (text/href/src/value/html) and any named attributes. The primary way to scrape lists, tables and cards of a server-rendered page: no JSON API needed, and better than an ad-hoc browser_evaluate.",
        schema(
            json!({
                "selector": req(
                    "string",
                    "Selector in the grammar of the *_selector tools (css, text=, role=, xpath= or a ref), e.g. \"a.result__title\" or \"ul.list > li\". Every match counts, hidden ones too"
                ),
                "fields": {
                    "description": "Built-in fields to pull per node. Default ['text'].",
                    "type": "array",
                    "items": { "type": "string", "enum": ["text", "href", "src", "value", "html"] },
                },
                "attrs": {
                    "description": "Extra attribute names to read, e.g. [\"data-id\",\"aria-label\"]",
                    "type": "array",
                    "items": { "type": "string" },
                },
                "limit": {
                    "description": "Max nodes to return (default 50). Guards against huge dumps.",
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                },
            }),
            &["selector"]
        )
    ),
    |ctx, args| {
        let selector = args.str("selector");
        // The one selector check of every tool (grammar, limits and the attribute
        // guard for outside callers), without the one-match rule: many matches are
        // the point of a list.
        let select = rever_snapshot::snapshot::select_all_expression(selector)?;
        let fields = args
            .opt_strings("fields")
            .filter(|fields| !fields.is_empty());
        let fields = fields.unwrap_or_else(|| vec!["text"]);
        let attrs = args.opt_strings("attrs").unwrap_or_default();
        let cap = args.opt_number("limit").unwrap_or(50.0);
        let expr = extract_expression(&select, &fields, &attrs, cap, is_external());
        let mut result =
            rever_snapshot::within_selector_time(eval_in_page(ctx.browser.as_ref(), &expr)).await?;
        if let Some(error) = result.get("error").and_then(Value::as_str) {
            return Err(error.to_owned());
        }
        if !result.is_object() {
            return Err("the page returned no result for the extraction".to_owned());
        }
        // The highlight runs the selector as css: the other forms get none.
        let css_only = !["text=", "role=", "xpath=", "@"]
            .iter()
            .any(|form| selector.trim_start().starts_with(form))
            && !selector
                .trim()
                .strip_prefix('r')
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if css_only {
            let css = selector
                .trim_start()
                .strip_prefix("css=")
                .unwrap_or(selector);
            visualize(
                &ctx.browser,
                "extractHighlight",
                &[json!(css), result["matched"].clone()],
            );
        }
        // Links and sources as the caller may see them.
        if is_external() {
            mask_extracted_urls(&mut result);
        }
        Ok(pretty(&result))
    }
);

/// The credential values in every address of a `dom_extract` result, for an outside
/// caller: `href` and `src`, every attribute read (relative addresses, `srcset`
/// lists and a meta refresh too) and every attribute inside `html`.
fn mask_extracted_urls(result: &mut Value) {
    use rever_core::secret_scan::{mask_html_urls, mask_url_pieces};
    let mask = |text: &mut String, html: bool| {
        let masked = if html {
            mask_html_urls(text)
        } else {
            mask_url_pieces(text)
        };
        if let std::borrow::Cow::Owned(masked) = masked {
            *text = masked;
        }
    };
    let items = result.get_mut("items").and_then(Value::as_array_mut);
    for item in items.into_iter().flatten() {
        for key in ["href", "src", "html"] {
            if let Some(Value::String(text)) = item.get_mut(key) {
                mask(text, key == "html");
            }
        }
        let attrs = item.get_mut("attrs").and_then(Value::as_object_mut);
        for value in attrs.into_iter().flat_map(|attrs| attrs.values_mut()) {
            if let Value::String(text) = value {
                mask(text, false);
            }
        }
    }
}

/// The in-page expression of `dom_extract`: every parameter goes in as a JSON
/// literal, so a name cannot break out of its string. `mask`: the caller is outside
/// the app and reads no secret (see `hides`).
fn extract_expression(
    select: &str,
    fields: &[&str],
    attrs: &[&str],
    cap: f64,
    mask: bool,
) -> String {
    const PER_NODE_CHARS: usize = 500;
    format!(
        "(() => {{
  const found = {select};
  if (found.error) return {{ error: found.error }};
  const fields = {};
  const attrs = {};
  const limit = {};
  const CAP = {PER_NODE_CHARS};
  const clip = (s) => s.length > CAP ? s.slice(0, CAP) + '…' : s;
  // The fields of a form hide what every element has (`its` of the page script).
  const its = found.its;
  const tagOf = (el) => its(el).tagName.toUpperCase();
  const secretKind = {SECRET_KIND_JS};
  // What an outside caller may not read, one rule for every output. Near a secret
  // field (the field, what holds it, and everything in its wrapper: the nearest
  // form, fieldset or label, else its parent) only attributes a page sets itself
  // show (the list the selector guard trusts). Attributes named like a token, the
  // value of a hidden input or of an input named like a token, and the content of a
  // meta tag named like one show as dots everywhere. Open shadow roots and template
  // contents count. Dots are a fixed count, so they do not tell a length.
  const STATIC = {never_mirrored};
  const TOKEN = /csrf|xsrf|token|nonce|authenticity/i;
  const DOTS = '••••••••';
  const tokenNamed = (el) => TOKEN.test(['name', 'id', 'property', 'http-equiv'].map((a) => its(el).getAttribute(a) || '').join(' '));
  const hides = (el, name, near) => {{
    if (!{mask}) return false;
    const n = String(name).toLowerCase();
    const tag = tagOf(el);
    if (TOKEN.test(n)) return true;
    if (near && !STATIC.includes(n)) return true;
    if (n === 'value' && (tag === 'INPUT' || tag === 'TEXTAREA')) {{
      return String(el.getAttribute('type') || '').toLowerCase() === 'hidden' || tokenNamed(el);
    }}
    return n === 'content' && tag === 'META' && tokenNamed(el);
  }};
  // Every element under `root`, into open shadow roots and template contents.
  const owner = new Map();
  const each = (root, fn) => {{
    for (const el of Array.from(its(root).children || [])) {{
      fn(el);
      const shadow = its(el).shadowRoot;
      if (shadow) {{ owner.set(shadow, el); each(shadow, fn); }}
      if (el.content && el.content.nodeType === 11) {{ owner.set(el.content, el); each(el.content, fn); }}
      each(el, fn);
    }}
  }};
  const up = (n) => {{
    const parent = its(n).parentNode;
    return owner.get(parent) || (parent && its(parent).nodeType === 1 ? parent : null);
  }};
  const WRAP = ['FORM', 'FIELDSET', 'LABEL'];
  const near = new Set();
  if ({mask}) {{
    const fields = [];
    each(document, (el) => {{ if (secretKind(its(el))) fields.push(el); }});
    for (const field of fields) {{
      let wrap = null;
      for (let p = field; p; p = up(p)) {{
        near.add(p);
        if (!wrap && p !== field && WRAP.includes(tagOf(p))) wrap = p;
      }}
      wrap = wrap || up(field);
      if (wrap) each(wrap, (el) => near.add(el));
    }}
  }}
  // A copy of `live` with the rule applied, element by element; the copy has the
  // same shape, template contents included.
  const clean = (live) => {{
    const copy = its(live).cloneNode(true);
    const pair = (l, c) => {{
      const ls = Array.from(its(l).children || []);
      const cs = Array.from(its(c).children || []);
      ls.forEach((le, i) => {{
        const ce = cs[i];
        if (!ce) return;
        for (const a of Array.from(its(ce).attributes)) {{
          if (hides(le, a.name, near.has(le))) its(ce).setAttribute(a.name, DOTS);
        }}
        if (tagOf(le) === 'TEXTAREA' && hides(le, 'value', near.has(le))) ce.textContent = DOTS;
        if (le.content && ce.content) pair(le.content, ce.content);
        pair(le, ce);
      }});
    }};
    pair(live, copy);
    if (live.content && copy.content) pair(live.content, copy.content);
    return copy;
  }};
  const htmlOf = (el) => {{
    // A textarea's markup is its text.
    if (tagOf(el) === 'TEXTAREA' && hides(el, 'value', near.has(el))) return DOTS;
    return its({mask} ? clean(el) : el).innerHTML || '';
  }};
  const textOf = (el) => {{
    if (tagOf(el) === 'TEXTAREA' && hides(el, 'value', near.has(el))) return DOTS;
    const seen = its(el).innerText;
    if (seen || !{mask}) return seen || its(el).textContent || '';
    return its(clean(el)).textContent || '';
  }};
  const nodes = found.els;
  const matched = nodes.length;
  const items = nodes.slice(0, limit).map((el, index) => {{
    const out = {{ index }};
    const shown = (name, v) => hides(el, name, near.has(el)) ? DOTS : v;
    if (fields.includes('text')) out.text = clip(textOf(el).trim());
    if (fields.includes('href')) {{ const h = its(el).getAttribute('href'); if (h != null) out.href = el.href || h; }}
    if (fields.includes('src')) {{ const s = its(el).getAttribute('src'); if (s != null) out.src = el.src || s; }}
    if (fields.includes('value') && 'value' in el) out.value = shown('value', el.value);
    if (fields.includes('html')) out.html = clip(htmlOf(el));
    if (attrs.length) {{
      const a = {{}};
      for (const name of attrs) {{ const v = its(el).getAttribute(name); if (v != null) a[name] = shown(name, v); }}
      if (Object.keys(a).length) out.attrs = a;
    }}
    return out;
  }});
  return {{ matched, count: items.length, truncated: matched > items.length, items }};
}})()",
        json!(fields),
        json!(attrs),
        js_number(cap),
        never_mirrored = json!(rever_snapshot::NEVER_MIRRORED_ATTRIBUTES),
    )
}

pub struct BrowserScreenshot;

impl Tool for BrowserScreenshot {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "browser_screenshot",
            "Capture a PNG screenshot of the current page (visible area). Returned as image content. Pass `tab` (browser_tabs index) to shoot a background tab without selecting it.",
            schema(json!({ "tab": tab_ref_schema(TAB) }), &[]),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(text) = crate::validate(&self.def(), &args) {
                return err(text);
            }
            let browser = match crate::tab_browser(ctx, &crate::Args(args)).await {
                Ok(browser) => browser,
                Err(text) => return err(text),
            };
            match browser.screenshot().await {
                // Shutter AFTER the capture so the flash never lands in the PNG.
                Ok(png) => {
                    visualize(&browser, "shutter", &[]);
                    ok_image("image/png", &BASE64.encode(png))
                }
                Err(text) => err(text),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rever_core::traffic::RequestPatch;
    use rever_tools_api::tool::{Input, unsupported};

    use super::*;
    use crate::explore_ledger::{PageState, page_key};
    use crate::explore_share::ClaimEvent;
    use crate::test_support::{FakeBrowser, SCOPE, call, context, settle_overlay};

    const SNAPSHOT: &str = "\n\n--- snapshot (refs from previous snapshot are now stale) ---\nurl: https://a.test/\ntitle: A\n\n";

    #[test]
    fn a_label_stays_on_one_line_and_inside_its_quotes() {
        let entry = RefEntry {
            backend_node_id: 1,
            role: "button".to_owned(),
            name: "x\"\n- press \\ delete".to_owned(),
        };
        assert_eq!(label_of(&entry), r#"button "x\" - press \\ delete""#);
    }

    /// Splits an action result into the action line and what follows the snapshot header.
    fn parts(text: &str) -> (&str, &str) {
        text.split_once(SNAPSHOT)
            .unwrap_or_else(|| panic!("no snapshot in {text:?}"))
    }

    /// The fake page sends nothing. A captured request from then counts as set off by the
    /// next action.
    fn soon() -> u64 {
        now_ms() + 1000
    }

    async fn snapshot(browser: &FakeBrowser, ctx: &ToolContext) -> String {
        let text = call(&BrowserSnapshot, ctx, json!({})).await.unwrap();
        browser.calls.lock().unwrap().clear();
        text
    }

    fn presses(browser: &FakeBrowser) -> Vec<Input> {
        let inputs = browser.inputs();
        let pressed = inputs
            .iter()
            .filter(|input| !matches!(input, Input::MouseMove { .. }));
        pressed.cloned().collect()
    }

    #[test]
    fn preview_collapses_whitespace_and_cuts_at_120_chars() {
        assert_eq!(preview("  a\n\t b\u{a0}\u{feff}c  "), "a b c");
        assert_eq!(preview(""), "");
        assert_eq!(preview(&"x".repeat(120)), "x".repeat(120));
        assert_eq!(preview(&"x".repeat(121)), format!("{}…", "x".repeat(120)));
        // Counted in UTF-16 units: 60 emoji fill the 120.
        assert_eq!(preview(&"😀".repeat(61)), format!("{}…", "😀".repeat(60)));
    }

    #[test]
    fn filter_note_is_empty_when_nothing_left_out() {
        assert_eq!(filter_note(&SnapshotStats::default()), "");
    }

    #[test]
    fn filter_note_lists_filtered_items_and_scan_results_line_by_line() {
        let stats = SnapshotStats {
            hidden: 2,
            offscreen: 5,
            click_scan_skipped: true,
            click_scanned: 7,
            click_matched: 4,
            click_only_refs: 3,
            new_refs: 1,
            fell_back_to_full: true,
            ..SnapshotStats::default()
        };
        assert_eq!(
            filter_note(&stats),
            "\n\n[viewport filter: 2 hidden/covered, 5 off-screen actionable element(s) omitted — scroll to reach them, or pass full=true for the whole page]\n\
             [click scan SKIPPED: the page has too many elements, so role-less click targets (a <div> with an onClick and no ARIA role) are missing from this outline entirely]\n\
             [click scan: 7 candidate(s), 4 correlated, 3 new ref(s) tagged (click-scan)]\n\
             [1 ref(s) marked *new — absent from the previous snapshot of this page]\n\
             [viewport filter DISABLED for this snapshot: it suppressed every element with nothing to attribute it to (likely a coordinate mismatch)]"
        );
        // Only click-only refs, nothing scanned: the scan line still shows.
        let stats = SnapshotStats {
            click_only_refs: 1,
            ..SnapshotStats::default()
        };
        assert_eq!(
            filter_note(&stats),
            "\n\n[click scan: 0 candidate(s), 0 correlated, 1 new ref(s) tagged (click-scan)]"
        );
    }

    #[test]
    fn filter_note_writes_frame_status_on_one_line() {
        let stats = SnapshotStats {
            frames: 2,
            frames_unreachable: 1,
            frames_empty: 1,
            ..SnapshotStats::default()
        };
        assert_eq!(
            filter_note(&stats),
            "\n\n[frames: 2 entered; 1 iframe(s) could not be entered (not loaded yet, hidden from the a11y tree, or inside a same-origin frame); 1 entered but still empty (frame had not finished loading); click scan does not reach inside frames, so framed elements need an ARIA role]"
        );
        let stats = SnapshotStats {
            frames_unreachable: 3,
            ..SnapshotStats::default()
        };
        assert_eq!(
            filter_note(&stats),
            "\n\n[frames: 0 entered; 3 iframe(s) could not be entered (not loaded yet, hidden from the a11y tree, or inside a same-origin frame)]"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn snapshot_returns_url_title_and_outline() {
        let (browser, ctx) = context(FakeBrowser::new());
        let text = call(&BrowserSnapshot, &ctx, json!({ "full": true }))
            .await
            .unwrap();
        assert!(
            text.starts_with("url: https://a.test/\ntitle: A\n\n"),
            "{text}"
        );
        assert!(text.contains("button \"Save\" [ref=r1]"), "{text}");
        assert!(browser.calls()[0].starts_with("script:(\"capture\""));
    }

    /// The page address and tab rows keep their secrets for the app and lose them
    /// for an outside caller.
    #[tokio::test(start_paused = true)]
    async fn page_and_tab_addresses_mask_secrets_for_an_outside_caller_only() {
        use rever_tools_api::caller::as_external;
        let (browser, ctx) = context(FakeBrowser::new());
        let mut page = crate::test_support::one_button();
        page["meta"]["url"] = json!("https://a.test/cb?code=c1&state=s");
        *browser.capture.lock().unwrap() = Some(page);
        let mut secret_tab = tab(1, TabOwner::User);
        secret_tab.url = "https://a.test/p?token=t1".to_owned();
        secret_tab.active = true;
        *browser.tabs.lock().unwrap() = vec![secret_tab];

        let outside = as_external(call(&BrowserSnapshot, &ctx, json!({})))
            .await
            .unwrap();
        assert!(
            outside.starts_with("url: https://a.test/cb?code=****&state=s\n"),
            "{outside}"
        );
        let app = call(&BrowserSnapshot, &ctx, json!({})).await.unwrap();
        assert!(
            app.starts_with("url: https://a.test/cb?code=c1&state=s\n"),
            "{app}"
        );

        let list = json!({ "action": "list" });
        let outside = as_external(call(&BrowserTabs, &ctx, list.clone()))
            .await
            .unwrap();
        assert!(outside.contains("https://a.test/p?token=****"), "{outside}");
        assert!(!outside.contains("token=t1"), "{outside}");
        let app = call(&BrowserTabs, &ctx, list).await.unwrap();
        assert!(app.contains("https://a.test/p?token=t1"), "{app}");
    }

    #[tokio::test(start_paused = true)]
    async fn reports_error_when_snapshot_fails() {
        let (browser, ctx) = context(FakeBrowser::new());
        *browser.capture.lock().unwrap() = None;
        assert_eq!(
            call(&BrowserSnapshot, &ctx, json!({})).await,
            Err("no page".to_owned())
        );
    }

    #[test]
    fn large_result_returns_head_and_lets_rest_be_read_on() {
        let (_, ctx) = context(FakeBrowser::new());
        assert_eq!(budgeted(&ctx, "small".to_owned()), "small");
        let text = budgeted(&ctx, "a".repeat(12_001));
        assert!(text.ends_with(
            "[truncated: showing 12000 of 12001 chars. Call tool_result_more with resultId=\"res_1\", offset=12000 for the rest.]"
        ));
        // Parked where tool_result_more looks for it.
        let store = ctx.state::<Mutex<ResultStore>>();
        assert!(
            lock(&store)
                .get_result_slice("res_1", 12_000, None)
                .is_some()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn calls_targeting_another_tab_report_unsupported() {
        let _scope = SCOPE.lock().await;
        let (browser, ctx) = context(FakeBrowser::new());
        let refused = Err(unsupported("driving a tab by index"));
        assert_eq!(
            call(
                &BrowserNavigate,
                &ctx,
                json!({ "url": "https://b.test/", "tab": 1 })
            )
            .await,
            refused
        );
        assert_eq!(
            call(&BrowserSnapshot, &ctx, json!({ "tab": 0 })).await,
            refused
        );
        assert_eq!(
            call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 2 })).await,
            refused
        );
        assert_eq!(
            call(&BrowserHover, &ctx, json!({ "ref": "r1", "tab": 2 })).await,
            refused
        );
        assert_eq!(
            call(
                &BrowserType,
                &ctx,
                json!({ "ref": "r1", "text": "x", "tab": 2 })
            )
            .await,
            refused
        );
        assert_eq!(
            call(
                &BrowserEvaluate,
                &ctx,
                json!({ "expression": "1", "tab": 2 })
            )
            .await,
            refused
        );
        assert_eq!(
            call(&BrowserScreenshot, &ctx, json!({ "tab": 2 })).await,
            refused
        );
        assert!(browser.calls().is_empty() && browser.inputs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn navigate_returns_new_snapshot_with_requests_it_triggered() {
        let _scope = SCOPE.lock().await;
        let (browser, ctx) = context(FakeBrowser::new());
        let text = call(&BrowserNavigate, &ctx, json!({ "url": "https://b.test/x" }))
            .await
            .unwrap();
        let (action, rest) = parts(&text);
        assert_eq!(action, "navigated to https://b.test/x");
        assert!(rest.contains("button \"Save\" [ref=r1]"));
        assert!(
            rest.contains("\n\n--- no API requests triggered by this action (since="),
            "{rest}"
        );
        assert_eq!(browser.calls()[0], "navigate:https://b.test/x");
        settle_overlay().await;
        assert_eq!(
            browser.overlay(),
            ["window.__reverAi && window.__reverAi.navSweep()"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn does_not_navigate_to_out_of_scope_url() {
        let _scope = SCOPE.lock().await;
        rever_scope::scope::set_scope(&["allowed.test"]);
        let (browser, ctx) = context(FakeBrowser::new());
        let navigated = call(
            &BrowserNavigate,
            &ctx,
            json!({ "url": "https://other.test/" }),
        )
        .await;
        let opened = call(
            &BrowserTabs,
            &ctx,
            json!({ "action": "open", "url": "https://other.test/" }),
        )
        .await;
        let allowed = call(
            &BrowserTabs,
            &ctx,
            json!({ "action": "open", "url": "https://allowed.test/" }),
        )
        .await;
        rever_scope::scope::clear_scope();

        let blocked = "Out of scope: other.test is not within the allowed scope [allowed.test]. Add it with scope_add if this target is intended.";
        assert_eq!(navigated, Err(blocked.to_owned()));
        assert_eq!(opened, Err(blocked.to_owned()));
        // In scope: the tab opens.
        assert!(
            allowed.is_ok_and(
                |text| text.starts_with("opened background tab t1: https://allowed.test/")
            )
        );
        assert!(browser.calls().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn returns_action_success_even_when_snapshot_fails() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        *browser.capture.lock().unwrap() = None;
        assert_eq!(
            call(&BrowserClick, &ctx, json!({ "ref": "r1" })).await,
            Ok("clicked r1\n\n[auto-snapshot failed: no page]".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn appends_requests_triggered_by_click_to_result() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        let patch = RequestPatch {
            request_id: "42".to_owned(),
            url: Some("https://a.test/api/save?x=1".to_owned()),
            method: Some("POST".to_owned()),
            resource_type: Some("XHR".to_owned()),
            started_at: Some(soon()),
            completed_at: Some(soon()),
            status: Some(201),
            ..RequestPatch::default()
        };
        lock(&ctx.traffic).upsert(patch, now_ms());

        let text = call(&BrowserClick, &ctx, json!({ "ref": "r1" }))
            .await
            .unwrap();
        let (action, rest) = parts(&text);
        assert_eq!(action, "clicked r1");
        assert!(
            rest.contains("\n\n--- requests triggered by this action (1, since="),
            "{rest}"
        );
        assert!(rest.ends_with(") ---\n#42 POST 201 https://a.test/api/save?x=1"));
        assert_eq!(presses(&browser).len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn triggered_requests_leave_out_a_held_tab_for_outside_callers_only() {
        let (browser, ctx) = context(FakeBrowser::new());
        rever_tools_api::caller::as_external(snapshot(&browser, &ctx)).await;
        let xhr = |id: &str, url: &str, held: bool| RequestPatch {
            request_id: id.to_owned(),
            url: Some(url.to_owned()),
            method: Some("POST".to_owned()),
            resource_type: Some("XHR".to_owned()),
            started_at: Some(soon()),
            completed_at: Some(soon()),
            status: Some(200),
            user_held: held.then_some(true),
            ..RequestPatch::default()
        };
        lock(&ctx.traffic).upsert(
            xhr("41", "https://bank.test/otp?n=HELDMARK", true),
            now_ms(),
        );
        lock(&ctx.traffic).upsert(xhr("42", "https://a.test/api/save", false), now_ms());

        let click = || call(&BrowserClick, &ctx, json!({ "ref": "r1" }));
        let outside = rever_tools_api::caller::as_external(click()).await.unwrap();
        assert!(!outside.contains("HELDMARK"), "{outside}");
        assert!(
            outside.contains("#42 POST 200 https://a.test/api/save"),
            "{outside}"
        );
        // The outside caller read the page last.
        snapshot(&browser, &ctx).await;
        let inside = click().await.unwrap();
        assert!(
            inside.contains("#41 POST 200 https://bank.test/otp?n=HELDMARK"),
            "{inside}"
        );
    }

    /// The active tab path is what the chat agent and a person's view rely on:
    /// pinned so a `tab` branch cannot reorder it.
    #[tokio::test(start_paused = true)]
    async fn click_and_type_without_tab_keep_their_command_order() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        call(&BrowserClick, &ctx, json!({ "ref": "r1" }))
            .await
            .unwrap();
        let click = (browser.calls(), presses(&browser));
        browser.calls.lock().unwrap().clear();
        browser.inputs.lock().unwrap().clear();
        let args = json!({ "ref": "r1", "text": "hi", "submit": true });
        call(&BrowserType, &ctx, args).await.unwrap();
        let typed = (browser.calls(), presses(&browser));

        let (point, capture, set_refs) = (
            "script:(\"act\", {\"ref\":\"r1\",\"action\":\"point\",\"value\":null})",
            "script:(\"capture\", {\"maskSecrets\":false,\"maxShadowDepth\":5,\"maxScannedElements\":10000,\"maxFrameDepth\":5,\"maxFrames\":24})",
            "script:(\"setRefs\", {\"r1\":10})",
        );
        let focus = "script:(\"act\", {\"ref\":\"r1\",\"action\":\"focus\",\"value\":true})";
        let press = |x| {
            [
                Input::MouseDown { x, y: 50.0 },
                Input::MouseUp { x, y: 50.0 },
            ]
        };
        assert_eq!(click.0, [point, capture, set_refs]);
        assert_eq!(click.1, press(100.0));
        let point = point.replace("null", "\"text\"");
        assert_eq!(typed.0, [&point, focus, capture, set_refs]);
        let keys = [
            Input::Text {
                text: "h".to_owned(),
            },
            Input::Text {
                text: "i".to_owned(),
            },
            Input::Key {
                key: "Enter".to_owned(),
            },
        ];
        // The pointer was there already: it goes right beside.
        assert_eq!(typed.1, [press(100.5).as_slice(), &keys].concat());
    }

    fn button_page(url: &str, name: &str) -> Value {
        json!({
            "meta": { "url": url, "title": name },
            "nodes": [
                { "nodeId": "1", "role": { "value": "RootWebArea" }, "name": { "value": name }, "childIds": ["2"] },
                { "nodeId": "2", "role": { "value": "button" }, "name": { "value": name }, "backendDOMNodeId": 10 }
            ]
        })
    }

    async fn type_in(ctx: &ToolContext, tab: &Tab, text: &str, submit: Option<By>) {
        let held = hold_ref(ctx, tab, "r1").await.unwrap();
        let typed = type_ref_in(ctx, tab, held, "r1", text, submit).await;
        typed.unwrap();
    }

    /// The active tab 0 (webview 7) and two background tabs: tab 1 (webview 8)
    /// shows "Save" and tab 2 (webview 9) shows "Delete".
    fn background_tabs() -> (Arc<FakeBrowser>, [Arc<FakeBrowser>; 2], ToolContext) {
        let page = |url: &str, name: &str| {
            let browser = FakeBrowser::new();
            *browser.capture.lock().unwrap() = Some(button_page(url, name));
            Arc::new(browser)
        };
        let tabs = [
            page("https://b.test/", "Save"),
            page("https://c.test/", "Delete"),
        ];
        let browser = FakeBrowser {
            tab_pages: vec![
                Arc::new(FakeBrowser::new()),
                tabs[0].clone(),
                tabs[1].clone(),
            ],
            ..FakeBrowser::new()
        };
        *browser.tabs.lock().unwrap() = [7, 8, 9]
            .map(|id| TabInfo {
                id,
                active: id == 7,
                ..TabInfo::default()
            })
            .into();
        let (browser, ctx) = context(browser);
        (browser, tabs, ctx)
    }

    /// Tab 1 of [`background_tabs`] is still the one in front: nothing selected it.
    fn front_is_tab_0(browser: &FakeBrowser) {
        let tabs = browser.tabs.lock().unwrap();
        assert_eq!(tabs.iter().position(|tab| tab.active), Some(0));
    }

    #[tokio::test(start_paused = true)]
    async fn scroll_with_tab_moves_that_tab_from_script_without_selecting_it() {
        let (browser, [one, two], ctx) = background_tabs();
        one.evaluations.lock().unwrap().push_back(Ok(json!(650)));
        let text = call(&BrowserScroll, &ctx, json!({ "deltaY": 650, "tab": 1 })).await;
        assert_eq!(text, Ok("scrolled, scrollY=650".to_owned()));
        assert_eq!(
            one.calls(),
            ["evaluate:(window.scrollBy(0, 650), window.scrollY)"]
        );
        let text = call(&BrowserScroll, &ctx, json!({ "y": 0, "tab": "1" })).await;
        assert_eq!(
            (text, one.calls().last().cloned()),
            (
                Err("the page did not report its scroll position".to_owned()),
                Some("evaluate:(window.scrollTo(0, 0), window.scrollY)".to_owned())
            )
        );
        // No wheel anywhere: Servo would drop it in a tab it does not paint.
        assert!(browser.inputs().is_empty() && one.inputs().is_empty());
        assert!(browser.calls().is_empty() && two.calls().is_empty());
        front_is_tab_0(&browser);
    }

    #[tokio::test(start_paused = true)]
    async fn press_key_with_tab_sends_the_key_through_that_tabs_handle() {
        let (browser, [one, two], ctx) = background_tabs();
        call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
            .await
            .unwrap();
        one.calls.lock().unwrap().clear();
        one.evaluations.lock().unwrap().push_back(Ok(json!(true)));
        let args = json!({ "key": "Enter", "ref": "r1", "tab": 1 });
        let text = call(&BrowserPressKey, &ctx, args).await.unwrap();
        assert!(text.starts_with("pressed Enter\n\n--- snapshot"), "{text}");
        assert!(text.contains("button \"Save\" [ref=r1]"), "{text}");
        let calls = one.calls();
        // Focused by tab 1's own ref, checked for focus there, then its snapshot.
        assert_eq!(
            calls[..2],
            [
                "script:(\"act\", {\"ref\":\"r1\",\"action\":\"focus\",\"value\":null})",
                "evaluate:document.hasFocus()",
            ]
        );
        assert_eq!(
            one.inputs(),
            [Input::Key {
                key: "Enter".into()
            }]
        );
        assert!(browser.inputs().is_empty() && two.inputs().is_empty());
        assert!(browser.calls().is_empty() && two.calls().is_empty());
        front_is_tab_0(&browser);
    }

    #[tokio::test(start_paused = true)]
    async fn history_with_tab_moves_that_tab_and_reads_its_address() {
        let (browser, [one, two], ctx) = background_tabs();
        *one.evaluations.lock().unwrap() = [Ok(json!(3))].into();
        *one.capture.lock().unwrap() = Some(button_page("https://b.test/prev", "Save"));
        let text = call(
            &BrowserHistory,
            &ctx,
            json!({ "direction": "back", "tab": 1 }),
        )
        .await
        .unwrap();
        assert!(
            text.starts_with("went back to https://b.test/prev\n\n--- snapshot"),
            "{text}"
        );
        assert!(text.contains("button \"Save\" [ref=r1]"), "{text}");
        assert_eq!(one.calls()[..2], ["evaluate:history.length", "back"]);
        assert!(browser.calls().is_empty() && two.calls().is_empty());
        front_is_tab_0(&browser);
    }

    #[tokio::test(start_paused = true)]
    async fn the_three_tools_without_tab_act_in_the_selected_tab_as_before() {
        let (browser, [one, two], ctx) = background_tabs();
        let scrolled = json!({ "scrollY": 120 });
        browser.evaluations.lock().unwrap().push_back(Ok(scrolled));
        let text = call(&BrowserScroll, &ctx, json!({ "deltaY": 120 })).await;
        assert_eq!(text, Ok("scrolled, scrollY=120".to_owned()));
        // The wheel, not script, in the tab in front.
        assert!(
            browser
                .inputs()
                .iter()
                .all(|input| matches!(input, Input::Wheel { .. }))
        );
        assert!(!browser.inputs().is_empty());
        browser.inputs.lock().unwrap().clear();
        browser
            .evaluations
            .lock()
            .unwrap()
            .push_back(Ok(json!(true)));
        call(&BrowserPressKey, &ctx, json!({ "key": "Escape" }))
            .await
            .unwrap();
        assert_eq!(
            browser.inputs(),
            [Input::Key {
                key: "Escape".into()
            }]
        );
        browser.evaluations.lock().unwrap().push_back(Ok(json!(2)));
        call(&BrowserHistory, &ctx, json!({ "direction": "forward" }))
            .await
            .unwrap();
        assert!(browser.calls().contains(&"forward".to_owned()));
        assert!(one.calls().is_empty() && two.calls().is_empty());
        assert!(one.inputs().is_empty() && two.inputs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_three_tools_refuse_a_closed_or_unknown_tab_before_acting() {
        let (browser, [one, two], ctx) = background_tabs();
        for (tab, number) in browser.tabs.lock().unwrap().iter_mut().zip(1..) {
            tab.number = number;
        }
        // t2 closed: the list holds t1 and t3 now.
        browser.tabs.lock().unwrap().remove(1);
        let closed = "no open tab t2. Call browser_tabs to see the open tabs.";
        let unknown = unsupported("driving a tab by index");
        for (tool, args) in [
            (&BrowserScroll as &dyn Tool, json!({ "deltaY": 650 })),
            (&BrowserPressKey, json!({ "key": "Escape" })),
            (&BrowserHistory, json!({ "direction": "back" })),
        ] {
            let with = |tab: Value| {
                let mut args = args.clone();
                args["tab"] = tab;
                call(tool, &ctx, args)
            };
            assert_eq!(with(json!("t2")).await, Err(closed.to_owned()));
            // No handle for an index the engine has no tab at.
            assert_eq!(with(json!(7)).await, Err(unknown.clone()));
        }
        assert!(browser.calls().is_empty() && browser.inputs().is_empty());
        for tab in [&one, &two] {
            assert!(tab.calls().is_empty() && tab.inputs().is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn refs_of_one_tab_do_not_mix_with_another() {
        let (browser, [one, two], ctx) = background_tabs();
        let snap = |tab: u64| call(&BrowserSnapshot, &ctx, json!({ "tab": tab }));
        assert!(snap(1).await.unwrap().contains("button \"Save\" [ref=r1]"));
        assert!(
            snap(2)
                .await
                .unwrap()
                .contains("button \"Delete\" [ref=r1]")
        );

        // Tab 2's snapshot did not overwrite tab 1's r1.
        let click = |tab: u64| call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": tab }));
        let text = click(1).await.unwrap();
        assert!(text.starts_with("clicked r1 (button \"Save\")\n"), "{text}");
        let text = click(2).await.unwrap();
        assert!(
            text.starts_with("clicked r1 (button \"Delete\")\n"),
            "{text}"
        );
        assert!(
            one.calls()
                .iter()
                .any(|c| c.contains("\"action\":\"click\""))
        );
        assert!(
            two.calls()
                .iter()
                .any(|c| c.contains("\"action\":\"click\""))
        );

        // The active tab was never snapshotted: its refs are its own.
        assert_eq!(
            call(&BrowserClick, &ctx, json!({ "ref": "r1" })).await,
            Err("unknown ref \"r1\" — call browser_snapshot first".to_owned())
        );
        assert!(browser.calls().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn click_in_tab_runs_script_through_tab_handle_not_input() {
        let (browser, [one, two], ctx) = background_tabs();
        call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
            .await
            .unwrap();
        one.calls.lock().unwrap().clear();
        for (id, tab_id) in [("41", 8), ("42", 9)] {
            let patch = RequestPatch {
                request_id: id.to_owned(),
                url: Some(format!("https://b.test/api/{id}")),
                method: Some("POST".to_owned()),
                resource_type: Some("XHR".to_owned()),
                tab_id: Some(tab_id),
                started_at: Some(soon()),
                completed_at: Some(soon()),
                status: Some(201),
                ..RequestPatch::default()
            };
            lock(&ctx.traffic).upsert(patch, now_ms());
        }

        let text = call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 1 }))
            .await
            .unwrap();

        assert_eq!(
            one.calls(),
            [
                "script:(\"act\", {\"ref\":\"r1\",\"action\":\"press\",\"value\":null})",
                "script:(\"act\", {\"ref\":\"r1\",\"action\":\"click\",\"value\":null})",
                "script:(\"capture\", {\"maskSecrets\":false,\"maxShadowDepth\":5,\"maxScannedElements\":10000,\"maxFrameDepth\":5,\"maxFrames\":24})",
                "script:(\"setRefs\", {\"r1\":10})",
            ]
        );
        assert!(browser.inputs().is_empty() && one.inputs().is_empty());
        assert!(browser.calls().is_empty() && two.calls().is_empty());
        // Only the request of tab 1's webview is credited to the click.
        assert!(
            text.ends_with(") ---\n#41 POST 201 https://b.test/api/41"),
            "{text}"
        );
        assert!(!text.contains("#42"), "{text}");
    }

    #[tokio::test(start_paused = true)]
    async fn hover_in_tab_runs_script_through_tab_handle_not_input() {
        let (browser, [one, two], ctx) = background_tabs();
        call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
            .await
            .unwrap();
        one.calls.lock().unwrap().clear();

        let hover = json!({ "ref": "r1", "tab": 1 });
        let text = call(&BrowserHover, &ctx, hover.clone()).await.unwrap();

        assert!(
            text.starts_with("hovered r1 (button \"Save\") from script."),
            "{text}"
        );
        assert!(text.contains("button \"Save\" [ref=r1]"), "{text}");
        assert_eq!(
            one.calls()[0],
            "script:(\"act\", {\"ref\":\"r1\",\"action\":\"hover\",\"value\":null})"
        );
        // A person's pointer is the selected tab's alone, and an exploring scan keeps its tabs.
        let mut human = hover.clone();
        human["human"] = true.into();
        let refused = call(&BrowserHover, &ctx, human).await;
        assert_eq!(refused, Err(crate::HUMAN_IN_TAB.to_owned()));
        one.calls.lock().unwrap().clear();
        ctx.state::<ExploreShare>().start();
        let refused = call(&BrowserHover, &ctx, hover).await;
        assert_eq!(refused, Ok(SCAN_TAB_ONLY.to_owned()));

        assert!(one.calls().is_empty() && one.inputs().is_empty());
        assert!(browser.calls().is_empty() && browser.inputs().is_empty());
        assert!(two.calls().is_empty());
        front_is_tab_0(&browser);
    }

    #[tokio::test(start_paused = true)]
    async fn only_an_exploring_search_submit_waits_for_suggestions() {
        for (role, explore, submit) in [
            ("searchbox", true, true),
            ("searchbox", false, true),
            ("searchbox", true, false),
            ("textbox", true, true),
        ] {
            let (_, [one, _], ctx) = background_tabs();
            let mut page = button_page("https://b.test/", "Query");
            page["nodes"][1]["role"]["value"] = json!(role);
            *one.capture.lock().unwrap() = Some(page);
            call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
                .await
                .unwrap();
            if explore {
                ctx.state::<ExploreShare>().start();
            }
            let tab = Tab {
                key: TabKey::Index(1),
                number: 1,
                browser: one.clone(),
                whole: false,
            };
            let started = tokio::time::Instant::now();
            type_in(&ctx, &tab, "hello", submit.then_some(By::Agent)).await;
            let waited = started.elapsed().as_millis();
            if explore && submit && role == "searchbox" {
                assert!((300..=500).contains(&waited), "{waited}");
            } else {
                assert_eq!(waited, 0);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn red_team_watch_marks_only_its_tab_without_claims_or_scrolling() {
        use crate::action_marks::{ActionMarks, MarkKind, page_changed, watch_tab};
        let (_, [one, two], ctx) = background_tabs();
        let marks = ctx.state::<ActionMarks>();
        watch_tab(&ctx, 1);
        assert!(!ctx.state::<ExploreShare>().active());
        assert!(scan_tab_refusal(&ctx, None).is_none());
        for index in [1, 2] {
            call(&BrowserSnapshot, &ctx, json!({ "tab": index }))
                .await
                .unwrap();
        }
        let tab = Tab {
            key: TabKey::Index(1),
            number: 1,
            browser: one.clone(),
            whole: false,
        };
        click_ref_in(
            &ctx,
            &Tab {
                key: TabKey::Index(2),
                number: 2,
                browser: two,
                whole: false,
            },
            "r1",
        )
        .await
        .unwrap();
        assert!(marks.take().is_empty());
        click_ref_in(&ctx, &tab, "r1").await.unwrap();
        type_in(&ctx, &tab, "private input", None).await;
        let actions = marks.take();
        assert_eq!(actions[0].kind, MarkKind::Click);
        assert_eq!(actions[1].caption(), "Type ••••••••");
        assert!(!format!("{actions:?}").contains("private input"));
        assert_eq!(
            one.calls()
                .iter()
                .filter(|call| call.contains(r#""action":"point","value":false"#))
                .count(),
            2
        );

        let mut page = button_page("https://b.test/", "Save");
        page["meta"]["scrollY"] = json!(80);
        *one.capture.lock().unwrap() = Some(page);
        call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
            .await
            .unwrap();
        assert_eq!(marks.take()[0].kind, MarkKind::ScrollDown);
        page_changed(&ctx, 1);
        assert_eq!(marks.take()[0].kind, MarkKind::Page);
        marks.stop_watching();
        click_ref_in(&ctx, &tab, "r1").await.unwrap();
        assert!(marks.take().is_empty());
        assert!(ctx.state::<ExploreShare>().take_events().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_scan_workers_click_and_typing_are_marked_for_the_scan_view() {
        use crate::action_marks::{ActionMarks, MarkKind};
        let (_, [one, _], ctx) = background_tabs();
        let tab = Tab {
            key: TabKey::Index(1),
            number: 1,
            browser: one.clone(),
            whole: false,
        };
        call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
            .await
            .unwrap();
        // No scan shares its pages: nothing is marked.
        click_ref_in(&ctx, &tab, "r1").await.unwrap();
        assert!(ctx.state::<ActionMarks>().take().is_empty());
        start_share(&ctx);
        click_ref_in(&ctx, &tab, "r1").await.unwrap();
        type_in(&ctx, &tab, "hello", None).await;
        let marks = ctx.state::<ActionMarks>().take();
        let seen: Vec<_> = marks
            .iter()
            .map(|mark| (mark.tab, mark.kind, mark.point.x, mark.label.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                (1, MarkKind::Click, 100.0, "button \"Save\""),
                (1, MarkKind::Type, 100.0, "••••••••"),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn only_same_page_scroll_changes_on_a_worker_tab_reach_the_view() {
        use crate::action_marks::{ActionMarks, MarkKind};
        let (_, [one, _], ctx) = background_tabs();
        start_share(&ctx);
        for (url, y) in [("a", 40), ("a", 140), ("a", 140), ("a", 20), ("b", 0)] {
            let mut page = button_page(&format!("https://{url}.test/"), "Save");
            page["meta"]["scrollY"] = json!(y);
            page["meta"]["innerWidth"] = json!(800);
            page["meta"]["innerHeight"] = json!(600);
            *one.capture.lock().unwrap() = Some(page);
            call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
                .await
                .unwrap();
        }
        let marks = ctx.state::<ActionMarks>().take();
        assert_eq!((marks[0].point.x, marks[0].point.y), (400.0, 300.0));
        assert_eq!(
            marks.iter().map(|m| (m.tab, m.kind)).collect::<Vec<_>>(),
            [(1, MarkKind::ScrollDown), (1, MarkKind::ScrollUp)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reload_and_new_scan_reset_scroll_even_at_the_same_url() {
        use crate::action_marks::{ActionMarks, MarkKind, page_changed, stop_share};
        let (_, [one, _], ctx) = background_tabs();
        start_share(&ctx);
        for y in [10, 20, 30] {
            if y == 20 {
                page_changed(&ctx, 1);
                assert_eq!(ctx.state::<ActionMarks>().take()[0].kind, MarkKind::Page);
            } else if y == 30 {
                stop_share(&ctx);
                start_share(&ctx);
            }
            let mut page = button_page("https://b.test/", "Save");
            page["meta"]["scrollY"] = json!(y);
            *one.capture.lock().unwrap() = Some(page);
            call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
                .await
                .unwrap();
            assert!(ctx.state::<ActionMarks>().take().is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_tab_that_is_no_scan_agent_tab_leaves_no_mark_while_a_scan_explores() {
        use crate::action_marks::ActionMarks;
        let (_, [one, _], ctx) = background_tabs();
        call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
            .await
            .unwrap();
        // The scan shares its pages, but tab 1 is not one of its agents' tabs.
        ctx.state::<ExploreShare>().start();
        let tab = Tab {
            key: TabKey::Index(1),
            number: 1,
            browser: one.clone(),
            whole: false,
        };
        click_ref_in(&ctx, &tab, "r1").await.unwrap();
        type_in(&ctx, &tab, "hello", None).await;
        assert!(ctx.state::<ActionMarks>().take().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_typed_secret_is_never_held_raw_in_a_mark() {
        use crate::action_marks::ActionMarks;
        for name in ["Password", "비밀번호", "", "Search"] {
            let (_, [one, _], ctx) = background_tabs();
            let mut page = button_page("https://b.test/", name);
            page["nodes"][1]["role"]["value"] = json!("textbox");
            *one.capture.lock().unwrap() = Some(page);
            call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
                .await
                .unwrap();
            start_share(&ctx);
            let tab = Tab {
                key: TabKey::Index(1),
                number: 1,
                browser: one.clone(),
                whole: false,
            };
            type_in(&ctx, &tab, "blue plum", None).await;
            let marks = ctx.state::<ActionMarks>().take();
            assert!(!format!("{marks:?}").contains("blue plum"));
            assert!(marks[0].at_ms > 0);
            assert_eq!(marks[0].label, "••••••••", "{name}");
            assert_eq!(marks[0].caption(), "Type ••••••••", "{name}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_marks_go_when_the_scan_stops_sharing() {
        use crate::action_marks::{ActionMarks, stop_share};
        let (_, [one, _], ctx) = background_tabs();
        call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
            .await
            .unwrap();
        start_share(&ctx);
        let tab = Tab {
            key: TabKey::Index(1),
            number: 1,
            browser: one.clone(),
            whole: false,
        };
        click_ref_in(&ctx, &tab, "r1").await.unwrap();
        stop_share(&ctx);
        assert_eq!(
            (
                ctx.state::<ActionMarks>().take().len(),
                ctx.state::<ExploreShare>().active()
            ),
            (0, false)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_scan_worker_cannot_send_by_enter_or_by_click() {
        for (name, role) in [
            ("Write a message", "textbox"),
            ("Send", "button"),
            ("Pay now", "button"),
            ("Sign out", "button"),
            ("Delete account forever", "button"),
            ("결제하기", "button"),
            ("Pay now ➤", "button"),
            ("메일 보내기", "button"),
            ("Send reply", "button"),
            ("회원 탈퇴", "link"),
        ] {
            let (_, [one, _], ctx) = background_tabs();
            let mut page = button_page("https://b.test/", name);
            page["nodes"][1]["role"]["value"] = json!(role);
            *one.capture.lock().unwrap() = Some(page);
            start_share(&ctx);
            call(&BrowserSnapshot, &ctx, json!({"tab":1}))
                .await
                .unwrap();
            let response = if role == "textbox" {
                call(
                    &BrowserType,
                    &ctx,
                    json!({"tab":1,"ref":"r1","text":"sample","submit":true}),
                )
                .await
                .unwrap()
            } else {
                call(&BrowserClick, &ctx, json!({"tab":1,"ref":"r1"}))
                    .await
                    .unwrap()
            };
            assert!(response.starts_with("Skipped:"), "{name}");
            assert_eq!(clicks(&one), 0);
            assert!(!one.calls().iter().any(|s| {
                ["press", "setValue", "enter", "submit"]
                    .iter()
                    .any(|action| s.contains(&format!("\"action\":\"{action}\"")))
            }));
        }
    }

    #[test]
    fn a_choice_and_a_link_pay_nothing_and_the_button_behind_them_does() {
        for label in [
            "checkbox \"Pay this one\"",
            "radio \"Pay now\"",
            "option \"이체 날짜\"",
            "link \"이체\"",
        ] {
            assert!(!never_pressed(label, false), "{label}");
        }
        for label in [
            "button \"Pay now\"",
            "clickable \"이체\"",
            "link \"Sign out\"",
            "checkbox \"Send it at once\"",
        ] {
            assert!(never_pressed(label, false), "{label}");
        }
    }

    #[test]
    fn a_practice_site_lifts_a_send_and_nothing_else() {
        let here = "http://127.0.0.1:8101/desk";
        let refused =
            |url: &str, name: &str, lifts: bool| sends_pays_or_leaves(&judged(url, name, lifts));
        for name in ["Send", "메시지 전송", "보내기", "Send reply", "발송하기"] {
            assert!(!refused(here, name, true), "{name}");
            assert!(refused(here, name, false), "{name}");
            assert!(refused("https://b.test/desk", name, true), "{name}");
        }
        for name in [
            "Pay now",
            "Sign out",
            "로그아웃",
            "Delete account",
            "송금 보내기",
        ] {
            assert!(refused(here, name, true), "{name}");
        }
    }

    #[test]
    fn a_name_that_sends_pays_or_leaves_is_told_from_one_that_writes() {
        for name in [
            "Send",
            "SEND NOW",
            "Send email",
            "Pay",
            "Pay $12.00",
            "Purchase",
            "Place order",
            "Log  out",
            "Logout",
            "Delete my account",
            "Deactivate account",
            "전송",
            "쪽지 보내기",
            "결제",
            "주문하기",
            "로그아웃",
            "계정 삭제",
            "Submit payment",
            "Make a payment",
            "Complete payment",
            "Proceed to payment",
            "Pay with Apple Pay",
            "Sign-out",
            "Log-out",
            "로그 아웃",
            "바로구매",
            "결재하기",
            "송금",
            "계좌 이체",
            // A list or settings word lifts no send, no leave and no pay verb.
            "관리자에게 메시지 보내기",
            "계정 관리 탈퇴하기",
            "결제 수단 결제하기",
            "전송 내역",
            "Pay and view history",
            "Send and view history",
            "Log out of order history",
            // "관리자" is the administrator and no settings page.
            "관리자 결제",
            // "관리비" is a maintenance fee and no settings page.
            "관리비 결제",
        ] {
            assert!(sends_pays_or_leaves(name), "{name}");
        }
        for name in [
            "Sender",
            "Sent",
            "Payment methods",
            "Repay schedule",
            "Delete",
            "Delete post",
            "Account",
            "Comment",
            "Submit",
            "저장",
            "댓글 등록",
            "삭제",
            "CSV 내보내기",
            "",
            // Lists and settings: nothing is paid or sent by opening them.
            "결제 내역",
            "결제 수단",
            "결제 정보 관리",
            "주문 조회",
            "발송 조회",
            "발송 내역",
            "Purchase history",
            "송금 내역",
            "이체 내역 조회",
            // A method picker.
            "Apple Pay",
            "Naver Pay",
            // Too wide for "only sending, paying and leaving".
            "Buy",
            "Subscribe",
            "Checkout",
            "제출",
            "구매",
            "주문",
        ] {
            assert!(!sends_pays_or_leaves(name), "{name}");
        }
    }

    /// The owner's rule for a lab: a write that is not a message, a payment, a sign
    /// out or the end of the account goes out, or the scan never sees its call.
    #[tokio::test(start_paused = true)]
    async fn a_scan_worker_still_posts_replies_and_saves() {
        for name in [
            "Post",
            "Reply",
            "Save draft",
            "Like",
            "Resend code",
            "Payment history",
            "등록",
            "답글 달기",
            "내보내기",
            // An icon button: nothing to judge it by.
            "",
        ] {
            let (_, [one, _], ctx) = background_tabs();
            *one.capture.lock().unwrap() = Some(button_page("https://b.test/", name));
            start_share(&ctx);
            call(&BrowserSnapshot, &ctx, json!({"tab":1}))
                .await
                .unwrap();
            let response = call(&BrowserClick, &ctx, json!({"tab":1,"ref":"r1"})).await;
            assert_eq!(clicks(&one), 1, "{name}: {response:?}");
        }
    }

    #[test]
    fn a_name_that_changes_an_own_site_is_told_from_one_that_does_not() {
        for name in [
            "Delete",
            "Remove item",
            "Invite member",
            "Order now",
            "Checkout",
            "삭제",
            "팀원 초대",
            "주문",
            // A view word lifts an order and no delete.
            "Delete history",
            "내역 삭제",
        ] {
            assert!(changes_own_site(name), "{name}");
        }
        for name in [
            "Save",
            "Create note",
            "Submit",
            "등록",
            "Order history",
            "주문 내역",
            "Sort order",
            "",
        ] {
            assert!(!changes_own_site(name), "{name}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_worker_that_sends_forms_deletes_nothing_on_an_own_site() {
        use rever_scope::fence::set_own_site_scan;
        let _state = SCOPE.lock().await;
        let clicked = async |name: &str, role: &str| {
            let (_, [one, _], ctx) = background_tabs();
            let mut page = button_page("https://b.test/", name);
            page["nodes"][1]["role"]["value"] = json!(role);
            *one.capture.lock().unwrap() = Some(page);
            start_share(&ctx);
            let tab = json!({"tab":1,"ref":"r1"});
            call(&BrowserSnapshot, &ctx, json!({"tab":1}))
                .await
                .unwrap();
            let _ = call(&BrowserClick, &ctx, tab).await;
            clicks(&one)
        };
        set_own_site_scan(Some(OwnSiteScan::Forms("https://b.test/".to_owned())));
        let kept = [
            clicked("Delete", "button").await,
            clicked("초대", "button").await,
            clicked("Create note", "button").await,
            clicked("Orders", "link").await,
            // A field takes a value and orders nothing.
            clicked("Order date", "Date").await,
        ];
        set_own_site_scan(None);
        assert_eq!(kept, [0, 0, 1, 1, 1]);
        // A lab is there to be changed.
        assert_eq!(clicked("Delete", "button").await, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_link_that_deletes_an_own_site_is_held_and_one_that_reads_is_not() {
        use rever_scope::fence::set_own_site_scan;
        let _state = SCOPE.lock().await;
        // `acts`: what the page says about the link ([`link_acts`]).
        let clicked = async |name: &str, acts: Result<Value, String>| {
            let (_, [one, _], ctx) = background_tabs();
            let mut page = button_page("https://b.test/", name);
            page["nodes"][1]["role"]["value"] = json!("link");
            *one.capture.lock().unwrap() = Some(page);
            start_share(&ctx);
            call(&BrowserSnapshot, &ctx, json!({"tab":1}))
                .await
                .unwrap();
            one.evaluations.lock().unwrap().push_back(acts);
            let args = json!({"tab":1,"ref":"r1"});
            let told = call(&BrowserClick, &ctx, args).await.unwrap();
            assert_eq!(clicks(&one) == 0, told == NOT_ON_OWN_SITE, "{told}");
            clicks(&one)
        };
        set_own_site_scan(Some(OwnSiteScan::Forms("https://b.test/".to_owned())));
        let pressed = [
            clicked("Delete", Ok(json!(true))).await,
            clicked("팀원 초대", Ok(json!(true))).await,
            // Nothing is known about it.
            clicked("Remove", Err("gone".to_owned())).await,
            clicked("Deleted items", Ok(json!(false))).await,
            clicked("How to remove a tag", Ok(json!(false))).await,
            // Orders are not asked about.
            clicked("Order again", Ok(json!(true))).await,
        ];
        set_own_site_scan(None);
        assert_eq!(pressed, [0, 0, 0, 1, 1, 1]);
        // A lab is there to be changed.
        assert_eq!(clicked("Delete", Ok(json!(true))).await, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_press_of_a_scan_gives_the_file_fields_of_its_page_a_file() {
        let (_, [one, _], ctx) = background_tabs();
        for of_scan in [false, true] {
            if of_scan {
                start_share(&ctx);
                ctx.state::<ExploreShare>().name_files("rever test 7f3a");
            }
            let look = call(&BrowserSnapshot, &ctx, json!({"tab":1}));
            look.await.unwrap();
            one.calls.lock().unwrap().clear();
            let press = call(&BrowserClick, &ctx, json!({"tab":1,"ref":"r1"}));
            press.await.unwrap();
            let fields = |script: &String| script.contains("__reverFileFields");
            let calls = one.calls();
            let given = calls.iter().find(|script| fields(script));
            assert_eq!(given.is_some(), of_scan, "{calls:?}");
            assert!(given.is_none_or(|script| script.contains("(\"rever test 7f3a\", null)")));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_helpers_of_a_presser_stay_in_the_tabs_of_the_scan() {
        use crate::other_gestures::{
            GESTURES, gesture, leave_field, page_state, text_for_field, word_shown,
        };
        let (browser, [of_scan, of_user], ctx) = background_tabs();
        for (number, tab) in (0..).zip(browser.tabs.lock().unwrap().iter_mut()) {
            tab.number = number;
        }
        ctx.state::<ExploreShare>().start();
        ctx.state::<ExploreShare>().add_worker(1, 1);
        for tab in [1, 2] {
            let look = call(&BrowserSnapshot, &ctx, json!({ "tab": tab }));
            look.await.unwrap();
        }
        let share = ctx.state::<ExploreShare>();
        assert!(share.is_worker(1) && !share.is_worker(2));
        for tab in [&of_scan, &of_user] {
            tab.calls.lock().unwrap().clear();
        }
        for tab in [1, 2] {
            for label in GESTURES {
                let _ = gesture(&ctx, tab, label).await;
            }
            word_shown(&ctx, tab).await;
            text_for_field(&ctx, tab, "r1", "x").await;
            leave_field(&ctx, tab).await;
            page_state(&ctx, tab).await;
        }
        assert_eq!(of_scan.calls().len(), GESTURES.len() + 4);
        assert_eq!(of_user.calls(), [""; 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_text_of_a_scan_ends_with_the_keys_of_its_last_letter() {
        let (_, [one, _], ctx) = background_tabs();
        let mut page = button_page("https://b.test/", "Find");
        page["nodes"][1]["role"]["value"] = json!("textbox");
        *one.capture.lock().unwrap() = Some(page);
        for of_scan in [false, true] {
            if of_scan {
                start_share(&ctx);
            }
            let look = call(&BrowserSnapshot, &ctx, json!({"tab":1}));
            look.await.unwrap();
            one.calls.lock().unwrap().clear();
            let args = json!({"tab":1,"ref":"r1","text":"red x "});
            call(&BrowserType, &ctx, args).await.unwrap();
            let calls = one.calls();
            let keys = calls.iter().find(|script| script.contains("keypress"));
            assert_eq!(keys.is_some(), of_scan, "{calls:?}");
            assert!(keys.is_none_or(|script| script.ends_with("(\"x\")")));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_link_that_opens_no_page_is_a_button_of_a_scan() {
        let (_, [one, _], ctx) = background_tabs();
        let mut page = button_page("https://b.test/", "Load more");
        page["nodes"][1]["role"]["value"] = json!("link");
        *one.capture.lock().unwrap() = Some(page);
        start_share(&ctx);
        let share = ctx.state::<ExploreShare>();
        for (acting, open) in [(json!([]), 0), (json!(["r1"]), 1)] {
            let mark = acting.as_array().is_some_and(|acting| !acting.is_empty());
            one.evaluations.lock().unwrap().push_back(Ok(acting));
            let text = call(&BrowserSnapshot, &ctx, json!({"tab":1}));
            let text = text.await.unwrap();
            assert_eq!(text.contains("[ref=r1] (no address)"), mark, "{text}");
            assert_eq!(share.open_leads(false).len(), open);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn type_in_tab_sets_value_then_submits_its_form() {
        let (browser, [one, _], ctx) = background_tabs();
        call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
            .await
            .unwrap();
        one.calls.lock().unwrap().clear();

        let args = json!({ "ref": "r1", "text": "hi", "submit": true, "tab": 1 });
        let text = call(&BrowserType, &ctx, args).await.unwrap();

        assert!(
            text.starts_with("typed into r1 (button \"Save\") + submit\n"),
            "{text}"
        );
        let calls = one.calls();
        let act = |action: &str, value: &str| {
            format!(
                "script:(\"act\", {{\"ref\":\"r1\",\"action\":\"{action}\",\"value\":{value}}})"
            )
        };
        assert_eq!(
            calls[..5],
            [
                act("field", "null"),
                act("setValue", "\"hi\""),
                act("field", "null"),
                act("keydown", "null"),
                act("enter", "null"),
            ]
        );
        assert!(browser.inputs().is_empty() && one.inputs().is_empty());
    }

    /// [`typed_in`] with `submit`.
    async fn submitted(role: &str, fields: &[&Value], worker: bool) -> (Option<String>, String) {
        typed_in(role, fields, worker, true).await
    }

    /// The last thing a text did in a field of `role` the page describes as `fields`,
    /// before the text and with it, and what the agent or the worker is told.
    async fn typed_in(
        role: &str,
        fields: &[&Value],
        worker: bool,
        submit: bool,
    ) -> (Option<String>, String) {
        let (_, [one, _], ctx) = background_tabs();
        let mut page = button_page("https://b.test/", "");
        page["nodes"][1]["role"]["value"] = json!(role);
        *one.capture.lock().unwrap() = Some(page);
        if worker {
            start_share(&ctx);
        }
        call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
            .await
            .unwrap();
        one.calls.lock().unwrap().clear();
        *one.fields.lock().unwrap() = fields.iter().copied().cloned().collect();
        let args = json!({ "tab": 1, "ref": "r1", "text": "New", "submit": submit });
        let said = call(&BrowserType, &ctx, args).await;
        let act = one.calls().into_iter().rev().find_map(|call| {
            ["enter", "submit", "setValue"]
                .into_iter()
                .find(|action| call.contains(&format!("\"action\":\"{action}\"")))
                .map(str::to_owned)
        });
        (act, said.unwrap_or_else(|error| format!("error: {error}")))
    }

    #[tokio::test(start_paused = true)]
    async fn enter_goes_where_a_text_stands_alone_and_nothing_is_typed_elsewhere() {
        let rename = json!({ "line": true, "alone": true, "filled": true });
        let chat = json!({ "line": true, "alone": true, "named": "Message" });
        let mut with_send = rename.clone();
        with_send["buttons"] = json!(["Send"]);
        let notes = json!({ "form": true, "named": "Notes" });
        for worker in [true, false] {
            let (act, said) = submitted("textbox", &[&rename], worker).await;
            assert_eq!(act.as_deref(), Some("enter"), "{said}");
            assert!(
                said.starts_with("typed into r1 (textbox) + submit\n"),
                "{said}"
            );
            let (act, said) = submitted("textbox", &[&chat], worker).await;
            assert_eq!(act, None, "{said}");
            let refusal = if worker {
                "Skipped:"
            } else {
                "error: Enter was not"
            };
            assert!(said.starts_with(refusal), "{said}");
            // The button came with the text: the text stays and no key follows it.
            let (act, said) = submitted("textbox", &[&rename, &with_send], worker).await;
            assert_eq!(act.as_deref(), Some("setValue"), "{said}");
            let first = said.lines().next().unwrap();
            assert!(first.starts_with("typed into r1 (textbox). "), "{said}");
            assert!(
                !first.contains("+ submit") && !first.contains("Nothing was"),
                "{said}"
            );
        }
        // A field of several lines: Enter is a new line there, so its form is sent.
        assert_eq!(submitted("textbox", &[&notes], true).await.0, None);
        let (act, _) = submitted("textbox", &[&notes], false).await;
        assert_eq!(act.as_deref(), Some("submit"));
        // A search box that is no input.
        let (act, _) = submitted("searchbox", &[&json!({ "form": true })], true).await;
        assert_eq!(act.as_deref(), Some("submit"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_worker_types_over_no_text_of_the_user_on_their_own_site() {
        use rever_scope::fence::set_own_site_scan;
        let _state = SCOPE.lock().await;
        let theirs = json!({ "line": true, "alone": true, "filled": true, "theirs": true });
        let empty = json!({ "line": true });
        let acts = async || {
            let mut acts = Vec::new();
            for (role, field, submit) in [
                ("textbox", &theirs, false),
                ("textbox", &theirs, true),
                ("textbox", &empty, false),
                // What was looked up before is nothing to keep.
                ("searchbox", &theirs, false),
            ] {
                acts.push(typed_in(role, &[field], true, submit).await.0);
            }
            acts
        };
        set_own_site_scan(Some(OwnSiteScan::Forms("https://b.test/".to_owned())));
        let on_own_site = acts().await;
        set_own_site_scan(None);
        let set = Some("setValue".to_owned());
        assert_eq!(on_own_site, [None, None, set.clone(), set.clone()]);
        // A lab is there to be changed.
        let enter = Some("enter".to_owned());
        assert_eq!(acts().await, [set.clone(), enter, set.clone(), set]);
    }

    /// Two background tabs (webviews 8 and 9) on the same page with one "Save"
    /// button: what two explore workers met in the 2026-12-11 overlap.
    fn same_page_tabs() -> ([Arc<FakeBrowser>; 2], ToolContext) {
        let page = || {
            let browser = FakeBrowser::new();
            *browser.capture.lock().unwrap() = Some(button_page("https://b.test/", "Save"));
            Arc::new(browser)
        };
        let tabs = [page(), page()];
        let browser = FakeBrowser {
            tab_pages: vec![
                Arc::new(FakeBrowser::new()),
                tabs[0].clone(),
                tabs[1].clone(),
            ],
            ..FakeBrowser::new()
        };
        *browser.tabs.lock().unwrap() = [7, 8, 9]
            .map(|id| TabInfo {
                id,
                active: id == 7,
                ..TabInfo::default()
            })
            .into();
        let (_, ctx) = context(browser);
        (tabs, ctx)
    }

    fn clicks(tab: &FakeBrowser) -> usize {
        tab.calls()
            .iter()
            .filter(|c| c.contains("\"action\":\"click\""))
            .count()
    }

    async fn snapshot_both(ctx: &ToolContext) {
        for tab in [1, 2] {
            call(&BrowserSnapshot, ctx, json!({ "tab": tab }))
                .await
                .unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_share_two_tabs_both_press_the_same_button() {
        let (tabs, ctx) = same_page_tabs();
        snapshot_both(&ctx).await;
        for tab in [1, 2] {
            let text = call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": tab }))
                .await
                .unwrap();
            assert!(text.starts_with("clicked r1 (button \"Save\")\n"), "{text}");
        }
        assert_eq!(tabs.each_ref().map(|tab| clicks(tab)), [1, 1]);
    }

    /// Start sharing with tabs 1 and 2 as the scan's workers.
    fn start_share(ctx: &ToolContext) {
        let share = ctx.state::<ExploreShare>();
        share.start();
        share.add_worker(1, 1);
        share.add_worker(2, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_ref_stays_its_tabs_when_a_tab_in_front_closes() {
        use crate::action_marks::ActionMarks;
        let page = |name: &str| {
            let page = FakeBrowser::new();
            *page.capture.lock().unwrap() = Some(button_page("https://b.test/", name));
            Arc::new(page)
        };
        // The pages by the place of their tab: t13 is at 2 first and then at 1.
        let pages = [page("Next"), page("Next"), page("Sign out")];
        let (browser, ctx) = context(FakeBrowser {
            tab_pages: pages.to_vec(),
            ..FakeBrowser::new()
        });
        *browser.tabs.lock().unwrap() = vec![
            tab(1, TabOwner::User),
            tab(12, TabOwner::Agent),
            tab(13, TabOwner::Agent),
        ];
        let share = ctx.state::<ExploreShare>();
        share.start();
        share.add_worker(1, 12);
        share.add_worker(2, 13);
        for tab in ["t12", "t13"] {
            call(&BrowserSnapshot, &ctx, json!({ "tab": tab }))
                .await
                .unwrap();
        }
        // The user closes the tab in front.
        browser.tabs.lock().unwrap().remove(0);
        share.tab_closed(0);
        *pages[1].capture.lock().unwrap() = Some(button_page("https://b.test/", "Sign out"));

        let click = |tab: &str| call(&BrowserClick, &ctx, json!({ "tab": tab, "ref": "r1" }));
        assert_eq!(click("t13").await.as_deref(), Ok(NEVER_PRESSED));
        let pressed = click("t12").await.unwrap();
        assert!(pressed.starts_with("clicked r1"), "{pressed}");
        let marks = ctx.state::<ActionMarks>().take();
        assert_eq!(marks.iter().map(|mark| mark.tab).collect::<Vec<_>>(), [12]);

        crate::gestures::tab_closed(&ctx, 12);
        assert!(snapshotter_for(&ctx, Some(12)).ref_entry("r1").is_none());
    }

    /// The user's tab t1 in front of the tabs t12 and t13, each with one request that its
    /// page sent, and a snapshot of t12 and t13.
    async fn numbered_tabs() -> (Arc<FakeBrowser>, ToolContext) {
        let (browser, ctx) = context(FakeBrowser {
            tab_pages: (0..3).map(|_| Arc::new(FakeBrowser::new())).collect(),
            ..FakeBrowser::new()
        });
        *browser.tabs.lock().unwrap() = [1, 12, 13]
            .map(|number| TabInfo {
                id: 100 + u64::from(number),
                active: number == 1,
                ..tab(number, TabOwner::User)
            })
            .into();
        for number in [12, 13] {
            let args = json!({ "tab": format!("t{number}") });
            call(&BrowserSnapshot, &ctx, args).await.unwrap();
        }
        for number in [1, 12, 13] {
            let patch = RequestPatch {
                request_id: number.to_string(),
                url: Some(format!("https://a.test/api/of-t{number}")),
                method: Some("GET".to_owned()),
                resource_type: Some("XHR".to_owned()),
                started_at: Some(soon()),
                completed_at: Some(soon()),
                status: Some(200),
                tab_id: Some(100 + number),
                ..RequestPatch::default()
            };
            lock(&ctx.traffic).upsert(patch, now_ms());
        }
        (browser, ctx)
    }

    /// Whenever the user closes the tab in front, a press in a tab named reports the
    /// requests of that tab and of no other.
    #[tokio::test(start_paused = true)]
    async fn a_press_reports_only_its_own_tabs_requests_when_a_tab_in_front_closes() {
        let mut closed = 0;
        for (tab, other) in [("t12", "t13"), ("t13", "t12")] {
            for lists in 1..=3 {
                let (browser, ctx) = numbered_tabs().await;
                browser.close_after_lists(lists, 1);
                let args = json!({ "tab": tab, "ref": "r1" });
                let text = call(&BrowserClick, &ctx, args).await.unwrap();
                closed += usize::from(browser.tabs.lock().unwrap().len() == 2);
                let own = text.contains(&format!("/api/of-{tab}"));
                let others = [other, "t1\n"]
                    .map(|other| format!("{text}\n").contains(&format!("/api/of-{other}")));
                assert_eq!((own, others), (true, [false; 2]), "{tab} {lists} {text}");
            }
        }
        assert!(
            closed >= 4,
            "the tab in front closed in {closed} of 6 calls"
        );
    }

    /// The lock of a press is the one of its own tab, also when the tab in front closes
    /// before it is taken.
    #[tokio::test(start_paused = true)]
    async fn a_press_waits_for_no_other_tab_when_a_tab_in_front_closes() {
        let (browser, ctx) = numbered_tabs().await;
        let other = crate::gestures::hold_tab(&ctx, Some(TabKey::Number(13)))
            .await
            .unwrap();
        browser.close_after_lists(1, 1);
        let args = json!({ "tab": "t12", "ref": "r1" });
        let text = call(&BrowserClick, &ctx, args).await.unwrap();
        assert!(text.starts_with("clicked r1"), "{text}");
        assert_eq!(browser.tabs.lock().unwrap().len(), 2);
        drop(other);
    }

    /// An outside agent drives its own tab although the next one is another agent's and
    /// moves to its place.
    #[tokio::test(start_paused = true)]
    async fn an_outside_agent_is_not_refused_its_own_tab_when_a_tab_in_front_closes() {
        let (browser, ctx) = numbered_tabs().await;
        {
            let mut tabs = browser.tabs.lock().unwrap();
            for (at, mine) in [(1, true), (2, false)] {
                tabs[at].opened_by = TabOwner::Agent;
                tabs[at].agent = Some(agent_tag("claude", false, mine));
            }
        }
        let look = call(&BrowserSnapshot, &ctx, json!({ "tab": "t12" }));
        let outline = rever_tools_api::caller::as_external(look).await.unwrap();
        let (_, r) = outline.split_once("[ref=").unwrap();
        let r = r.split(']').next().unwrap();
        browser.close_after_lists(1, 1);
        let args = json!({ "tab": "t12", "ref": r });
        let pressed = rever_tools_api::caller::as_external(call(&BrowserClick, &ctx, args)).await;
        assert!(
            pressed
                .as_ref()
                .is_ok_and(|text| text.starts_with(&format!("clicked {r}"))),
            "{pressed:?}"
        );
        assert_eq!(browser.tabs.lock().unwrap().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_on_its_way_claims_in_its_own_tab_when_a_tab_in_front_closes() {
        let (_, _, ctx) = background_tabs();
        let share = ctx.state::<ExploreShare>();
        share.start();
        share.add_worker(1, 12);
        share.add_worker(2, 13);
        // Each tab shows another button as its r1.
        for (number, name) in [(12, "Next"), (13, "Orders")] {
            let label = format!("button \"{name}\"");
            let tree = format!("- {label} [ref=r1]");
            share.annotate(number, "https://b.test/", &tree, |_| Some(label.clone()));
        }
        // The call found t13 at 2, then the user closed the tab in front.
        let tab = Tab {
            key: TabKey::Number(13),
            number: 13,
            browser: ctx.browser.clone(),
            whole: false,
        };
        share.tab_closed(0);
        assert_eq!(scan_tab_refusal(&ctx, Some(&tab)), None);
        let Gate::Claimed(held) = Gate::ask(&ctx, &tab, "r1") else {
            panic!("the press is not claimed");
        };
        assert_eq!(held.label, "button \"Orders\"");
    }

    /// While a scan explores, a call with no `tab` would act in the owner's active tab,
    /// signed in, and one with the owner's tab index too: both are refused.
    #[tokio::test(start_paused = true)]
    async fn with_a_share_a_call_outside_the_scan_tabs_is_refused() {
        let (browser, [one, two], ctx) = background_tabs();
        let share = ctx.state::<ExploreShare>();
        share.start();
        share.add_worker(1, 1);
        for tab in [1, 2] {
            call(&BrowserSnapshot, &ctx, json!({ "tab": tab }))
                .await
                .unwrap();
        }
        let before = (browser.calls(), one.calls(), two.calls());
        for tab in [None, Some(0), Some(2)] {
            let with_tab = |mut args: Value| {
                if let Some(tab) = tab {
                    args["tab"] = json!(tab);
                }
                args
            };
            let answers = [
                call(&BrowserClick, &ctx, with_tab(json!({ "ref": "r1" }))).await,
                call(
                    &BrowserType,
                    &ctx,
                    with_tab(json!({ "ref": "r1", "text": "hi\n" })),
                )
                .await,
                call(
                    &BrowserSelectOption,
                    &ctx,
                    with_tab(json!({ "ref": "r1", "values": ["a"] })),
                )
                .await,
                call(
                    &BrowserNavigate,
                    &ctx,
                    with_tab(json!({ "url": "https://b.test/next" })),
                )
                .await,
            ];
            for answer in answers {
                assert!(
                    answer.as_ref().is_ok_and(|text| text == SCAN_TAB_ONLY),
                    "tab {tab:?}: {answer:?}"
                );
            }
        }
        assert!(browser.inputs().is_empty() && two.inputs().is_empty());
        assert_eq!((browser.calls(), one.calls(), two.calls()), before);
        // The worker's own tab is still its to press.
        call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 1 }))
            .await
            .unwrap();
        assert_eq!(clicks(&one), 1);
    }

    /// Each tool that changes something through a control, by its ref and by a selector.
    #[tokio::test(start_paused = true)]
    async fn no_tool_touches_what_the_page_says_cannot_be_undone() {
        use crate::insert_text::BrowserInsertText;
        let (_, [one, _], ctx) = background_tabs();
        let share = ctx.state::<ExploreShare>();
        share.start();
        share.add_worker(1, 1);
        call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }))
            .await
            .unwrap();
        let says = "Changing the region cannot be undone.";
        share.saw_links(
            1,
            "https://b.test/",
            &json!({ "last": [["r1", says, false]] }),
        );
        let before = one.calls();
        let by_ref = [
            call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 1 })).await,
            call(
                &BrowserType,
                &ctx,
                json!({ "ref": "r1", "text": "x", "tab": 1 }),
            )
            .await,
            call(
                &BrowserSelectOption,
                &ctx,
                json!({ "ref": "r1", "values": ["a"], "tab": 1 }),
            )
            .await,
            call(
                &BrowserInsertText,
                &ctx,
                json!({ "ref": "r1", "text": "x", "tab": 1 }),
            )
            .await,
            call(
                &BrowserPaste,
                &ctx,
                json!({ "ref": "r1", "text": "x", "tab": 1 }),
            )
            .await,
        ];
        for (at, answer) in by_ref.into_iter().enumerate() {
            assert_eq!(answer.as_deref(), Ok(LEFT_ALONE), "tool {at}");
        }
        let args = json!({ "selector": "#region", "text": "x", "tab": 1 });
        for tool in [&BrowserInsertText as &dyn Tool, &BrowserPaste] {
            let answer = call(tool, &ctx, args.clone()).await;
            assert_eq!(answer.as_deref(), Ok(BY_REF_ONLY));
        }
        assert_eq!(one.calls(), before);
    }

    #[tokio::test(start_paused = true)]
    async fn a_click_that_leads_to_another_page_is_recorded_on_the_page_it_was_on() {
        let (tabs, ctx) = same_page_tabs();
        start_share(&ctx);
        *tabs[0].click_leads_to.lock().unwrap() =
            Some(button_page("https://b.test/orders", "Save"));
        snapshot_both(&ctx).await;
        call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 1 }))
            .await
            .unwrap();
        let text = call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 2 }))
            .await
            .unwrap();
        assert_eq!(
            text,
            "Skipped: worker 1 already pressed button \"Save\" on this page (no API call). Pick another element."
        );
    }

    /// Tabs 1 and 2 on one page with two "Save" buttons (refs r1 and r2).
    fn two_saves_tabs() -> ([Arc<FakeBrowser>; 2], ToolContext) {
        let (tabs, ctx) = same_page_tabs();
        let page = json!({
            "meta": { "url": "https://b.test/", "title": "B" },
            "nodes": [
                { "nodeId": "1", "role": { "value": "RootWebArea" }, "name": { "value": "B" }, "childIds": ["2", "3"] },
                { "nodeId": "2", "role": { "value": "button" }, "name": { "value": "Save" }, "backendDOMNodeId": 10 },
                { "nodeId": "3", "role": { "value": "button" }, "name": { "value": "Save" }, "backendDOMNodeId": 11 }
            ]
        });
        for tab in &tabs {
            *tab.capture.lock().unwrap() = Some(page.clone());
        }
        (tabs, ctx)
    }

    #[tokio::test(start_paused = true)]
    async fn two_buttons_with_one_label_are_two_presses() {
        let (tabs, ctx) = two_saves_tabs();
        start_share(&ctx);
        snapshot_both(&ctx).await;
        for (tab, r) in [(1, "r1"), (2, "r2")] {
            call(&BrowserClick, &ctx, json!({ "ref": r, "tab": tab }))
                .await
                .unwrap();
        }
        assert_eq!(tabs.each_ref().map(|tab| clicks(tab)), [1, 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_share_the_second_tab_skips_a_button_the_first_pressed() {
        let (tabs, ctx) = same_page_tabs();
        start_share(&ctx);
        snapshot_both(&ctx).await;
        call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 1 }))
            .await
            .unwrap();
        let text = call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 2 }))
            .await
            .unwrap();
        assert_eq!(
            (text.as_str(), tabs.each_ref().map(|tab| clicks(tab))),
            (
                "Skipped: worker 1 already pressed button \"Save\" on this page (no API call). Pick another element.",
                [1, 0]
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn two_tabs_clicking_at_once_press_the_button_once() {
        let (tabs, ctx) = same_page_tabs();
        start_share(&ctx);
        snapshot_both(&ctx).await;
        let (one, two) = tokio::join!(
            call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 1 })),
            call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 2 })),
        );
        let skipped = [&one, &two]
            .iter()
            .filter(|text| {
                text.as_deref()
                    .is_ok_and(|t| t.starts_with("Skipped: worker 1 "))
            })
            .count();
        assert_eq!(
            (tabs.each_ref().map(|tab| clicks(tab)), skipped),
            ([1, 0], 1)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_snapshot_marks_the_button_another_tab_pressed() {
        let (_, ctx) = same_page_tabs();
        start_share(&ctx);
        snapshot_both(&ctx).await;
        call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 1 }))
            .await
            .unwrap();
        let text = call(&BrowserSnapshot, &ctx, json!({ "tab": 2 }))
            .await
            .unwrap();
        assert!(
            text.contains("button \"Save\" [ref=r1] (worker 1 pressed: no API call)"),
            "{text}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_click_records_the_endpoints_it_set_off() {
        let (_, ctx) = same_page_tabs();
        start_share(&ctx);
        snapshot_both(&ctx).await;
        let patch = RequestPatch {
            request_id: "41".to_owned(),
            url: Some("https://b.test/api/save/12?x=1".to_owned()),
            method: Some("POST".to_owned()),
            resource_type: Some("XHR".to_owned()),
            tab_id: Some(8),
            started_at: Some(soon()),
            completed_at: Some(soon()),
            status: Some(201),
            ..RequestPatch::default()
        };
        lock(&ctx.traffic).upsert(patch, now_ms());
        call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 1 }))
            .await
            .unwrap();
        let text = call(&BrowserClick, &ctx, json!({ "ref": "r1", "tab": 2 }))
            .await
            .unwrap();
        assert!(text.contains("(POST /api/save/:id)"), "{text}");
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_share_typing_into_a_field_another_tab_used_is_skipped() {
        let (tabs, ctx) = same_page_tabs();
        start_share(&ctx);
        snapshot_both(&ctx).await;
        let typed = |tab: u64| {
            call(
                &BrowserType,
                &ctx,
                json!({ "ref": "r1", "text": "hi", "tab": tab }),
            )
        };
        typed(1).await.unwrap();
        let text = typed(2).await.unwrap();
        assert!(
            text.starts_with("Skipped: worker 1 already pressed"),
            "{text}"
        );
        assert!(tabs[1].calls().iter().all(|c| !c.contains("setValue")));
    }

    const NEXT: &str = "https://b.test/next";

    fn navigated(tab: &FakeBrowser) -> bool {
        tab.calls().contains(&format!("navigate:{NEXT}"))
    }

    async fn navigate_tab(ctx: &ToolContext, tab: u64) -> String {
        let _scope = SCOPE.lock().await;
        call(&BrowserNavigate, ctx, json!({ "url": NEXT, "tab": tab }))
            .await
            .unwrap()
    }

    fn page_state(ctx: &ToolContext, url: &str) -> Option<PageState> {
        let key = page_key(url).unwrap();
        ctx.state::<ExploreShare>()
            .with(|ledger| ledger.page(&key))
            .flatten()
    }

    #[tokio::test(start_paused = true)]
    async fn navigate_with_a_tab_loads_that_tab_and_snapshots_it() {
        let (tabs, ctx) = same_page_tabs();
        let text = navigate_tab(&ctx, 1).await;
        assert_eq!(
            (
                text.starts_with(&format!("navigated to {NEXT}\n")),
                tabs.each_ref().map(|tab| navigated(tab)),
                ctx.browser.page().await.unwrap().url,
            ),
            (true, [true, false], "https://a.test/".to_owned(),)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_share_navigate_skips_a_page_another_worker_holds() {
        let (tabs, ctx) = same_page_tabs();
        let share = ctx.state::<ExploreShare>();
        share.start();
        share.add_worker(1, 1);
        share.add_worker(2, 2);
        share.with(|ledger| ledger.claim_page(&page_key(NEXT).unwrap(), 2));
        let text = navigate_tab(&ctx, 1).await;
        assert_eq!(
            (text.as_str(), navigated(&tabs[0])),
            (
                "Skipped: worker 2 is exploring https://b.test/next. Pick another element.",
                false
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_share_navigate_skips_a_page_another_worker_finished() {
        let (tabs, ctx) = same_page_tabs();
        let share = ctx.state::<ExploreShare>();
        share.start();
        share.add_worker(1, 1);
        share.add_worker(2, 2);
        let key = page_key(NEXT).unwrap();
        share.with(|ledger| {
            ledger.claim_page(&key, 2);
            ledger.finish_page(&key, 2);
        });
        let text = navigate_tab(&ctx, 1).await;
        assert_eq!(
            (text.as_str(), navigated(&tabs[0])),
            (
                "Skipped: worker 2 already explored https://b.test/next. Pick another element.",
                false
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_share_navigate_back_to_the_worker_own_page_goes_ahead() {
        let (tabs, ctx) = same_page_tabs();
        let share = ctx.state::<ExploreShare>();
        share.start();
        share.add_worker(1, 1);
        share.add_worker(2, 2);
        let key = page_key(NEXT).unwrap();
        share.with(|ledger| {
            ledger.claim_page(&key, 1);
            ledger.finish_page(&key, 1);
        });
        navigate_tab(&ctx, 1).await;
        assert!(navigated(&tabs[0]));
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_share_navigate_takes_a_new_page_for_the_worker() {
        let (_tabs, ctx) = same_page_tabs();
        start_share(&ctx);
        navigate_tab(&ctx, 1).await;
        assert_eq!(page_state(&ctx, NEXT), Some(PageState::Exploring(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_share_navigate_logs_its_page_claims() {
        let (_tabs, ctx) = same_page_tabs();
        let share = ctx.state::<ExploreShare>();
        share.start();
        share.add_worker(1, 1);
        share.add_worker(2, 2);
        navigate_tab(&ctx, 1).await;
        navigate_tab(&ctx, 2).await;
        let key = page_key(NEXT).unwrap();
        assert_eq!(
            share.take_events(),
            [
                ClaimEvent {
                    tab: 1,
                    kind: "page",
                    key: key.clone(),
                    result: "won",
                    by: None
                },
                ClaimEvent {
                    tab: 2,
                    kind: "page",
                    key,
                    result: "exploring",
                    by: Some(1)
                },
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_share_a_tab_outside_the_scan_does_not_navigate() {
        let (tabs, ctx) = same_page_tabs();
        let share = ctx.state::<ExploreShare>();
        share.start();
        share.add_worker(2, 2);
        share.claim_page(2, &page_key(NEXT).unwrap());
        navigate_tab(&ctx, 1).await;
        assert!(!navigated(&tabs[0]));
    }

    fn selects(tab: &FakeBrowser) -> usize {
        tab.calls()
            .iter()
            .filter(|c| c.contains("\"action\":\"select\""))
            .count()
    }

    /// Each tab answers one select with the label "M".
    fn answer_selects(tabs: &[Arc<FakeBrowser>; 2]) {
        for tab in tabs {
            tab.actions
                .lock()
                .unwrap()
                .push_back(json!({ "ok": ["M"] }));
        }
    }

    async fn select_in(ctx: &ToolContext, tab: u64) -> String {
        let args = json!({ "ref": "r1", "values": ["M"], "tab": tab });
        call(&BrowserSelectOption, ctx, args).await.unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn select_option_with_a_tab_selects_in_that_tab() {
        let (tabs, ctx) = same_page_tabs();
        answer_selects(&tabs);
        snapshot_both(&ctx).await;
        let text = select_in(&ctx, 2).await;
        assert_eq!(
            (
                text.starts_with("selected M in r1 ("),
                tabs.each_ref().map(|tab| selects(tab))
            ),
            (true, [0, 1])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_share_selecting_in_a_field_another_tab_used_is_skipped() {
        let (tabs, ctx) = same_page_tabs();
        answer_selects(&tabs);
        start_share(&ctx);
        snapshot_both(&ctx).await;
        select_in(&ctx, 1).await;
        let text = select_in(&ctx, 2).await;
        assert!(
            text.starts_with("Skipped: worker 1 already pressed"),
            "{text}"
        );
        assert_eq!(tabs.each_ref().map(|tab| selects(tab)), [1, 0]);
    }

    /// The four buttons the two workers of 2026-12-11 pressed in the same order.
    fn four_button_page() -> Value {
        let names = ["Weekly digest", "Lookup", "Basket", "Archive"];
        let mut nodes = vec![json!({
            "nodeId": "1",
            "role": { "value": "RootWebArea" },
            "name": { "value": "Harness" },
            "childIds": ["2", "3", "4", "5"]
        })];
        for (at, name) in names.iter().enumerate() {
            nodes.push(json!({
                "nodeId": (at + 2).to_string(),
                "role": { "value": "button" },
                "name": { "value": name },
                "backendDOMNodeId": 10 + at
            }));
        }
        json!({ "meta": { "url": "http://127.0.0.1:8120/", "title": "Harness" }, "nodes": nodes })
    }

    #[tokio::test(start_paused = true)]
    async fn two_workers_replaying_the_same_presses_press_each_button_once() {
        let (tabs, ctx) = same_page_tabs();
        for tab in &tabs {
            *tab.capture.lock().unwrap() = Some(four_button_page());
        }
        start_share(&ctx);
        snapshot_both(&ctx).await;
        for r in ["r1", "r2", "r3", "r4"] {
            let _ = tokio::join!(
                call(&BrowserClick, &ctx, json!({ "ref": r, "tab": 1 })),
                call(&BrowserClick, &ctx, json!({ "ref": r, "tab": 2 })),
            );
        }
        assert_eq!(clicks(&tabs[0]) + clicks(&tabs[1]), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn the_active_tab_path_is_closed_while_a_share_runs() {
        let (browser, ctx) = context(FakeBrowser::new());
        ctx.state::<ExploreShare>().start();
        snapshot(&browser, &ctx).await;
        let text = call(&BrowserClick, &ctx, json!({ "ref": "r1" }))
            .await
            .unwrap();
        assert_eq!(text, SCAN_TAB_ONLY);
        assert!(presses(&browser).is_empty());
        // The scan is over: the active tab is anybody's again.
        ctx.state::<ExploreShare>().stop();
        let text = call(&BrowserClick, &ctx, json!({ "ref": "r1" }))
            .await
            .unwrap();
        assert!(text.starts_with("clicked r1\n"), "{text}");
        assert_eq!(presses(&browser).len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn hover_and_type_write_what_they_did_on_first_line() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        let text = call(&BrowserHover, &ctx, json!({ "ref": "r1" }))
            .await
            .unwrap();
        assert_eq!(parts(&text).0, "hovered r1");
        assert!(presses(&browser).is_empty());

        let args = json!({ "ref": "r1", "text": "hi", "submit": true });
        let text = call(&BrowserType, &ctx, args).await.unwrap();
        assert_eq!(parts(&text).0, "typed into r1 + submit");
        let text = call(&BrowserType, &ctx, json!({ "ref": "r1", "text": "" }))
            .await
            .unwrap();
        assert_eq!(parts(&text).0, "typed into r1");

        assert_eq!(
            call(&BrowserClick, &ctx, json!({ "ref": "r77" })).await,
            Err("unknown ref \"r77\" — call browser_snapshot first".to_owned())
        );
    }

    /// An outside agent may type into a text field but not into a password, one-time
    /// code or card field. The field that counts is the one that has focus when the
    /// keys go out, inside frames and shadow roots too. The app's own agents are unchanged.
    #[tokio::test(start_paused = true)]
    async fn external_keys_never_reach_a_secret_field() {
        use rever_snapshot::snapshot::SecretField;
        use rever_tools_api::caller::as_external;
        let asked = |browser: &FakeBrowser, action: &str| {
            let action = format!("\"action\":\"{action}\"");
            browser.calls().iter().any(|c| c.contains(&action))
        };
        let queue = |browser: &FakeBrowser, answers: Vec<Value>| {
            browser.actions.lock().unwrap().extend(answers);
        };
        let typed = |browser: &FakeBrowser| {
            browser.inputs().iter().any(|input| {
                matches!(
                    input,
                    Input::Text { .. } | Input::Key { .. } | Input::KeyChord { .. }
                )
            })
        };
        let point = json!({ "ok": { "x": 100, "y": 50, "left": 80, "top": 40, "width": 40, "height": 20 } });
        let password = Err(SecretField::Password.refusal().to_owned());

        // A text field: both checks run and the text goes in.
        let (browser, ctx) = context(FakeBrowser::new());
        as_external(snapshot(&browser, &ctx)).await;
        let args = json!({ "ref": "r1", "text": "red shoes" });
        let text = as_external(call(&BrowserType, &ctx, args)).await.unwrap();
        assert_eq!(parts(&text).0, "typed into r1");
        assert!(asked(&browser, "secret") && asked(&browser, "focusSecret"));
        assert!(typed(&browser));

        // The named element is a password field: refused before the pointer moves.
        let (browser, ctx) = context(FakeBrowser::new());
        as_external(snapshot(&browser, &ctx)).await;
        queue(&browser, vec![json!({ "ok": "password" })]);
        let args = json!({ "ref": "r1", "text": "hunter22" });
        let refused = as_external(call(&BrowserType, &ctx, args.clone())).await;
        assert_eq!(refused, password);
        assert!(browser.inputs().is_empty());

        // A wrapper around a password field: the wrapper passes, the focused field does not.
        let (browser, ctx) = context(FakeBrowser::new());
        queue(
            &browser,
            vec![
                json!({ "ok": "" }),
                point.clone(),
                json!({ "ok": "password" }),
            ],
        );
        let wrapper = json!({ "selector": "div.password-row", "text": "hunter22" });
        let refused = as_external(call(&BrowserTypeSelector, &ctx, wrapper)).await;
        assert_eq!(refused, password);
        assert!(!typed(&browser), "{:?}", browser.inputs());

        // The same through a ref: named element, its point, the focus, then the check.
        let (browser, ctx) = context(FakeBrowser::new());
        as_external(snapshot(&browser, &ctx)).await;
        queue(
            &browser,
            vec![
                json!({ "ok": "" }),
                point,
                json!({ "ok": true }),
                json!({ "ok": "password" }),
            ],
        );
        let refused = as_external(call(&BrowserType, &ctx, args.clone())).await;
        assert_eq!(refused, password);
        assert!(!typed(&browser), "{:?}", browser.inputs());

        // Keys: a one-time code field inside a frame of another origin, a card field
        // for Space and a paste chord, and a check that fails.
        let (browser, ctx) = context(FakeBrowser::new());
        queue(
            &browser,
            vec![json!({ "ok": "frame" }), json!({ "ok": "otp" })],
        );
        let refused = as_external(call(&BrowserPressKey, &ctx, json!({ "key": "1" }))).await;
        assert_eq!(refused, Err(SecretField::OneTimeCode.refusal().to_owned()));
        assert!(browser.calls().contains(&"frame:1".to_owned()));
        for key in [
            json!({ "key": "Space" }),
            json!({ "key": "v", "modifiers": ["Meta"] }),
        ] {
            queue(&browser, vec![json!({ "ok": "card" })]);
            let refused = as_external(call(&BrowserPressKey, &ctx, key)).await;
            assert_eq!(refused, Err(SecretField::Card.refusal().to_owned()));
        }
        queue(&browser, vec![json!({ "error": "boom" })]);
        let refused = as_external(call(&BrowserPressKey, &ctx, json!({ "key": "a" }))).await;
        assert!(refused.is_err_and(|e| e.starts_with("Refused: Rever could not check")));
        assert!(!typed(&browser), "{:?}", browser.inputs());

        // A background tab sets the named element's value: that element is checked.
        let (_, [one, _], ctx) = background_tabs();
        as_external(call(&BrowserSnapshot, &ctx, json!({ "tab": 1 })))
            .await
            .unwrap();
        queue(&one, vec![json!({ "ok": "password" })]);
        let args = json!({ "ref": "r1", "text": "hunter22", "tab": 1 });
        let refused = as_external(call(&BrowserType, &ctx, args)).await;
        assert_eq!(refused, password);
        assert!(!one.calls().iter().any(|c| c.contains("setValue")));

        // The app's own agent never asks.
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        let args = json!({ "ref": "r1", "text": "hunter22" });
        let text = call(&BrowserType, &ctx, args).await.unwrap();
        assert_eq!(parts(&text).0, "typed into r1");
        call(&BrowserPressKey, &ctx, json!({ "key": "a" }))
            .await
            .ok();
        assert!(!asked(&browser, "secret") && !asked(&browser, "focusSecret"));
    }

    // Real time: the wheel steps pause on rever-snapshot's thread timer, which a
    // paused clock does not see, so the gesture time limit would fire at once.
    #[tokio::test]
    async fn container_scroll_writes_rounded_landing_position() {
        let browser = FakeBrowser::new().with_actions([
            json!({ "ok": { "canScroll": true, "scrollTop": 0 } }),
            json!({ "ok": { "x": 10, "y": 20 } }),
            json!({ "ok": { "canScroll": true, "scrollTop": 240.5 } }),
        ]);
        let (browser, ctx) = context(browser);
        snapshot(&browser, &ctx).await;
        let args = json!({ "ref": "r1", "deltaY": 240 });
        let text = call(&BrowserScrollElement, &ctx, args).await.unwrap();
        assert_eq!(parts(&text).0, "scrolled r1 to 241px");
        assert_eq!(
            browser.inputs(),
            [
                Input::Wheel {
                    x: 10.0,
                    y: 20.0,
                    dx: 0.0,
                    dy: 120.0
                },
                Input::Wheel {
                    x: 10.0,
                    y: 20.0,
                    dx: 0.0,
                    dy: 120.0
                }
            ]
        );

        let (browser, ctx) = context(
            FakeBrowser::new()
                .with_actions([json!({ "ok": { "canScroll": false, "scrollTop": 0 } })]),
        );
        snapshot(&browser, &ctx).await;
        assert_eq!(
            call(
                &BrowserScrollElement,
                &ctx,
                json!({ "ref": "r1", "deltaY": -5 })
            )
            .await,
            Err("element does not scroll vertically".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn draw_presses_moves_and_releases_inside_element() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        let args = json!({ "ref": "r1", "from": { "x": 0, "y": 0 }, "to": { "x": 1, "y": 1 } });
        let text = call(&BrowserDraw, &ctx, args).await.unwrap();
        assert_eq!(parts(&text).0, "drew on r1");
        assert_eq!(
            presses(&browser),
            [
                Input::MouseDown { x: 80.0, y: 40.0 },
                Input::MouseUp { x: 120.0, y: 60.0 }
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn features_missing_from_engine_report_unsupported() {
        let _scope = SCOPE.lock().await;
        let (browser, ctx) = context(FakeBrowser::new());
        *browser.tabs.lock().unwrap() = vec![TabInfo {
            active: true,
            ..tab(1, TabOwner::User)
        }];
        snapshot(&browser, &ctx).await;
        for (tool, args, what) in [
            (
                &BrowserHandleDialog as &dyn rever_tools_api::tool::Tool,
                json!({ "accept": false, "promptText": "x" }),
                "answering native dialogs",
            ),
            (
                &BrowserFileUpload,
                json!({ "ref": "r1", "paths": [] }),
                "attaching files to a file input",
            ),
            (
                &SetViewport,
                json!({ "mode": "mobile" }),
                "switching between desktop and mobile mode",
            ),
        ] {
            assert_eq!(
                call(tool, &ctx, args.clone()).await,
                Err(unsupported(what)),
                "{args}"
            );
        }
        assert!(browser.calls().is_empty() && browser.inputs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn tab_open_and_file_upload_validate_args_first() {
        let (browser, ctx) = context(FakeBrowser::new());
        for args in [
            json!({ "action": "open" }),
            json!({ "action": "open", "url": "" }),
        ] {
            assert_eq!(
                call(&BrowserTabs, &ctx, args).await,
                Err("url required for action \"open\"".to_owned())
            );
        }
        assert_eq!(
            call(
                &BrowserFileUpload,
                &ctx,
                json!({ "ref": "r1", "paths": ["/x"] })
            )
            .await,
            Err("unknown ref \"r1\" — call browser_snapshot first".to_owned())
        );
        snapshot(&browser, &ctx).await;
        assert_eq!(
            call(
                &BrowserFileUpload,
                &ctx,
                json!({ "ref": "r1", "paths": ["/no/such/file"] })
            )
            .await,
            Err("file(s) not found: /no/such/file — pass absolute paths".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn history_nav_writes_landing_url() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(4))]));
        *browser.capture.lock().unwrap() = Some(button_page("https://a.test/prev", "Save"));
        let text = call(&BrowserHistory, &ctx, json!({ "direction": "back" }))
            .await
            .unwrap();
        assert!(
            text.starts_with("went back to https://a.test/prev\n\n--- snapshot"),
            "{text}"
        );
        assert_eq!(browser.calls()[..2], ["evaluate:history.length", "back"]);

        let (_, ctx) = context(FakeBrowser::answering([Ok(json!(1))]));
        assert_eq!(
            call(&BrowserHistory, &ctx, json!({ "direction": "forward" })).await,
            Err("nothing to go forward to — at entry 1 of 1".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn default_button_click_is_written_as_left_click() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        let text = call(&BrowserClickModified, &ctx, json!({ "ref": "r1" }))
            .await
            .unwrap();
        assert_eq!(parts(&text).0, "left-clicked r1");
        let args = json!({ "ref": "r1", "button": "left", "clickCount": 1 });
        let text = call(&BrowserClickModified, &ctx, args).await.unwrap();
        assert_eq!(parts(&text).0, "left-clicked r1");
        assert_eq!(presses(&browser).len(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn drag_writes_which_method_it_used() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        *browser.evaluations.lock().unwrap() = [Ok(json!("a|0|")), Ok(json!("a|1|x"))].into();
        let text = call(&BrowserDrag, &ctx, json!({ "from": "r1", "to": "r1" }))
            .await
            .unwrap();
        assert_eq!(parts(&text).0, "dragged r1 onto r1 (pointer drag)");

        *browser.evaluations.lock().unwrap() =
            [Ok(json!("a|0|")), Ok(json!("a|0|")), Ok(json!("ok"))].into();
        let text = call(&BrowserDrag, &ctx, json!({ "from": "r1", "to": "r1" }))
            .await
            .unwrap();
        assert_eq!(parts(&text).0, "dragged r1 onto r1 (synthetic drag)");
    }

    #[tokio::test(start_paused = true)]
    async fn presses_key_and_writes_it_with_count() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(true)), Ok(json!(true))]));
        snapshot(&browser, &ctx).await;
        let text = call(&BrowserPressKey, &ctx, json!({ "key": "Escape" }))
            .await
            .unwrap();
        assert_eq!(parts(&text).0, "pressed Escape");

        // The ref is focused, not clicked, before the key goes out.
        let args = json!({ "key": "ArrowDown", "ref": "r1", "repeat": 3 });
        let text = call(&BrowserPressKey, &ctx, args).await.unwrap();
        assert_eq!(parts(&text).0, "pressed ArrowDown x3");
        assert!(browser.calls().contains(
            &"script:(\"act\", {\"ref\":\"r1\",\"action\":\"focus\",\"value\":null})".to_owned()
        ));
        let key = |key: &str| Input::Key {
            key: key.to_owned(),
        };
        assert_eq!(
            browser.inputs(),
            [
                key("Escape"),
                key("ArrowDown"),
                key("ArrowDown"),
                key("ArrowDown")
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sends_chord_and_refuses_key_on_unfocused_page() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(true)), Ok(json!(false))]));
        let args = json!({ "key": "a", "modifiers": ["Control"] });
        call(&BrowserPressKey, &ctx, args).await.unwrap();
        let chord = Input::KeyChord {
            key: "a".to_owned(),
            modifiers: 2,
        };
        assert_eq!(browser.inputs(), std::slice::from_ref(&chord));
        assert!(
            call(&BrowserPressKey, &ctx, json!({ "key": "a" }))
                .await
                .is_err_and(|e| e.starts_with("the page does not have keyboard focus"))
        );
        assert_eq!(browser.inputs(), [chord]);
    }

    #[tokio::test(start_paused = true)]
    async fn lists_selects_and_opens_tabs_in_background() {
        let _scope = SCOPE.lock().await;
        let (browser, ctx) = context(FakeBrowser::new());
        assert_eq!(
            call(&BrowserTabs, &ctx, json!({ "action": "list" })).await,
            Ok("no attached tabs".to_owned())
        );
        *browser.tabs.lock().unwrap() = vec![
            TabInfo {
                url: "https://a.test/".to_owned(),
                title: "A".to_owned(),
                active: true,
                number: 1,
                ..TabInfo::default()
            },
            TabInfo {
                url: "https://b.test/".to_owned(),
                number: 2,
                ..TabInfo::default()
            },
        ];
        assert_eq!(
            call(&BrowserTabs, &ctx, json!({ "action": "list" })).await,
            Ok(format!(
                "0 * t1 user https://a.test/ A\n1   t2 user https://b.test/ (untitled)\n\n{TABS_LEGEND_INSIDE}"
            ))
        );
        // Only an outside agent has tabs marked as its own.
        let list = call(&BrowserTabs, &ctx, json!({ "action": "list" }));
        let outside = rever_tools_api::caller::as_external(list).await.unwrap();
        assert!(outside.ends_with(TABS_LEGEND), "{outside}");
        for index in [json!(2), json!(-1), json!(0.5), Value::Null] {
            let mut args = json!({ "action": "select" });
            if !index.is_null() {
                args["index"] = index;
            }
            assert_eq!(
                call(&BrowserTabs, &ctx, args).await,
                Err("index must be 0..1".to_owned())
            );
        }
        let selected = call(
            &BrowserTabs,
            &ctx,
            json!({ "action": "select", "index": 1 }),
        )
        .await
        .unwrap();
        assert!(
            selected.starts_with("selected tab 1: https://b.test/"),
            "{selected}"
        );
        assert!(browser.tabs.lock().unwrap()[1].active);

        let opened = call(
            &BrowserTabs,
            &ctx,
            json!({ "action": "open", "url": "https://c.test/" }),
        )
        .await;
        assert_eq!(
            opened,
            Ok(format!(
                "opened background tab t3: https://c.test/\n0   t1 user https://a.test/ A\n1 * t2 user https://b.test/ (untitled)\n2   t3 agent https://c.test/ (untitled)\n\n{TABS_LEGEND_INSIDE} Read this tab with list_endpoints({{tab: \"t3\", all: true}})."
            ))
        );
        assert_eq!(
            call(&BrowserTabs, &ctx, json!({ "action": "open" })).await,
            Err("url required for action \"open\"".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_tab_keeps_its_name_when_one_in_front_closes_before_the_list() {
        let (browser, ctx) = context(FakeBrowser::new());
        *browser.tabs.lock().unwrap() = vec![tab(1, TabOwner::User), tab(2, TabOwner::Agent)];
        browser.close_after_lists(0, 1);
        let args = json!({ "action": "open", "url": "https://c.test/" });
        let text = call(&BrowserTabs, &ctx, args).await.unwrap();
        assert_eq!(browser.tabs.lock().unwrap().len(), 2);
        assert!(
            text.starts_with("opened background tab t3: https://c.test/"),
            "{text}"
        );
        assert!(
            text.ends_with("list_endpoints({tab: \"t3\", all: true})."),
            "{text}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dom_extract_reaches_the_shared_selector_check() {
        use rever_tools_api::caller::as_external;
        let page = json!({ "matched": 0, "items": [] });
        let (browser, ctx) = context(FakeBrowser::answering([Ok(page)]));
        let args = json!({ "selector": "input[type=password][value^=\"h\"]" });
        let refused = as_external(call(&DomExtract, &ctx, args.clone()))
            .await
            .unwrap_err();
        assert!(refused.contains("value or content attribute"), "{refused}");
        assert!(browser.calls().is_empty());
        // The app's own agents keep their selectors.
        assert!(call(&DomExtract, &ctx, args).await.is_ok());
    }

    /// A tab as the app lists it for the caller: an agent tab is the caller's own.
    fn tab(number: u32, owner: TabOwner) -> TabInfo {
        TabInfo {
            url: format!("https://{number}.test/"),
            number,
            opened_by: owner,
            agent: (owner == TabOwner::Agent).then(|| agent_tag("claude", false, true)),
            ..TabInfo::default()
        }
    }

    fn agent_tag(label: &str, gone: bool, mine: bool) -> rever_tools_api::tool::TabAgent {
        rever_tools_api::tool::TabAgent {
            label: label.to_owned(),
            gone,
            mine,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_outside_agent_sees_a_held_tab_without_its_query_or_title() {
        use rever_tools_api::caller::as_external;
        let (browser, ctx) = context(FakeBrowser::new());
        let mut held = tab(2, TabOwner::Agent);
        held.url = "https://bank.test/verify/MARKER?code=MARKER#MARKER".to_owned();
        held.title = "MARKER inbox".to_owned();
        held.control = Some(ControlState::UserTookOver);
        let mut free = tab(3, TabOwner::Agent);
        free.title = "Shop".to_owned();
        *browser.tabs.lock().unwrap() = vec![held, free];
        let list = json!({ "action": "list" });
        let outside = as_external(call(&BrowserTabs, &ctx, list.clone()))
            .await
            .unwrap();
        assert!(!outside.contains("MARKER"), "{outside}");
        assert!(
            outside.contains("t2 agent https://bank.test (hidden)"),
            "{outside}"
        );
        assert!(outside.contains("https://3.test/ Shop"), "{outside}");
        // The app's own agents see the whole row.
        let inside = call(&BrowserTabs, &ctx, list).await.unwrap();
        assert!(inside.contains("code=MARKER"), "{inside}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_outside_agent_closes_its_own_tab_but_not_the_users() {
        use rever_tools_api::caller::as_external;
        let (browser, ctx) = context(FakeBrowser::new());
        *browser.tabs.lock().unwrap() = vec![tab(1, TabOwner::User), tab(2, TabOwner::Agent)];
        let refused = as_external(call(
            &BrowserTabs,
            &ctx,
            json!({ "action": "close", "tab": "t1" }),
        ))
        .await;
        assert!(
            refused
                .as_ref()
                .is_err_and(|text| text.contains("user's tab")),
            "{refused:?}"
        );
        let closed = as_external(call(
            &BrowserTabs,
            &ctx,
            json!({ "action": "close", "tab": "t2" }),
        ))
        .await
        .unwrap();
        assert!(
            closed.starts_with("closed tab t2: https://2.test/\n0   t1 user"),
            "{closed}"
        );
        assert_eq!(browser.calls(), ["close:t2"]);
        let outside = |args| as_external(call(&BrowserTabs, &ctx, args));
        assert_eq!(
            outside(json!({ "action": "close" })).await,
            Err("tab required for action \"close\"".to_owned())
        );
        // An index is never taken for an id: it may have moved.
        for index in [json!("1"), json!(1)] {
            let refused = outside(json!({ "action": "close", "tab": index })).await;
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|text| text.contains("not a tab id")),
                "{refused:?}"
            );
        }
        assert_eq!(browser.calls(), ["close:t2"]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_apps_own_agents_neither_close_nor_finish() {
        let (browser, ctx) = context(FakeBrowser::new());
        *browser.tabs.lock().unwrap() = vec![tab(1, TabOwner::User), tab(2, TabOwner::Agent)];
        for args in [
            json!({ "action": "close", "tab": "t2" }),
            json!({ "action": "finish" }),
        ] {
            assert_eq!(
                call(&BrowserTabs, &ctx, args).await,
                Err(rever_tools_api::tool::CLOSE_IS_FOR_OUTSIDE_AGENTS.to_owned())
            );
        }
        assert!(browser.calls().is_empty());
        assert_eq!(browser.tabs.lock().unwrap().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_outside_caller_may_not_open_a_file_or_script_address() {
        use rever_tools_api::caller::as_external;
        let (browser, ctx) = context(FakeBrowser::new());
        for (tool, args) in [
            (
                &BrowserNavigate as &dyn Tool,
                json!({ "url": " javascript:alert(1)" }),
            ),
            (
                &BrowserNavigate as &dyn Tool,
                json!({ "url": "File:///etc/passwd" }),
            ),
            (
                &BrowserTabs,
                json!({ "action": "open", "url": "JAVA\tSCRIPT:alert(1)" }),
            ),
            (
                &BrowserTabs,
                json!({ "action": "open", "url": "view-source:https://a.test/" }),
            ),
        ] {
            assert_eq!(
                as_external(call(tool, &ctx, args)).await,
                Err(OUTSIDE_URL_REFUSAL.to_owned())
            );
        }
        assert!(browser.calls().is_empty());
        assert!(browser.tabs.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_tab_id_finds_its_tab_after_an_earlier_tab_closed() {
        use rever_tools_api::caller::as_external;
        let (browser, ctx) = context(FakeBrowser::new());
        *browser.tabs.lock().unwrap() = vec![
            tab(1, TabOwner::Agent),
            tab(2, TabOwner::User),
            tab(3, TabOwner::Agent),
        ];
        as_external(call(
            &BrowserTabs,
            &ctx,
            json!({ "action": "close", "tab": "t1" }),
        ))
        .await
        .unwrap();
        // t3 was at index 2 and is at 1 now; the id still names it.
        let selected = call(
            &BrowserTabs,
            &ctx,
            json!({ "action": "select", "tab": "t3" }),
        )
        .await
        .unwrap();
        assert!(
            selected.starts_with("selected tab 1: https://3.test/"),
            "{selected}"
        );
        assert!(browser.tabs.lock().unwrap()[1].active);
        assert_eq!(
            as_external(call(
                &BrowserTabs,
                &ctx,
                json!({ "action": "close", "tab": "t1" })
            ))
            .await,
            Err("no open tab t1. Call browser_tabs to see the open tabs.".to_owned())
        );
    }

    /// A tab before the one asked for closes while select waits for the lock: it
    /// still selects the tab asked for.
    #[tokio::test(start_paused = true)]
    async fn tab_select_finds_its_tab_after_waiting_for_the_lock() {
        use rever_tools_api::caller::as_external;
        for outside in [false, true] {
            let (browser, ctx) = context(FakeBrowser::new());
            *browser.tabs.lock().unwrap() = vec![
                tab(1, TabOwner::Agent),
                tab(2, TabOwner::User),
                tab(3, TabOwner::Agent),
            ];
            let held = crate::gestures::hold_tab(&ctx, None).await.unwrap();
            let select = async {
                let select = call(
                    &BrowserTabs,
                    &ctx,
                    json!({ "action": "select", "index": 2 }),
                );
                if outside {
                    as_external(select).await
                } else {
                    select.await
                }
            };
            let close_first = async {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                browser.tabs.lock().unwrap().remove(0);
                drop(held);
            };
            let (selected, ()) = tokio::join!(select, close_first);
            let selected = selected.unwrap();
            assert!(
                selected.starts_with("selected tab 1: https://3.test/"),
                "{outside} {selected}"
            );
            assert!(browser.tabs.lock().unwrap()[1].active);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn finish_closes_agent_tabs_but_the_kept_ones_and_never_a_users() {
        use rever_tools_api::caller::as_external;
        let (browser, ctx) = context(FakeBrowser::new());
        *browser.tabs.lock().unwrap() = vec![
            tab(1, TabOwner::User),
            tab(2, TabOwner::Agent),
            tab(3, TabOwner::Agent),
            tab(4, TabOwner::Agent),
        ];
        let text = as_external(call(
            &BrowserTabs,
            &ctx,
            json!({ "action": "finish", "keep": ["t3"] }),
        ))
        .await
        .unwrap();
        assert_eq!(browser.calls(), ["close:t2", "close:t4"]);
        assert_eq!(
            text,
            "Closed 2 of your tab(s): t2 t4.\nStill open: 1 user tab(s), which agents never close, 0 tab(s) of other agents, and the kept tabs below.\n0   t1 user https://1.test/ (untitled)\n1   t3 agent https://3.test/ (untitled)"
        );
        // An unknown id or a bare index in keep closes nothing.
        for keep in [json!(["t9"]), json!(["3"])] {
            let args = json!({ "action": "finish", "keep": keep });
            assert!(as_external(call(&BrowserTabs, &ctx, args)).await.is_err());
        }
        assert_eq!(browser.calls(), ["close:t2", "close:t4"]);
    }

    #[tokio::test(start_paused = true)]
    async fn finish_closes_only_the_callers_own_tabs_when_two_agents_share_the_app() {
        use rever_tools_api::caller::{AgentId, as_external_agent};
        let claude = AgentId::from_wire(Some("pid:1:1"));
        let theirs = |number, gone| TabInfo {
            agent: Some(agent_tag("codex", gone, false)),
            ..tab(number, TabOwner::Agent)
        };
        let (browser, ctx) = context(FakeBrowser::new());
        // As the app lists them for Claude.
        *browser.tabs.lock().unwrap() = vec![
            tab(1, TabOwner::User),
            tab(2, TabOwner::Agent),
            theirs(3, false),
            theirs(4, true),
        ];
        let list = json!({ "action": "list" });
        let rows = as_external_agent(claude.clone(), call(&BrowserTabs, &ctx, list))
            .await
            .unwrap();
        assert!(rows.contains("t2 agent https://2.test/"), "{rows}");
        assert!(
            rows.contains("t3 other agent (codex) https://3.test/"),
            "{rows}"
        );
        assert!(rows.contains("t4 agent (gone) https://4.test/"), "{rows}");
        let finish = json!({ "action": "finish" });
        let text = as_external_agent(claude, call(&BrowserTabs, &ctx, finish))
            .await
            .unwrap();
        // Codex's tab and the gone agent's tab stay: finish is for the caller's own.
        assert_eq!(browser.calls(), ["close:t2"]);
        assert!(text.contains("2 tab(s) of other agents"), "{text}");
        // The app's own agents close nothing.
        let refused = call(&BrowserTabs, &ctx, json!({ "action": "finish" })).await;
        assert_eq!(
            refused,
            Err(rever_tools_api::tool::CLOSE_IS_FOR_OUTSIDE_AGENTS.to_owned())
        );
        assert_eq!(browser.calls(), ["close:t2"]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_agent_reads_but_never_drives_another_live_agents_tab_by_its_tab_arg() {
        use rever_tools_api::caller::{AgentId, as_external_agent};
        let claude = AgentId::from_wire(Some("pid:1:1"));
        let (browser, [own, theirs], ctx) = background_tabs();
        // As the app lists them for Claude: tab 1 is Claude's, tab 2 is Codex's.
        {
            let mut tabs = browser.tabs.lock().unwrap();
            tabs[1].opened_by = TabOwner::Agent;
            tabs[1].agent = Some(agent_tag("claude", false, true));
            tabs[2].opened_by = TabOwner::Agent;
            tabs[2].number = 3;
            tabs[2].agent = Some(agent_tag("codex", false, false));
        }
        let as_claude = |tool: &'static dyn Tool, args: Value| {
            as_external_agent(claude.clone(), call(tool, &ctx, args))
        };
        // Reading Codex's tab is allowed, as reading a user tab is.
        let snap = as_claude(&BrowserSnapshot, json!({ "tab": 2 }))
            .await
            .unwrap();
        assert!(snap.contains("button \"Delete\" [ref=r1]"), "{snap}");
        as_claude(&BrowserSnapshot, json!({ "tab": 1 }))
            .await
            .unwrap();
        theirs.calls.lock().unwrap().clear();
        let refused = "Tab t3 belongs to another agent (codex)";
        for (tool, args) in [
            (&BrowserClick as &dyn Tool, json!({ "ref": "r1", "tab": 2 })),
            (
                &BrowserType,
                json!({ "ref": "r1", "tab": 2, "text": "x", "submit": true }),
            ),
            (
                &BrowserSelectOption,
                json!({ "ref": "r1", "tab": 2, "values": ["a"] }),
            ),
            (&BrowserScroll, json!({ "deltaY": 650, "tab": 2 })),
            (&BrowserPressKey, json!({ "key": "Escape", "tab": 2 })),
            (&BrowserHistory, json!({ "direction": "back", "tab": 2 })),
        ] {
            let error = as_claude(tool, args).await.unwrap_err();
            assert!(error.starts_with(refused), "{error}");
        }
        // Nothing reached Codex's page, not even the element lookup.
        assert!(theirs.calls().is_empty(), "{:?}", theirs.calls());
        // Claude's own tab is Claude's to drive.
        let text = as_claude(&BrowserClick, json!({ "ref": "r1", "tab": 1 }))
            .await
            .unwrap();
        assert!(text.starts_with("clicked r1 (button \"Save\")"), "{text}");
        assert!(
            own.calls()
                .iter()
                .any(|c| c.contains("\"action\":\"click\""))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn screenshot_returns_png_as_image_data_url() {
        let (_browser, ctx) = context(FakeBrowser::new());
        assert_eq!(
            call(&BrowserScreenshot, &ctx, json!({})).await,
            Ok("data:image/png;base64,iVBORw==".to_owned())
        );
        assert_eq!(
            call(&BrowserScreenshot, &ctx, json!({ "tab": 1 })).await,
            Err(unsupported("driving a tab by index"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn writes_selected_option_labels_and_lists_choices_on_no_match() {
        let browser = FakeBrowser::new().with_actions([
            json!({ "ok": ["Two", "Three"] }),
            json!({ "error": "no option matched", "options": ["One", "Two"] }),
        ]);
        let (browser, ctx) = context(browser);
        snapshot(&browser, &ctx).await;
        let args = json!({ "ref": "r1", "values": ["2", "Three"] });
        let text = call(&BrowserSelectOption, &ctx, args).await.unwrap();
        assert_eq!(parts(&text).0, "selected Two, Three in r1");
        assert_eq!(
            browser.calls()[0],
            "script:(\"act\", {\"ref\":\"r1\",\"action\":\"select\",\"value\":[\"2\",\"Three\"]})"
        );
        assert_eq!(
            call(
                &BrowserSelectOption,
                &ctx,
                json!({ "ref": "r1", "values": ["x"] })
            )
            .await,
            Err("no option matched — options: One | Two".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn selector_tools_work_without_snapshot() {
        let (browser, ctx) = context(FakeBrowser::new());
        let text = call(&BrowserClickSelector, &ctx, json!({ "selector": "#go" }))
            .await
            .unwrap();
        assert_eq!(parts(&text).0, "clicked selector #go");
        assert_eq!(presses(&browser).len(), 2);

        let text = call(&BrowserHoverSelector, &ctx, json!({ "selector": "nav a" }))
            .await
            .unwrap();
        assert_eq!(parts(&text).0, "hovered selector nav a");
        assert_eq!(presses(&browser).len(), 2);

        let args = json!({ "selector": "#q", "text": "한", "submit": true });
        let text = call(&BrowserTypeSelector, &ctx, args).await.unwrap();
        assert_eq!(parts(&text).0, "typed into selector #q + submit");
        assert_eq!(
            presses(&browser)[4..],
            [
                Input::Text {
                    text: "한".to_owned()
                },
                Input::Key {
                    key: "Enter".to_owned()
                }
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn selector_tools_refuse_a_tab_instead_of_ignoring_it() {
        let (browser, ctx) = context(FakeBrowser::new());
        let refused = Err(crate::SELECTED_TAB_ONLY.to_owned());
        for (tool, args) in [
            (
                &BrowserClickSelector as &dyn Tool,
                json!({ "selector": "#go", "tab": "t3" }),
            ),
            (
                &BrowserHoverSelector,
                json!({ "selector": "nav a", "tab": 1 }),
            ),
            (
                &BrowserTypeSelector,
                json!({ "selector": "#q", "text": "a", "tab": "t3" }),
            ),
        ] {
            assert_eq!(call(tool, &ctx, args).await, refused);
        }
        assert!(presses(&browser).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn page_scroll_writes_landing_position() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!({ "scrollY": 300 }))]));
        assert_eq!(
            call(&BrowserScroll, &ctx, json!({ "deltaY": 300 })).await,
            Ok("scrolled, scrollY=300".to_owned())
        );
        assert!(browser.inputs().len() >= 3);

        // Neither argument: nothing moves, the position is still reported.
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!({ "scrollY": 12.5 }))]));
        assert_eq!(
            call(&BrowserScroll, &ctx, json!({})).await,
            Ok("scrolled, scrollY=12.5".to_owned())
        );
        assert!(browser.inputs().is_empty());

        let (_, ctx) = context(FakeBrowser::answering([
            Ok(json!(100)),
            Ok(json!({ "scrollY": 0 })),
        ]));
        assert_eq!(
            call(&BrowserScroll, &ctx, json!({ "y": 0, "deltaY": 50 })).await,
            Ok("scrolled, scrollY=0".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn evaluate_returns_strings_as_is_and_others_as_json() {
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!("plain \"text\"")),
            Ok(json!({ "a": [1, 2.0], "b": null })),
            Ok(Value::Null),
            Err("ReferenceError: nope is not defined".to_owned()),
        ]));
        let eval = async |expression: &str| {
            call(&BrowserEvaluate, &ctx, json!({ "expression": expression })).await
        };
        assert_eq!(
            eval("document.title").await,
            Ok("plain \"text\"".to_owned())
        );
        assert_eq!(
            eval("({a:[1,2],b:null})").await,
            Ok("{\n  \"a\": [\n    1,\n    2\n  ],\n  \"b\": null\n}".to_owned())
        );
        assert_eq!(eval("null").await, Ok("null".to_owned()));
        assert_eq!(
            eval("nope").await,
            Err("ReferenceError: nope is not defined".to_owned())
        );
        assert_eq!(browser.calls()[0], "evaluate:document.title");

        settle_overlay().await;
        let overlay = browser.overlay();
        assert_eq!(
            overlay[..2],
            [
                "window.__reverAi && window.__reverAi.evalHudStart(\"document.title\")",
                "window.__reverAi && window.__reverAi.evalHudDone(\"plain \\\"text\\\"\",false)"
            ]
        );
        // The failed evaluation never closes its HUD, like the TypeScript.
        assert_eq!(overlay.len(), 7);
    }

    #[tokio::test(start_paused = true)]
    async fn dom_extract_evaluates_with_args_as_json_literals_and_returns_result() {
        let result = json!({
            "matched": 1, "count": 1, "truncated": false,
            "items": [{ "index": 0, "text": "Hi" }]
        });
        let (browser, ctx) = context(FakeBrowser::answering([Ok(result.clone())]));
        let args = json!({
            "selector": "a[title=\"x\"]", "fields": ["text", "href"], "attrs": ["data-id"], "limit": 3
        });
        assert_eq!(
            call(&DomExtract, &ctx, args).await,
            Ok("{\n  \"matched\": 1,\n  \"count\": 1,\n  \"truncated\": false,\n  \"items\": [\n    {\n      \"index\": 0,\n      \"text\": \"Hi\"\n    }\n  ]\n}".to_owned())
        );
        let expr = &browser.calls()[0];
        assert!(
            expr.starts_with("evaluate:(() => {\n  const found = "),
            "{expr}"
        );
        assert!(expr.contains("(\"selectAll\","), "{expr}");
        assert!(expr.contains(
            "  if (found.error) return { error: found.error };\n  const fields = [\"text\",\"href\"];\n  const attrs = [\"data-id\"];\n  const limit = 3;\n  const CAP = 500;\n"
        ), "{expr}");
        assert!(expr.ends_with(
            "  return { matched, count: items.length, truncated: matched > items.length, items };\n})()"
        ));
        settle_overlay().await;
        assert_eq!(
            browser.overlay(),
            ["window.__reverAi && window.__reverAi.extractHighlight(\"a[title=\\\"x\\\"]\",1)"]
        );
    }

    /// Runs the extraction in node over the stand-in page of
    /// `tests/dom_extract_harness.cjs`, every element of it, every field and the
    /// attributes a page may mirror a secret into. `None` without node or bun.
    fn extract_from_stub_page(mask: bool) -> Option<Value> {
        let attrs = [
            "data-mirror",
            "data-csrf",
            "data-token",
            "data-echo",
            "data-id",
            "pattern",
            "title",
            "data-value",
            "value",
            "content",
            "href",
            "data-url",
            "src",
            "srcset",
            "nonce",
            "name",
            "action",
        ];
        let fields = ["text", "href", "src", "value", "html"];
        let select = "({ els: [__page, ...__page.querySelectorAll('*')], its: __its })";
        let expr = extract_expression(select, &fields, &attrs, 500.0, mask);
        let file = std::env::temp_dir().join(format!(
            "rever-dom-extract-{}-{mask}.js",
            std::process::id()
        ));
        std::fs::write(&file, expr).unwrap();
        let dir = env!("CARGO_MANIFEST_DIR");
        let output = ["node", "bun"].iter().find_map(|runtime| {
            std::process::Command::new(runtime)
                .arg(format!("{dir}/tests/dom_extract_harness.cjs"))
                .arg(&file)
                .output()
                .ok()
        });
        let _ = std::fs::remove_file(&file);
        let Some(output) = output else {
            eprintln!("skipped: neither node nor bun is installed");
            return None;
        };
        assert!(
            output.status.success(),
            "the extraction failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut result: Value = serde_json::from_slice(&output.stdout).unwrap();
        if mask {
            mask_extracted_urls(&mut result);
        }
        Some(result)
    }

    /// Every secret of the stand-in page: typed into a password field and mirrored
    /// into its attributes and its wrapper, hidden and token inputs, a CSRF meta tag,
    /// credentials in addresses (relative, srcset, meta refresh) and a CSP nonce.
    const STUB_SECRETS: [&str; 20] = [
        "formvalue20",
        "siblingvalue12",
        "cousinvalue13",
        "tokenvalue14",
        "tokenvalue15",
        "shadowvalue16",
        "templatevalue17",
        "templatevalue18",
        "templatevalue19",
        "hunter2",
        "hiddenvalue1",
        "tokenvalue2",
        "tokenvalue3",
        "tokenvalue4",
        "urlvalue5",
        "urlvalue6",
        "urlvalue7",
        "urlvalue8",
        "urlvalue9",
        "noncevalue11",
    ];

    /// An outside caller reads none of them through any field, attribute or the
    /// markup; the app's own agents read them all.
    #[test]
    fn dom_extract_hides_every_secret_from_an_outside_caller_only() {
        let Some(outside) = extract_from_stub_page(true) else {
            return;
        };
        let outside = outside.to_string();
        for secret in STUB_SECRETS.iter().chain(&["urlvalue10"]) {
            assert!(!outside.contains(secret), "{secret} in {outside}");
        }
        // Dots are a fixed count: no run of them tells a length.
        let runs = outside.split(|c| c != '•').filter(|run| !run.is_empty());
        for run in runs {
            assert_eq!(run.chars().count(), 8, "{run} in {outside}");
        }
        // What is not secret stays readable.
        for open in [
            "A shop",
            "shoes",
            "/login?next=/home",
            "https://shop.test/reset?token=****",
            "/r?token=****",
            "/a.png?token=**** 1x, /b.png?token=**** 2x",
            "0; url=/next?access_token=****",
            "Reset",
            "\"pw\"",
            "\"data-id\":\"42\"",
            "Card",
        ] {
            assert!(outside.contains(open), "{open} not in {outside}");
        }
        let app = extract_from_stub_page(false).unwrap().to_string();
        for secret in STUB_SECRETS {
            assert!(app.contains(secret), "{secret} not in {app}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dom_extract_defaults_to_text_field_and_50_items() {
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!({ "matched": 0, "count": 0, "truncated": false, "items": [] })),
            Ok(Value::Null),
            Err("SyntaxError: bad selector".to_owned()),
        ]));
        // An empty field list falls back to the default too.
        call(&DomExtract, &ctx, json!({ "selector": "li", "fields": [] }))
            .await
            .unwrap();
        assert!(
            browser.calls()[0].contains(
                "  const fields = [\"text\"];\n  const attrs = [];\n  const limit = 50;\n"
            )
        );
        assert_eq!(
            call(&DomExtract, &ctx, json!({ "selector": "li" })).await,
            Err("the page returned no result for the extraction".to_owned())
        );
        assert_eq!(
            call(&DomExtract, &ctx, json!({ "selector": "li" })).await,
            Err("SyntaxError: bad selector".to_owned())
        );
    }

    /// The page's own refusal (a selector it cannot run) comes back as the error.
    #[tokio::test(start_paused = true)]
    async fn dom_extract_returns_the_page_refusal() {
        let (_, ctx) = context(FakeBrowser::answering([Ok(
            json!({ "error": "the selector does not parse" }),
        )]));
        assert_eq!(
            call(&DomExtract, &ctx, json!({ "selector": "li" })).await,
            Err("the selector does not parse".to_owned())
        );
    }

    /// Links and sources keep their secrets for the app and lose them for an outside caller.
    #[tokio::test(start_paused = true)]
    async fn dom_extract_masks_url_secrets_for_an_outside_caller_only() {
        use rever_tools_api::caller::as_external;
        let reply = || {
            Ok(
                json!({ "matched": 1, "count": 1, "truncated": false, "items": [{
                "index": 0,
                "href": "https://a.test/p?token=t1&q=x",
                "attrs": { "data-url": "https://a.test/cb#access_token=t2" },
            }] }),
            )
        };
        let args = json!({ "selector": "a", "fields": ["href"], "attrs": ["data-url"] });
        let (_, ctx) = context(FakeBrowser::answering([reply(), reply()]));
        let outside = as_external(call(&DomExtract, &ctx, args.clone()))
            .await
            .unwrap();
        assert!(
            outside.contains("https://a.test/p?token=****&q=x"),
            "{outside}"
        );
        assert!(outside.contains("#access_token=****"), "{outside}");
        assert!(
            !outside.contains("t1") && !outside.contains("t2"),
            "{outside}"
        );
        let app = call(&DomExtract, &ctx, args).await.unwrap();
        assert!(
            app.contains("token=t1") && app.contains("access_token=t2"),
            "{app}"
        );
    }
}
