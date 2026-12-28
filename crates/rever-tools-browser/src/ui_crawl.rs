//! The exhaustive click crawler.
//!
//! P2 of docs/feature-plan-red-team-ui-crawl.md. A deterministic loop (the code
//! presses, the AI never decides what to skip): snapshot → click each actionable
//! element once → attribute the requests it fired → recover (navigate back /
//! close a modal) → repeat. The P1 fence makes it safe: mutating requests are
//! captured and answered with a 204, never sent.
//!
//! Clicking everything on a page without the fence would send what it exists to
//! hold back, so the `ui_crawl` tool refuses in an engine that does not hold
//! requests (`Browser::holds_fenced_requests`).

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

use rever_analysis::triggered_requests::ActionWindows;
use rever_scope::fence::{acquire_fence, fence_reason, release_fence};
use rever_scope::scope::{holds_writes, scope_key};
use rever_snapshot::snapshot::SnapshotOptions;
use rever_tools_api::tool::{ToolContext, ToolDef, ToolRegistry, unsupported};
use serde_json::json;
use tokio::time::Instant;
use url::Url;

use crate::browser::{TAB, scan_tab_refusal, webview_id};
use crate::gestures::{
    Settle, click_ref, click_ref_in, navigate_history_in, page_url_in, snapshotter_for,
    wait_for_settle_in,
};
use crate::human_input::{HumanInput, Pointer};
use crate::{Tab, drive_target, int_schema, js_space, lock, now_ms, schema, tab_ref_schema};

const ACTION_WINDOW_MS: u64 = 500;
const DEFAULT_MAX_ELEMENTS: f64 = 40.0;
const HARD_MAX_ELEMENTS: f64 = 150.0;
const MAX_MS: u64 = 60_000;

pub fn register(registry: &mut ToolRegistry) {
    registry.register(UiCrawl);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElemStatus {
    Clicked,
    BlockedDestructive,
    Failed,
    Navigated,
    Noop,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElemResult {
    pub label: String,
    pub status: ElemStatus,
    /// "METHOD origin+path" signatures
    pub endpoints: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Actionable {
    pub r#ref: String,
    pub label: String,
    pub key: String,
}

/// The first `[ref=rN]` at or after byte `from`: where it starts and ends.
fn find_ref(line: &str, from: usize) -> Option<(usize, usize)> {
    const OPEN: &str = "[ref=r";
    let mut search = from;
    while let Some(found) = line.get(search..)?.find(OPEN) {
        let start = search + found;
        let digits_from = start + OPEN.len();
        let rest = line.get(digits_from..)?;
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && rest.as_bytes().get(digits) == Some(&b']') {
            return Some((start, digits_from + digits + 1));
        }
        search = digits_from;
    }
    None
}

/// The ref of a snapshot line's first `[ref=rN]` tag: `r12`.
pub(crate) fn ref_of_line(line: &str) -> Option<&str> {
    let (start, end) = find_ref(line, 0)?;
    line.get(start + "[ref=".len()..end - 1)
}

// Pull actionable nodes (the ones the snapshot tagged with [ref=rN]) out of the
// YAML-like outline. The label (role + accessible name) is a stable identity
// across re-snapshots — refs are reassigned each snapshot, labels are not — so
// it doubles as the visited key. Same-labelled elements collapse to one, which
// matches "several buttons firing the same request are one finding".
pub fn parse_actionable(tree: &str) -> Vec<Actionable> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in tree.split('\n') {
        let Some((start, end)) = find_ref(raw, 0) else {
            continue;
        };
        let r = raw.get(start + 5..end - 1).unwrap_or_default();

        // `raw.replace(/\s*\[ref=r\d+\].*$/, '')`: `.` stops at a line terminator,
        // so the cut is at the first ref with none after it.
        let line_end = |c: char| matches!(c, '\r' | '\u{2028}' | '\u{2029}');
        let mut cut = Some((start, end));
        while let Some((_, tag_end)) = cut {
            let tail = raw.get(tag_end..).unwrap_or_default();
            if !tail.contains(line_end) {
                break;
            }
            cut = find_ref(raw, tag_end);
        }
        let head = cut
            .and_then(|(tag_start, _)| raw.get(..tag_start))
            .map_or(raw, |head| head.trim_end_matches(js_space));
        // `.replace(/^[\s\-•|`]+/, '').trim()`
        let label = head
            .trim_start_matches(|c: char| js_space(c) || matches!(c, '-' | '•' | '|' | '`'))
            .trim_matches(js_space);

        let key = if label.is_empty() { r } else { label };
        if !seen.insert(key.to_owned()) {
            continue;
        }
        out.push(Actionable {
            r#ref: r.to_owned(),
            label: label.to_owned(),
            key: key.to_owned(),
        });
    }
    out
}

// method + origin + path, query stripped — the endpoint identity for dedup and
// for feeding the probe phase (scan.ts parseEndpoints reads "METHOD URL").
pub fn endpoint_sig(method: &str, url: &str) -> String {
    let clean = match Url::parse(url) {
        Ok(parsed) => format!("{}{}", parsed.origin().ascii_serialization(), parsed.path()),
        Err(_) => {
            // `url.replace(/[?#].*$/, '')`: `.` stops at a line terminator and `$`
            // is the end of the text, so only the last line can be cut.
            let line_end = |c: char| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}');
            let last_line = url
                .char_indices()
                .rev()
                .find(|(_, c)| line_end(*c))
                .map_or(0, |(at, c)| at + c.len_utf8());
            let cut = url
                .get(last_line..)
                .and_then(|tail| tail.find(['?', '#']))
                .map_or(url.len(), |at| last_line + at);
            url.get(..cut).unwrap_or(url).to_owned()
        }
    };
    format!("{} {clean}", method.to_uppercase())
}

// Whether a triggered request was (or would be) held by the fence — the same
// decision the network layer applies: in-scope + mutating.
pub(crate) fn was_blocked(method: &str, url: &str) -> bool {
    holds_writes(url) && fence_reason(method, url).is_some()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrawlResult {
    pub start_url: String,
    pub elements: Vec<ElemResult>,
    pub endpoints: Vec<String>,
    /// The page that ended the crawl, as its writes would really be sent.
    pub left_for: Option<String>,
}

/// How many elements a crawl may click: `maxElements`, at least 1, at most the hard cap.
pub fn click_budget(max_elements: Option<f64>) -> usize {
    max_elements
        .unwrap_or(DEFAULT_MAX_ELEMENTS)
        .clamp(1.0, HARD_MAX_ELEMENTS) as usize
}

/// Clicks every actionable element of the page in `tab`, or in the selected tab, once and
/// maps each to the requests it fired.
///
/// Nothing here holds a request back. The caller must have mutating requests
/// captured instead of sent (the fence) for as long as this runs.
pub(crate) async fn crawl(ctx: &ToolContext, tab: Option<&Tab>, budget: usize) -> CrawlResult {
    let browser = tab.map_or(&ctx.browser, |tab| &tab.browser);
    let snapshotter = snapshotter_for(ctx, tab.map(|tab| tab.number));
    let tab_id = match tab {
        Some(tab) => webview_id(ctx, tab.key).await,
        None => None,
    };
    let settled = || wait_for_settle_in(ctx, Settle::default(), tab_id);
    let mut visited: HashSet<String> = HashSet::new();
    let mut result = CrawlResult::default();
    let deadline = Instant::now() + Duration::from_millis(MAX_MS);

    let mut clicks = 0;
    while clicks < budget && Instant::now() < deadline {
        let Ok(snap) = snapshotter
            .take_snapshot(browser.as_ref(), SnapshotOptions::default())
            .await
        else {
            break;
        };
        let url = snap.url;
        if result.start_url.is_empty() {
            result.start_url.clone_from(&url);
        }
        // Each page anew: a click can lead to another site and leave no way back.
        if really_writes(&url) {
            result.left_for = Some(url);
            break;
        }

        let actionable = parse_actionable(&snap.tree);
        let Some(next) = actionable.into_iter().find(|a| !visited.contains(&a.key)) else {
            break;
        };
        visited.insert(next.key);
        clicks += 1;

        let since = now_ms().saturating_sub(ACTION_WINDOW_MS);
        let click = async {
            match tab {
                Some(tab) => click_ref_in(ctx, tab, &next.r#ref).await.map(drop),
                None => click_ref(ctx, &next.r#ref, Pointer::Direct).await.map(drop),
            }
        };
        if crate::gestures::bounded(ctx, click).await.is_err() {
            result.elements.push(ElemResult {
                label: next.label,
                status: ElemStatus::Failed,
                endpoints: Vec::new(),
            });
            continue;
        }
        settled().await;

        let mut eps: Vec<String> = Vec::new();
        let mut blocked_any = false;
        {
            let traffic = lock(&ctx.traffic);
            let windows = ctx.state::<Mutex<ActionWindows>>();
            let mut windows = lock(&windows);
            let triggered = windows.collect_triggered_requests(&traffic, since, tab_id, now_ms());
            for request in triggered.shown {
                let sig = endpoint_sig(&request.method, &request.url);
                if !eps.contains(&sig) {
                    eps.push(sig.clone());
                }
                if !result.endpoints.contains(&sig) {
                    result.endpoints.push(sig);
                }
                if was_blocked(&request.method, &request.url) {
                    blocked_any = true;
                }
            }
        }

        // Recover: a navigation leaves the crawl on the wrong page — go back; a
        // same-page click may have opened a modal — Escape closes the common ones.
        let mut navigated = false;
        let after = page_url_in(browser.as_ref()).await;
        if !after.is_empty() && !url.is_empty() && after != url {
            navigated = true;
            if navigate_history_in(browser.as_ref(), "back").await.is_ok() {
                settled().await;
            }
        } else {
            let human = ctx.state::<HumanInput>();
            let escape = human.press_key_in(browser, "Escape", &[], None, tab.map(|tab| tab.key));
            let _ = crate::gestures::bounded(ctx, escape).await;
        }

        let status = match (eps.is_empty(), blocked_any, navigated) {
            (false, true, _) => ElemStatus::BlockedDestructive,
            (false, false, _) => ElemStatus::Clicked,
            (true, _, true) => ElemStatus::Navigated,
            (true, _, false) => ElemStatus::Noop,
        };
        result.elements.push(ElemResult {
            label: next.label,
            status,
            endpoints: eps,
        });
    }
    // The answer names no refs, so an older r5 must not press the r5 of the last look here.
    snapshotter.forget_refs();
    result
}

pub fn format_crawl(tab: Option<usize>, r: &CrawlResult) -> String {
    let by = |status: ElemStatus| r.elements.iter().filter(|e| e.status == status).count();
    let summary = format!(
        "elements: {} — clicked {}, blocked-destructive {}, failed {}, navigated {}, noop {}",
        r.elements.len(),
        by(ElemStatus::Clicked),
        by(ElemStatus::BlockedDestructive),
        by(ElemStatus::Failed),
        by(ElemStatus::Navigated),
        by(ElemStatus::Noop)
    );
    let map: Vec<String> = r
        .elements
        .iter()
        .filter(|e| !e.endpoints.is_empty())
        .map(|e| {
            let tag = if e.status == ElemStatus::BlockedDestructive {
                "  [blocked]"
            } else {
                ""
            };
            format!("  \"{}\" → {}{tag}", e.label, e.endpoints.join(", "))
        })
        .collect();
    let tab = tab.map_or(String::new(), |tab| format!(" (tab t{tab})"));
    let map = if map.is_empty() {
        String::new()
    } else {
        format!("element → API map:\n{}\n", map.join("\n"))
    };
    let ended = r.left_for.as_ref().map_or(String::new(), |url| {
        format!("ended early: a click led to {url}, where writes would really be sent\n")
    });
    format!(
        "--- ui_crawl{tab} ---\npage: {}\n{summary}\n{ended}{map}endpoints discovered:\n{}",
        r.start_url,
        json!(r.endpoints)
    )
}

/// The fence of one crawl. When the call is dropped halfway its last click may still send
/// something, so the fence stays for as long as a click gets to settle.
struct Fence {
    settled: bool,
}

impl Fence {
    fn hold() -> Self {
        acquire_fence();
        Self { settled: false }
    }
}

impl Drop for Fence {
    fn drop(&mut self) {
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) if !self.settled => {
                runtime.spawn(async {
                    let settle = Duration::from_millis(Settle::default().timeout_ms);
                    tokio::time::sleep(settle).await;
                    release_fence();
                });
            }
            _ => release_fence(),
        }
    }
}

const NOT_FENCED: &str = "Refused: this page is on no host of the scope, so the writes its \
    buttons set off would really be sent. Open the site and call scope_set with its address first.";

/// Whether a write of the page at `url` would be sent though nobody opened its host to writes:
/// the fence holds those to the hosts of the scope alone.
fn really_writes(url: &str) -> bool {
    let held = scope_key(url).is_some() && holds_writes(url);
    fence_reason("POST", url).is_some() && !held
}

tool!(
    UiCrawl,
    ToolDef::new(
        "ui_crawl",
        "Red Team click crawler: clicks every actionable element in view once, maps each to the requests it fired (button→API map) and returns the endpoints found, for the probe phase. It does not scroll, takes the same role and name for one element, and ends after 60 s. The page has to be on a host of the scope (scope_set), on loopback or on a lab_target host. Writes to the hosts of the scope are answered with a synthetic 204 and never sent; those to any other host, to loopback, to lab_target hosts and to hosts the user proved to own do go out. With `tab` it crawls a background tab, with clicks from script.",
        schema(
            json!({
                "tab": tab_ref_schema(TAB),
                "maxElements": int_schema(&format!(
                    "Max elements to click (default {DEFAULT_MAX_ELEMENTS}, hard cap {HARD_MAX_ELEMENTS})"
                )),
            }),
            &[]
        )
    ),
    |ctx, args| {
        let tab = drive_target(ctx, args).await?;
        // Not in a tab of the scan either: a crawl asks none of its workers' questions.
        if let Some(refusal) = scan_tab_refusal(ctx, None) {
            return Ok(refusal);
        }
        // Without the fence a crawl would really send every mutating request it
        // triggers, on a tool that promises the server state is never changed.
        if !ctx.browser.holds_fenced_requests() {
            return Err(unsupported(
                "holding mutating requests back (the capture-not-send fence)",
            ));
        }
        let budget = click_budget(args.opt_number("maxElements"));
        let mut fence = Fence::hold();
        let result = crawl(ctx, tab.as_ref(), budget).await;
        fence.settled = true;
        if result.elements.is_empty() && result.left_for.is_some() {
            return Err(NOT_FENCED.to_owned());
        }
        Ok(format_crawl(tab.map(|tab| tab.number), &result))
    }
);

#[cfg(test)]
mod tests {
    use rever_core::traffic::RequestPatch;
    use rever_scope::fence::is_fence_active;
    use serde_json::Value;

    use super::*;
    use crate::test_support::{FakeBrowser, SCOPE, call, context};

    #[test]
    fn ref_of_line_reads_the_first_ref_tag() {
        assert_eq!(
            [
                "  - button \"Save\" [ref=r12] *new",
                "- text without a ref",
                "- a [ref=r] [ref=r3]",
            ]
            .map(ref_of_line),
            [Some("r12"), None, Some("r3")]
        );
    }

    // --- ported from ui-crawl.test.ts ---

    #[test]
    fn picks_only_rows_with_ref_and_dedupes_by_label() {
        let tree = [
            "- document \"App\"",
            "  - button \"Load results\" [ref=r3]",
            "  - link \"Docs\" [ref=r4]",
            "  - text \"just a label\"",
            "  - button \"Load results\" [ref=r9]", // same label, different ref → one entry
        ]
        .join("\n");
        let out = parse_actionable(&tree);
        let refs: Vec<&str> = out.iter().map(|a| a.r#ref.as_str()).collect();
        assert_eq!(refs, ["r3", "r4"]);
        let labels: Vec<&str> = out.iter().map(|a| a.label.as_str()).collect();
        assert_eq!(labels, ["button \"Load results\"", "link \"Docs\""]);
    }

    #[test]
    fn tree_without_refs_is_empty_array() {
        assert_eq!(parse_actionable("- document \"x\"\n  - text \"y\""), []);
    }

    #[test]
    fn uses_ref_as_key_when_label_empty() {
        let out = parse_actionable("  - [ref=r1]");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].key, "r1");
    }

    #[test]
    fn uppercases_method_and_strips_query_and_fragment() {
        assert_eq!(
            endpoint_sig("get", "https://x.test/api/items?page=2#frag"),
            "GET https://x.test/api/items"
        );
        assert_eq!(
            endpoint_sig("POST", "https://x.test/api/items"),
            "POST https://x.test/api/items"
        );
    }

    #[test]
    fn keeps_unparsable_url_with_only_query_stripped() {
        assert_eq!(endpoint_sig("GET", "not a url?x=1"), "GET not a url");
    }

    // --- not covered by the TypeScript tests ---

    #[test]
    fn drops_marks_after_ref_and_strips_indent_and_bullets_for_label() {
        let out = parse_actionable(
            "\t• | `- textbox \"Search\" [ref=r12] *new [focused]\n- link \"A\" [ref=r2] [ref=r3]",
        );
        assert_eq!(
            out,
            [
                Actionable {
                    r#ref: "r12".to_owned(),
                    label: "textbox \"Search\"".to_owned(),
                    key: "textbox \"Search\"".to_owned(),
                },
                Actionable {
                    r#ref: "r2".to_owned(),
                    label: "link \"A\"".to_owned(),
                    key: "link \"A\"".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn does_not_treat_non_ref_shapes_as_ref() {
        // No digits, a letter after the digits, a missing bracket.
        assert_eq!(
            parse_actionable("- a [ref=r]\n- b [ref=r1x]\n- c [ref=r2"),
            []
        );
        // The first well-formed one on the line counts.
        let out = parse_actionable("- a [ref=r] b [ref=r7]");
        assert_eq!(out[0].r#ref, "r7");
        assert_eq!(out[0].label, "a [ref=r] b");
        // Not ASCII digits.
        assert_eq!(parse_actionable("- a [ref=r٣]"), []);
    }

    #[test]
    fn does_not_cut_label_at_ref_followed_by_line_terminator() {
        // `.*$` cannot cross a carriage return, so the replace finds nothing to cut.
        let out = parse_actionable("- a [ref=r1]\rb");
        assert_eq!(out[0].r#ref, "r1");
        assert_eq!(out[0].label, "a [ref=r1]\rb");
        // A later ref with a clean tail is where it cuts instead.
        let out = parse_actionable("- a [ref=r1]\rb [ref=r2] x");
        assert_eq!(out[0].label, "a [ref=r1]\rb");
    }

    #[test]
    fn endpoint_signature_keeps_only_origin_and_path() {
        // Default ports drop, the host lowercases, credentials go: the URL's origin.
        assert_eq!(
            endpoint_sig("delete", "HTTPS://user:pw@X.test:443/a/../b?q#f"),
            "DELETE https://x.test/b"
        );
        assert_eq!(
            endpoint_sig("get", "http://127.0.0.1:8777"),
            "GET http://127.0.0.1:8777/"
        );
        // An origin-less scheme prints "null", as `new URL(...).origin` does.
        assert_eq!(
            endpoint_sig("get", "data:text/plain,hi?x"),
            "GET nulltext/plain,hi"
        );
        assert_eq!(endpoint_sig("get", "/relative#top"), "GET /relative");
        assert_eq!(endpoint_sig("", ""), " ");
    }

    #[test]
    fn matches_typescript_on_tricky_inputs() {
        // Expected values are what the TypeScript prints in bun for these inputs.
        for (url, want) in [
            // `.` stops at a line terminator, so `[?#].*$` only cuts on the last line.
            ("not a url?x=1\nfoo#bar", "GET not a url?x=1\nfoo"),
            ("a?b\nc", "GET a?b\nc"),
            ("a?b\u{2028}c?d", "GET a?b\u{2028}c"),
            (
                "blob:https://x.test/uuid?q",
                "GET https://x.testhttps://x.test/uuid",
            ),
            ("file:///a/b?x", "GET null/a/b"),
            (
                "HTTP://EXAMPLE.com:80/a b?x",
                "GET http://example.com/a%20b",
            ),
            ("https://x.test", "GET https://x.test/"),
            ("ws://x.test:443/s?q", "GET ws://x.test:443/s"),
            ("about:blank?x", "GET nullblank"),
            ("javascript:alert(1)?x", "GET nullalert(1)"),
            (
                "https://пример.рф/путь?x",
                "GET https://xn--e1afmkfd.xn--p1ai/%D0%BF%D1%83%D1%82%D1%8C",
            ),
            ("http://[::1]:8080/a?b", "GET http://[::1]:8080/a"),
            ("//x.test/a?b", "GET //x.test/a"),
            ("mailto:a@b?subject=x", "GET nulla@b"),
            (
                "https://x.test/a%20b/./c/../d?z",
                "GET https://x.test/a%20b/d",
            ),
            ("http://x.test\\a\\b?q", "GET http://x.test/a/b"),
            ("  https://x.test/a?q  ", "GET https://x.test/a"),
            ("https://x.test:99999/", "GET https://x.test:99999/"),
            ("http://1.2.3/x", "GET http://1.2.0.3/x"),
            ("http://0x7f.1/x", "GET http://127.0.0.1/x"),
            ("x:?a#b", "GET null"),
        ] {
            assert_eq!(endpoint_sig("geT", url), want, "{url:?}");
        }
        assert_eq!(endpoint_sig("ß", "x"), "SS x");

        let one = |tree: &str| {
            let out = parse_actionable(tree);
            assert_eq!(out.len(), 1, "{tree:?}");
            (
                out[0].r#ref.clone(),
                out[0].label.clone(),
                out[0].key.clone(),
            )
        };
        let entry =
            |r: &str, label: &str, key: &str| (r.to_owned(), label.to_owned(), key.to_owned());
        assert_eq!(
            one("- a [ref=r1] [x]\u{2028} b"),
            entry("r1", "a [ref=r1] [x]\u{2028} b", "a [ref=r1] [x]\u{2028} b")
        );
        assert_eq!(one("\u{a0}- b [ref=r2]\u{3000}"), entry("r2", "b", "b"));
        assert_eq!(one("- c [ref=r03] [ref=r4]"), entry("r03", "c", "c"));
        assert_eq!(one("  -  [ref=r5] x"), entry("r5", "", "r5"));
        assert_eq!(one("- d\t [ref=r6]"), entry("r6", "d", "d"));
        assert_eq!(one("-•|` e [ref=r7]"), entry("r7", "e", "e"));
        assert_eq!(
            one("- f [ref=r8]\r"),
            entry("r8", "f [ref=r8]", "f [ref=r8]")
        );
    }

    #[test]
    fn clamps_click_budget_between_1_and_150() {
        assert_eq!(click_budget(None), 40);
        assert_eq!(click_budget(Some(0.0)), 1);
        assert_eq!(click_budget(Some(-5.0)), 1);
        assert_eq!(click_budget(Some(7.0)), 7);
        assert_eq!(click_budget(Some(1e300)), 150);
    }

    fn element(label: &str, status: ElemStatus, endpoints: &[&str]) -> ElemResult {
        ElemResult {
            label: label.to_owned(),
            status,
            endpoints: endpoints.iter().map(|e| (*e).to_owned()).collect(),
        }
    }

    #[test]
    fn result_lists_summary_per_element_api_and_found_endpoints() {
        let result = CrawlResult {
            start_url: "https://a.test/".to_owned(),
            elements: vec![
                element(
                    "button \"Load\"",
                    ElemStatus::Clicked,
                    &["GET https://a.test/api/items"],
                ),
                element(
                    "button \"Delete\"",
                    ElemStatus::BlockedDestructive,
                    &[
                        "DELETE https://a.test/api/items/1",
                        "GET https://a.test/api/items",
                    ],
                ),
                element("link \"Docs\"", ElemStatus::Navigated, &[]),
                element("button \"Broken\"", ElemStatus::Failed, &[]),
                element("button \"Nothing\"", ElemStatus::Noop, &[]),
            ],
            endpoints: vec![
                "GET https://a.test/api/items".to_owned(),
                "DELETE https://a.test/api/items/1".to_owned(),
            ],
            left_for: Some("https://pay.test/".to_owned()),
        };
        assert_eq!(
            format_crawl(None, &result),
            "--- ui_crawl ---\n\
             page: https://a.test/\n\
             elements: 5 — clicked 1, blocked-destructive 1, failed 1, navigated 1, noop 1\n\
             ended early: a click led to https://pay.test/, where writes would really be sent\n\
             element → API map:\n  \"button \"Load\"\" → GET https://a.test/api/items\n  \"button \"Delete\"\" → DELETE https://a.test/api/items/1, GET https://a.test/api/items  [blocked]\n\
             endpoints discovered:\n\
             [\"GET https://a.test/api/items\",\"DELETE https://a.test/api/items/1\"]"
        );
    }

    #[test]
    fn result_without_requests_omits_api_map() {
        assert_eq!(
            format_crawl(Some(2), &CrawlResult::default()),
            "--- ui_crawl (tab t2) ---\npage: \nelements: 0 — clicked 0, blocked-destructive 0, failed 0, navigated 0, noop 0\nendpoints discovered:\n[]"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn tool_only_validates_args_and_refuses_since_requests_cannot_be_held() {
        let _scope = SCOPE.lock().await;
        let (browser, ctx) = context(FakeBrowser::new());
        assert_eq!(
            call(&UiCrawl, &ctx, json!({ "tab": 1 })).await,
            Err(unsupported("driving a tab by index"))
        );
        for args in [json!({}), json!({ "maxElements": 3 })] {
            assert_eq!(
                call(&UiCrawl, &ctx, args).await,
                Err(unsupported(
                    "holding mutating requests back (the capture-not-send fence)"
                ))
            );
        }
        // Nothing was clicked, and the fence was not left held.
        assert!(browser.calls().is_empty() && browser.inputs().is_empty());
        assert!(!is_fence_active());

        // A crawl that is cut off keeps it until its last click has settled. In this test
        // because the fence is one for the whole process.
        let crawl = tokio::spawn(async {
            let _fence = Fence::hold();
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        crawl.abort();
        assert!(crawl.await.unwrap_err().is_cancelled());
        assert!(is_fence_active());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!is_fence_active());
    }

    /// Loopback, where a write may be sent.
    const HERE: &str = "http://localhost/";

    fn page(url: &str, buttons: &[&str]) -> Value {
        let mut nodes = vec![json!({
            "nodeId": "1", "role": { "value": "RootWebArea" },
            "childIds": (0..buttons.len()).map(|i| (i + 2).to_string()).collect::<Vec<_>>()
        })];
        for (i, name) in buttons.iter().enumerate() {
            nodes.push(json!({
                "nodeId": (i + 2).to_string(), "role": { "value": "button" },
                "name": { "value": name }, "backendDOMNodeId": i + 10
            }));
        }
        json!({ "meta": { "url": url, "title": "A" }, "nodes": nodes })
    }

    fn crawl_browser(buttons: &[&str], evaluations: Vec<Result<Value, String>>) -> FakeBrowser {
        let browser = FakeBrowser::answering(evaluations);
        *browser.capture.lock().unwrap() = Some(page(HERE, buttons));
        browser
    }

    #[tokio::test(start_paused = true)]
    async fn clicks_each_label_once_and_stops_when_done() {
        let here = || Ok(json!(HERE));
        let focused = || Ok(json!(true));
        // Per click: where the page is, then the focus check of Escape.
        let (browser, ctx) = context(crawl_browser(
            &["One", "Two", "One"],
            vec![here(), focused(), here(), focused()],
        ));
        let result = crawl(&ctx, None, 40).await;
        assert_eq!(result.start_url, HERE);
        assert_eq!(
            result.elements,
            [
                element("button \"One\"", ElemStatus::Noop, &[]),
                element("button \"Two\"", ElemStatus::Noop, &[]),
            ]
        );
        assert!(result.endpoints.is_empty());
        // Two clicks, each followed by Escape; the third snapshot finds nothing new.
        let inputs = browser.inputs();
        let downs = inputs
            .iter()
            .filter(|i| matches!(i, rever_tools_api::tool::Input::MouseDown { .. }));
        assert_eq!(downs.count(), 2);
        let escapes = inputs
            .iter()
            .filter(|i| matches!(i, rever_tools_api::tool::Input::Key { key } if key == "Escape"));
        assert_eq!(escapes.count(), 2);
        let captures = browser.calls();
        let captures = captures
            .iter()
            .filter(|c| c.starts_with("script:(\"capture\""));
        assert_eq!(captures.count(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_crawl_of_a_named_tab_leaves_the_selected_one_alone() {
        let _scope = SCOPE.lock().await;
        // Where the page is after the click, then the focus check of Escape.
        let own = crawl_browser(&["Load"], vec![Ok(json!(HERE)), Ok(json!(true))]);
        let own = std::sync::Arc::new(own);
        let (front, ctx) = context(FakeBrowser {
            tab_pages: vec![Default::default(), own.clone()],
            tabs: Mutex::new([7, 8].map(tab_info).into()),
            holds_requests: true,
            ..FakeBrowser::new()
        });
        // Only what the page of that tab sends is set off by the click.
        for (id, tab, path) in [("1", 7, "other"), ("2", 8, "items")] {
            let url = format!("https://a.test/api/{path}");
            fire_request(&ctx, id, "GET", &url);
            let patch = RequestPatch {
                request_id: id.to_owned(),
                tab_id: Some(tab),
                ..RequestPatch::default()
            };
            lock(&ctx.traffic).upsert(patch, now_ms());
        }

        let said = call(&UiCrawl, &ctx, json!({ "tab": 1 })).await.unwrap();

        assert!(said.starts_with("--- ui_crawl (tab t1) ---\n"), "{said}");
        assert!(
            said.ends_with(
                "\nelement → API map:\n  \"button \"Load\"\" → GET https://a.test/api/items\n\
                 endpoints discovered:\n[\"GET https://a.test/api/items\"]"
            ),
            "{said}"
        );
        let pressed = |call: &String| call.contains("\"action\":\"click\"");
        assert_eq!(own.calls().iter().filter(|call| pressed(call)).count(), 1);
        let escape = rever_tools_api::tool::Input::Key {
            key: "Escape".to_owned(),
        };
        assert_eq!(own.inputs(), [escape]);
        assert!(front.calls().is_empty() && front.inputs().is_empty());
        assert!(!is_fence_active());
    }

    fn tab_info(id: u64) -> rever_tools_api::tool::TabInfo {
        rever_tools_api::tool::TabInfo {
            id,
            active: id == 7,
            ..Default::default()
        }
    }

    /// The fence holds writes to the hosts of the scope alone, and a crawl presses
    /// everything: on another site its writes would be sent.
    #[tokio::test(start_paused = true)]
    async fn a_page_whose_writes_would_be_sent_is_not_crawled() {
        let _scope = SCOPE.lock().await;
        let crawled = async |url: &str| {
            let browser = FakeBrowser {
                holds_requests: true,
                ..FakeBrowser::new()
            };
            *browser.capture.lock().unwrap() = Some(page(url, &["Delete"]));
            let (browser, ctx) = context(browser);
            let said = call(&UiCrawl, &ctx, json!({})).await;
            (said, !browser.inputs().is_empty())
        };
        let refused = (Err(NOT_FENCED.to_owned()), false);
        let shop = "https://shop.test/";
        assert_eq!(crawled(shop).await, refused);
        assert!(crawled(HERE).await.1);
        rever_scope::scope::set_scope(&["shop.test"]);
        let in_scope = crawled(shop).await;
        // A page that is only on its way to its site has no host yet.
        let elsewhere = [
            crawled("https://bank.test/").await,
            crawled("about:blank").await,
            crawled("").await,
        ];
        rever_scope::scope::clear_scope();
        assert!(in_scope.1, "{in_scope:?}");
        assert_eq!(elsewhere, [refused.clone(), refused.clone(), refused]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_crawl_ends_on_a_site_it_was_led_to_without_a_way_back() {
        let _scope = SCOPE.lock().await;
        // Where the click led to, and that nothing is behind that page.
        let pay = "https://pay.test/";
        let own = crawl_browser(&["Buy"], vec![Ok(json!(pay)), Ok(json!(1))]);
        *own.click_leads_to.lock().unwrap() = Some(page(pay, &["Pay"]));
        let own = std::sync::Arc::new(own);
        let (_, ctx) = context(FakeBrowser {
            tab_pages: vec![Default::default(), own.clone()],
            tabs: Mutex::new([7, 8].map(tab_info).into()),
            holds_requests: true,
            ..FakeBrowser::new()
        });
        let said = call(&UiCrawl, &ctx, json!({ "tab": 1 })).await.unwrap();
        assert!(said.contains("elements: 1 "), "{said}");
        assert!(
            said.contains("ended early: a click led to https://pay.test/,"),
            "{said}"
        );
        let clicks = own.calls();
        let clicks = clicks
            .iter()
            .filter(|call| call.contains("\"action\":\"click\""));
        assert_eq!(clicks.count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn clicks_only_up_to_budget() {
        let (_, ctx) = context(crawl_browser(&["One", "Two", "Three"], Vec::new()));
        let result = crawl(&ctx, None, 1).await;
        assert_eq!(result.elements.len(), 1);
        assert_eq!(crawl(&ctx, None, 0).await, CrawlResult::default());
    }

    #[tokio::test(start_paused = true)]
    async fn stops_when_snapshot_fails() {
        let (browser, ctx) = context(FakeBrowser::new());
        *browser.capture.lock().unwrap() = None;
        assert_eq!(crawl(&ctx, None, 5).await, CrawlResult::default());
    }

    #[tokio::test(start_paused = true)]
    async fn records_unclickable_element_as_failed_and_moves_on() {
        let gone =
            json!({ "error": "ref \"r1\" is no longer on the page — call browser_snapshot again" });
        let browser = crawl_browser(&["One", "Two"], Vec::new()).with_actions([gone]);
        let (_, ctx) = context(browser);
        let result = crawl(&ctx, None, 40).await;
        assert_eq!(
            result.elements,
            [
                element("button \"One\"", ElemStatus::Failed, &[]),
                element("button \"Two\"", ElemStatus::Noop, &[]),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn goes_back_and_records_navigated_when_page_changes() {
        let (browser, ctx) = context(crawl_browser(
            &["Go"],
            vec![Ok(json!("http://localhost/next")), Ok(json!(2))],
        ));
        let result = crawl(&ctx, None, 40).await;
        assert_eq!(
            result.elements,
            [element("button \"Go\"", ElemStatus::Navigated, &[])]
        );
        let calls = browser.calls();
        assert!(calls.contains(&"back".to_owned()));
        // No Escape on the way back.
        assert!(
            !browser
                .inputs()
                .iter()
                .any(|i| matches!(i, rever_tools_api::tool::Input::Key { .. }))
        );
    }

    /// A request the click of this moment sets off: the fake page answers at once.
    fn fire_request(ctx: &ToolContext, id: &str, method: &str, url: &str) {
        fire_request_at(ctx, id, method, url, now_ms());
    }

    fn fire_request_at(ctx: &ToolContext, id: &str, method: &str, url: &str, at: u64) {
        let patch = RequestPatch {
            request_id: id.to_owned(),
            url: Some(url.to_owned()),
            method: Some(method.to_owned()),
            resource_type: Some("Fetch".to_owned()),
            started_at: Some(at),
            completed_at: Some(at),
            ..RequestPatch::default()
        };
        lock(&ctx.traffic).upsert(patch, at);
    }

    #[tokio::test(start_paused = true)]
    async fn collects_requests_from_clicked_element_as_endpoints() {
        let _scope = SCOPE.lock().await;
        let (_, ctx) = context(crawl_browser(&["Load"], Vec::new()));
        // Newest first: requests of the same millisecond list in reverse. One reading of
        // the clock for all three, or a millisecond passing between them flips the order.
        let at = now_ms();
        fire_request_at(&ctx, "3", "POST", "https://a.test/api/items", at);
        fire_request_at(&ctx, "2", "GET", "https://a.test/api/items?page=2", at);
        fire_request_at(&ctx, "1", "get", "https://a.test/api/items?page=1", at);

        // No scope is set, so nothing counts as held by the fence.
        let result = crawl(&ctx, None, 40).await;
        let endpoints = [
            "GET https://a.test/api/items",
            "POST https://a.test/api/items",
        ];
        assert_eq!(
            result.elements,
            [element("button \"Load\"", ElemStatus::Clicked, &endpoints)]
        );
        assert_eq!(result.endpoints, endpoints);
    }

    #[tokio::test(start_paused = true)]
    async fn records_in_scope_mutating_requests_as_blocked() {
        let _scope = SCOPE.lock().await;
        rever_scope::scope::set_scope(&["a.test"]);
        let blocked = (
            was_blocked("POST", "https://a.test/api/items"),
            was_blocked("GET", "https://a.test/api/items"),
            was_blocked("GET", "https://a.test/logout"),
            // Out of scope, and loopback: the fence lets both through.
            was_blocked("POST", "https://other.test/api"),
            was_blocked("POST", "http://127.0.0.1:8777/api"),
        );
        let (_, ctx) = context(crawl_browser(&["Delete"], Vec::new()));
        fire_request(&ctx, "1", "DELETE", "https://a.test/api/items/1");
        let result = crawl(&ctx, None, 40).await;
        rever_scope::scope::clear_scope();

        assert_eq!(blocked, (true, false, true, false, false));
        assert_eq!(
            result.elements,
            [element(
                "button \"Delete\"",
                ElemStatus::BlockedDestructive,
                &["DELETE https://a.test/api/items/1"]
            )]
        );
        assert!(!was_blocked("POST", "https://a.test/api/items"));
    }
}
