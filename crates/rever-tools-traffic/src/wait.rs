//! `wait_for_request`: block until a captured request that matches a filter
//! is in the store, instead of polling `list_requests --since`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rever_core::traffic::{ListFilter, MAX_ENTRIES, StoredRequest};
use rever_tools_api::tool::{TabInfo, TabOwner, ToolContext, ToolDef};
use rever_tools_api::utils::ToolResult;
use serde_json::json;
use tokio::time::Instant;

use crate::args::{Args, prop, schema, tab_prop};
use crate::held;
use crate::traffic::{resolve_tab, to_summary};
use crate::{ok_pretty, store};

const POLL: Duration = Duration::from_millis(250);
/// How often a wait tells the app that an agent still works in the tabs it waits on.
/// Without a command for 5 seconds a tab counts as left: its frames then come slower,
/// or not at all when another tab is in front.
const RENEW: Duration = Duration::from_secs(2);
const DEFAULT_TIMEOUT_MS: i64 = 8000;
const MAX_TIMEOUT_MS: i64 = 30000;

tool!(
    WaitForRequest,
    ToolDef::new(
        "wait_for_request",
        "Wait until a captured request that matches every filter you give arrives, then return its list_requests row. Use it after a click or a navigation instead of polling list_requests. Without `tab` your own tabs count: the tab selected when the call starts, and for an agent outside Rever its agent tabs too (a popup its click opened included). Without `since` only requests that start after this call count, so pass the epoch ms from before your click to catch a request the click already sent. To wait for the next one, pass a since greater than the startedAt you got. The row has no status while the response is still on its way; read it with get_request. A timeout is not an error: read `matched`.",
        schema(
            json!({
                "host": prop("string", "Substring of the host (e.g. \"api.example.com\")"),
                "path": prop("string", "Substring of the URL path (e.g. \"/api/orders\")"),
                "method": prop("string", "HTTP method, any case (GET, POST...)"),
                "since": prop("number", "Only requests started at or after this epoch ms (default: when this call starts)"),
                "tab": tab_prop("Only this tab, by its browser_tabs index or id like t3 (default: your own tabs)"),
                "timeoutMs": {
                    "description": "Give up after this many ms (default 8000)",
                    "type": "integer",
                    "exclusiveMinimum": 0,
                    "maximum": MAX_TIMEOUT_MS,
                },
            }),
            &[],
        ),
    ),
    |ctx, args| wait_for_request(ctx, &args).await
);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The filter of one call. An empty string asks for nothing, like the absent
/// argument.
struct Wanted<'a> {
    host: Option<&'a str>,
    path: Option<&'a str>,
    method: Option<&'a str>,
}

impl Wanted<'_> {
    /// `tabs`: the engine ids of the tabs whose requests count; `None` counts all.
    fn matches(&self, entry: &StoredRequest, tabs: Option<&[u64]>) -> bool {
        tabs.is_none_or(|tabs| entry.tab_id.is_some_and(|id| tabs.contains(&id)))
            && self.host.is_none_or(|host| entry.host.contains(host))
            && self
                .method
                .is_none_or(|method| entry.method.eq_ignore_ascii_case(method))
            // The cheap text test first: parsing runs under the traffic lock.
            && self.path.is_none_or(|path| {
                entry.url.contains(path)
                    && url::Url::parse(&entry.url).is_ok_and(|url| url.path().contains(path))
            })
    }
}

/// The engine ids of the tabs whose requests count: the tab named, or the caller's
/// own tabs (the tab selected when the call started, and for an outside caller its
/// agent tabs). Never the user's other tabs, nor scan worker tabs, which the tab
/// list does not hold. `None` counts every tab: the backend cannot list tabs.
async fn own_tabs(
    ctx: &ToolContext,
    named: Option<u64>,
    selected: Option<u64>,
) -> Option<Vec<u64>> {
    if let Some(id) = named {
        return Some(vec![id]);
    }
    let tabs = ctx.browser.tabs().await.ok()?;
    let outside = rever_tools_api::caller::is_external();
    let ids: Vec<u64> = tabs
        .iter()
        .filter(|tab| {
            let agents = outside && tab.opened_by == TabOwner::Agent;
            Some(tab.id) == selected || (agents && tab.other_agent().is_none())
        })
        .map(|tab| tab.id)
        .collect();
    Some(ids)
}

/// Keep the tabs a call waits on running, by asking for their address: the tab named, an
/// outside agent's own tabs, or the tab the tools act on. The user's tab in front is not
/// the one an agent with tabs of its own waits on.
async fn keep_running(ctx: &ToolContext, named: Option<u64>, selected: Option<u64>) {
    let Ok(tabs) = ctx.browser.tabs().await else {
        return;
    };
    let own = named.is_none() && tabs.iter().any(TabInfo::mine);
    for tab in &tabs {
        let waited_on = if own {
            tab.mine()
        } else {
            named.or(selected) == Some(tab.id)
        };
        // A sleeping tab has no id: it has no page to keep running.
        if waited_on
            && tab.id != 0
            && let Some(page) = ctx.browser.for_tab_number(tab.number)
        {
            let _ = page.page().await;
        }
    }
}

async fn wait_for_request(ctx: &ToolContext, args: &Args<'_>) -> Result<ToolResult, String> {
    let given = |key| Ok::<_, String>(args.str(key)?.filter(|value| !value.is_empty()));
    let wanted = Wanted {
        host: given("host")?,
        path: given("path")?,
        method: given("method")?,
    };
    let since = args.since()?.unwrap_or_else(now_ms);
    let named = resolve_tab(ctx, args).await?;
    // The tab selected now, kept for the whole wait: selecting another tab later
    // does not let that tab's requests in.
    let selected = match named {
        Some(_) => None,
        None => ctx
            .browser
            .tabs()
            .await
            .ok()
            .and_then(|tabs| tabs.iter().find(|tab| tab.active).map(|tab| tab.id)),
    };
    let timeout_ms = args
        .int("timeoutMs", 1, MAX_TIMEOUT_MS)?
        .unwrap_or(DEFAULT_TIMEOUT_MS);
    let timeout = Duration::from_millis(u64::try_from(timeout_ms).unwrap_or(0));
    let start = Instant::now();
    let waited_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut renewed: Option<Instant> = None;
    loop {
        if renewed.is_none_or(|at| at.elapsed() >= RENEW) {
            renewed = Some(Instant::now());
            keep_running(ctx, named, selected).await;
        }
        // The guard is dropped before the sleep: it cannot be held across an await.
        // Agent tabs are read on every poll: a popup a click opened counts too.
        let tabs = own_tabs(ctx, named, selected).await;
        let left = {
            let store = store(ctx);
            let arrived = store.list(&ListFilter {
                since: Some(since),
                // The whole live ring.
                limit: Some(MAX_ENTRIES),
                ..ListFilter::default()
            });
            // Newest first, so the first to arrive is the last match.
            if let Some(entry) = arrived
                .iter()
                .rev()
                .find(|entry| wanted.matches(entry, tabs.as_deref()))
            {
                return ok_pretty(&json!({
                    "matched": true,
                    "waitedMs": waited_ms(),
                    "request": to_summary(&held::for_caller(entry)),
                }));
            }
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                return ok_pretty(&json!({
                    "matched": false,
                    "timedOut": true,
                    "waitedMs": waited_ms(),
                    "arrived": arrived.len(),
                    "note": "No captured request matched within timeoutMs. `arrived` counts every request captured since `since`. Check the filter with list_requests.",
                }));
            }
            left
        };
        // The last look lands on the deadline instead of up to 250 ms after it.
        tokio::time::sleep(left.min(POLL)).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rever_tools_api::tool::{BoxFuture, Browser, PageInfo, TabAgent, ToolContext};
    use serde_json::{Value, json};

    use super::*;
    use crate::test_support::{call, call_json, put, request};
    use crate::traffic::ListRequests;

    /// Stored long ago, so a call without `since` never sees it.
    const OLD: u64 = 1_000;

    fn stored(ctx: &ToolContext) {
        put(
            ctx,
            request("1", "https://cdn.test/app.js", "GET", "Script"),
            10_000,
        );
        put(
            ctx,
            request("2", "https://api.test/api/orders?page=1", "GET", "Fetch"),
            10_001,
        );
        put(
            ctx,
            request("3", "https://api.test/api/orders", "POST", "Fetch"),
            10_002,
        );
        put(
            ctx,
            request("4", "https://api.test/api/orders", "post", "Fetch"),
            10_003,
        );
    }

    #[tokio::test(start_paused = true)]
    async fn returns_first_match_as_its_list_requests_row() {
        let ctx = ToolContext::for_tests();
        stored(&ctx);
        let args =
            json!({ "host": "api.test", "path": "/orders", "method": "post", "since": 10_000 });
        let found = call_json(&WaitForRequest, &ctx, args).await;
        assert_eq!(found["matched"], json!(true));
        assert_eq!(found["waitedMs"], json!(0));
        let rows = call_json(&ListRequests, &ctx, json!({})).await;
        let row = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["requestId"] == "3")
            .unwrap();
        assert_eq!(&found["request"], row);
    }

    #[tokio::test(start_paused = true)]
    async fn since_leaves_out_older_requests() {
        let ctx = ToolContext::for_tests();
        stored(&ctx);
        let found = call_json(
            &WaitForRequest,
            &ctx,
            json!({ "path": "/api/", "since": 10_002 }),
        )
        .await;
        assert_eq!(found["request"]["requestId"], json!("3"));
    }

    #[tokio::test(start_paused = true)]
    async fn waits_for_a_request_that_arrives_later() {
        let ctx = Arc::new(ToolContext::for_tests());
        let later = ctx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            put(
                &later,
                request("9", "https://api.test/api/cart", "PUT", "XHR"),
                now_ms(),
            );
        });
        let found = call_json(&WaitForRequest, &ctx, json!({ "path": "/cart" })).await;
        // Polled at 0, 250 and 500ms; the request is in at 600.
        assert_eq!(found["waitedMs"], json!(750));
        assert_eq!(found["request"]["requestId"], json!("9"));
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_says_so_and_counts_what_arrived() {
        let ctx = ToolContext::for_tests();
        stored(&ctx);
        let args = json!({ "method": "DELETE", "since": 10_001, "timeoutMs": 600 });
        let text = call(&WaitForRequest, &ctx, args).await.unwrap();
        let timed_out: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(timed_out["matched"], json!(false));
        assert_eq!(timed_out["timedOut"], json!(true));
        // The last look is at the deadline, not rounded up to 750.
        assert_eq!(timed_out["waitedMs"], json!(600));
        assert_eq!(timed_out["arrived"], json!(3));
    }

    #[tokio::test(start_paused = true)]
    async fn without_since_requests_from_before_the_call_do_not_count() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("1", "https://api.test/api/orders", "GET", "Fetch"),
            OLD,
        );
        let args = json!({ "path": "/orders", "timeoutMs": 300 });
        let timed_out = call_json(&WaitForRequest, &ctx, args).await;
        assert_eq!(timed_out["matched"], json!(false));
        assert_eq!(timed_out["arrived"], json!(0));
    }

    #[tokio::test(start_paused = true)]
    async fn outside_caller_gets_the_same_row_as_list_requests_gives_it() {
        let ctx = ToolContext::for_tests();
        let mut patch = request("1", "https://api.test/api/me", "GET", "Fetch");
        patch.request_headers = Some(
            [(
                "authorization".to_owned(),
                "Bearer secret-token-value".to_owned(),
            )]
            .into_iter()
            .collect(),
        );
        put(&ctx, patch, OLD);
        let args = json!({ "path": "/me", "since": 0 });
        let inside = call(&WaitForRequest, &ctx, args.clone()).await.unwrap();
        let outside = rever_tools_api::caller::as_external(call(&WaitForRequest, &ctx, args))
            .await
            .unwrap();
        assert_eq!(inside, outside);
        assert!(!outside.contains("secret-token-value"), "{outside}");
    }

    /// Three tabs: the user's in front, one of the calling agent, one of another agent.
    /// Notes the number of every tab asked for its address.
    #[derive(Clone, Default)]
    struct Tabs {
        target: Option<u32>,
        asked: Arc<Mutex<Vec<u32>>>,
    }

    impl Browser for Tabs {
        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            let agent_tab = |number, mine| TabInfo {
                id: u64::from(number),
                number,
                opened_by: TabOwner::Agent,
                agent: Some(TabAgent {
                    label: String::new(),
                    gone: false,
                    mine,
                }),
                ..TabInfo::default()
            };
            let front = TabInfo {
                active: true,
                id: 1,
                number: 1,
                ..TabInfo::default()
            };
            Box::pin(async move { Ok(vec![front, agent_tab(2, true), agent_tab(3, false)]) })
        }

        fn for_tab_number(&self, number: u32) -> Option<Arc<dyn Browser>> {
            Some(Arc::new(Self {
                target: Some(number),
                ..self.clone()
            }))
        }

        fn page(&self) -> BoxFuture<'_, Result<PageInfo, String>> {
            self.asked.lock().unwrap().extend(self.target);
            Box::pin(async { Err("not read".to_owned()) })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn wait_keeps_the_tab_it_waits_on_running() {
        for (args, asked) in [
            // At once and every 2 seconds.
            (json!({ "timeoutMs": 5_000 }), vec![2, 2, 2]),
            (json!({ "timeoutMs": 1_000, "tab": "t1" }), vec![1]),
        ] {
            let tabs = Tabs::default();
            let ctx =
                ToolContext::new(Arc::default(), Arc::new(tabs.clone()), std::env::temp_dir());
            let waited = call_json(&WaitForRequest, &ctx, args).await;
            assert_eq!(waited["timedOut"], json!(true));
            assert_eq!(*tabs.asked.lock().unwrap(), asked);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn bad_timeout_is_refused() {
        let ctx = ToolContext::for_tests();
        let refused = call(&WaitForRequest, &ctx, json!({ "timeoutMs": 60_000 })).await;
        assert!(refused.unwrap_err().contains("timeoutMs"));
    }

    #[tokio::test(start_paused = true)]
    async fn outside_caller_sees_credential_query_values_masked() {
        let ctx = ToolContext::for_tests();
        let url = "https://api.test/api/me?page=2&access_token=abcdefghijklmnop&key=k1#id_token=zyxwvutsrqponmlk";
        put(&ctx, request("1", url, "GET", "Fetch"), OLD);
        let args = json!({ "path": "/me", "since": 0 });
        let inside = call_json(&WaitForRequest, &ctx, args.clone()).await;
        assert_eq!(inside["request"]["url"], json!(url));
        let outside: Value = serde_json::from_str(
            &rever_tools_api::caller::as_external(call(&WaitForRequest, &ctx, args))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            outside["request"]["url"],
            json!("https://api.test/api/me?page=2&access_token=****&key=****#id_token=****")
        );
    }

    /// Without `tab` a wait counts the caller's own tabs: the selected tab, and for
    /// an outside caller its agent tabs too. Never the user's other tabs, nor a
    /// request no tab sent. `tab` names one tab.
    #[tokio::test(start_paused = true)]
    async fn waits_count_the_callers_own_tabs_or_the_tab_named() {
        use rever_tools_api::caller::as_external;
        use rever_tools_api::tool::{TabAgent, TabInfo, TabOwner};

        let tab = |number: u32, id: u64, active: bool, opened_by: TabOwner| TabInfo {
            number,
            id,
            active,
            opened_by,
            ..TabInfo::default()
        };
        let ctx = crate::test_support::ctx_with(Arc::new(crate::test_support::FakeBrowser {
            tabs: vec![
                tab(1, 10, true, TabOwner::User),
                tab(2, 20, false, TabOwner::User),
                tab(3, 30, false, TabOwner::Agent),
                TabInfo {
                    agent: Some(TabAgent {
                        label: "codex".to_owned(),
                        gone: false,
                        mine: false,
                    }),
                    ..tab(4, 40, false, TabOwner::Agent)
                },
            ],
            ..Default::default()
        }));
        let sent = |id: &str, tab: Option<u64>, at: u64| {
            let mut patch = request(id, "https://api.test/api/cart", "GET", "Fetch");
            patch.tab_id = tab;
            put(&ctx, patch, at);
        };
        sent("none", None, 10_000);
        sent("user", Some(20), 10_001);
        sent("other agent", Some(40), 10_001);
        sent("agent", Some(30), 10_002);
        sent("selected", Some(10), 10_003);
        let found = |value: Value| value["request"]["requestId"].clone();
        let args = json!({ "path": "/api/cart", "since": 0 });
        let app = call_json(&WaitForRequest, &ctx, args.clone()).await;
        assert_eq!(found(app), json!("selected"));
        let outside = as_external(call_json(&WaitForRequest, &ctx, args)).await;
        assert_eq!(found(outside), json!("agent"));
        let named = json!({ "path": "/api/cart", "since": 0, "tab": "t2" });
        assert_eq!(
            found(call_json(&WaitForRequest, &ctx, named).await),
            json!("user")
        );
        let gone = json!({ "path": "/api/cart", "tab": "t9" });
        assert!(
            call(&WaitForRequest, &ctx, gone)
                .await
                .unwrap_err()
                .contains("no open tab t9")
        );
    }
}
