//! The wait after an action: it ends when the page the action led to is there and
//! quiet, or soon when the action set nothing off. It reads what the engine reports
//! ([`LoadState`]) and sends the page nothing, so it costs the page nothing.

use std::time::Duration;

use rever_core::traffic::{ListFilter, StoredRequest};
use rever_tools_api::tool::{Browser, LoadState, SentRequest, TabInfo, ToolContext};
use tokio::time::Instant;

use crate::human_input::TabKey;
use crate::{Tab, lock, now_ms};

/// How often a wait tells the app that an agent still works in the tab.
const RENEW: Duration = Duration::from_secs(2);
/// Time between two looks.
const POLL: Duration = Duration::from_millis(20);
/// The page is quiet when nothing happened for this long.
const QUIET: Duration = Duration::from_millis(100);
/// How long a new page may take to answer. The call ends without a snapshot after it:
/// the page before it is not what the action led to.
const LOAD_LIMIT: Duration = Duration::from_secs(10);
/// How long the wait goes on once the page is there: for its load event, and for the
/// requests it sent. An image that hangs or a page that polls forever ends here.
const THERE_LIMIT: Duration = Duration::from_millis(1500);
/// What a page does in its time to react, in frames: about 250 ms of one that has the
/// processor for itself. One that shares it with others gets longer: the script a click
/// asked for had come there and had not run yet when the time was over.
const REACT_FRAMES: u64 = 12;
/// The same for [`QUIET`]: the script that answered last still has to run.
const QUIET_FRAMES: u64 = 6;
/// A page that painted nothing for this long shows nothing that moves, so its frames do
/// not tell how far it is. After a pointer action the cursor turns for 1.5 s.
const STILL: Duration = Duration::from_millis(300);
/// How long a page may take to handle the input of the action.
const INPUT_LIMIT: Duration = Duration::from_secs(1);
/// How long a navigation may take to start.
const START_LIMIT: Duration = Duration::from_secs(1);
/// A script or stylesheet nobody answered by then came from the cache, which the
/// captured traffic does not show.
const PART_LIMIT: Duration = Duration::from_millis(500);
/// A navigation that sent no request, or whose answer made no page, for this long leads
/// nowhere: a download, an empty answer. The engine says so itself, but not while the
/// page before it still loads.
const NOWHERE_LIMIT: Duration = Duration::from_secs(3);
/// What a call keeps of its time limit for the snapshot after the wait.
const SNAPSHOT_TIME: Duration = Duration::from_secs(8);
/// How long before the action a call may have gone out and still take an answer.
const EARLIER_MS: u64 = 10_000;

tokio::task_local! {
    /// When the bounded call this code runs in is cut ([`crate::gestures::bounded`]).
    pub(crate) static CALL_END: Instant;
}

/// What an action may set off.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Expect {
    /// A new page, or an address inside the page: the call asked for one.
    Load,
    /// A step in the history, which may be one inside the page.
    Move,
    /// Anything. A page that sends and loads nothing gets this long to react, which
    /// covers a short timer or an animation.
    React(Duration),
}

impl Expect {
    /// After a click, a named key and other single steps.
    pub(crate) const STEP: Self = Self::React(Duration::from_millis(300));
    /// After text or a hover: fields wait for the next key before they ask the server,
    /// and menus open with a delay.
    pub(crate) const DELAYED: Self = Self::React(Duration::from_millis(500));
    /// After text in a field that searches while somebody types: it waits longer for the
    /// next letter.
    pub(crate) const SEARCHED: Self = Self::React(Duration::from_millis(1000));
}

/// The page right before an action, to tell what the action set off.
#[derive(Clone, Debug)]
pub(crate) struct Before {
    /// The page's [`TabInfo::id`] and what the engine knew of it. `None` when it does
    /// not report loads or the tab has no page yet.
    page: Option<(u64, LoadState)>,
    /// The highest number a tab had: a tab with a higher one is new.
    newest: u32,
    pub at_ms: u64,
}

impl Before {
    pub(crate) fn of(browser: &dyn Browser, tabs: &[TabInfo], index: Option<usize>) -> Self {
        let id = index.and_then(|index| tabs.get(index)).map(|tab| tab.id);
        Self {
            page: id.and_then(|id| Some((id, browser.load_state(id)?))),
            newest: tabs.iter().map(|tab| tab.number).max().unwrap_or(0),
            at_ms: now_ms(),
        }
    }

    /// The page of the tab named, or of the selected tab, as it is now.
    pub(crate) async fn now(browser: &dyn Browser, tab: Option<TabKey>) -> Self {
        let tabs = browser.tabs().await.unwrap_or_default();
        let index = match tab {
            Some(tab) => tab.place_in(&tabs),
            None => tabs.iter().position(|tab| tab.active),
        };
        Self::of(browser, &tabs, index)
    }

    /// What the engine knew of the page.
    pub(crate) fn state(&self) -> Option<&LoadState> {
        self.page.as_ref().map(|(_, state)| state)
    }

    /// What the engine knows of the page now.
    pub(crate) fn look(&self, browser: &dyn Browser) -> Option<LoadState> {
        browser.load_state(self.page.as_ref()?.0)
    }

    /// Wait until the page handled the tools' input, then tell how many presses the
    /// engine dropped so far. A page that is left does not handle the rest.
    pub(crate) async fn lost_input(&self, browser: &dyn Browser) -> u64 {
        let start = Instant::now();
        loop {
            let Some(state) = self.look(browser) else {
                return 0;
            };
            if !state.input_waits || state.pending || start.elapsed() >= INPUT_LIMIT {
                return state.input_lost;
            }
            tokio::time::sleep(POLL / 4).await;
        }
    }

    /// Wait until the page painted another frame, `limit` at most.
    pub(crate) async fn next_frame(&self, browser: &dyn Browser, limit: Duration) {
        let start = Instant::now();
        let Some(first) = self.look(browser) else {
            return;
        };
        while start.elapsed() < limit
            && self
                .look(browser)
                .is_some_and(|state| state.frames == first.frames)
        {
            tokio::time::sleep(POLL / 4).await;
        }
    }
}

/// What the engine knows of the page now: of the tab named, or of the selected one.
pub(crate) async fn page_state(browser: &dyn Browser, tab: Option<TabKey>) -> Option<LoadState> {
    Before::now(browser, tab).await.page.map(|(_, state)| state)
}

/// Why no page came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Missing {
    /// No navigation started.
    NotStarted,
    /// The history has no entry that way.
    NoEntry,
    /// The new page did not answer in time.
    NotAnswered,
}

/// Follows a page from an action to what the action led to.
pub(crate) struct Watch<'a> {
    ctx: &'a ToolContext,
    pub page: u64,
    before: LoadState,
    at_ms: u64,
    expect: Expect,
    until: Instant,
    /// The page as the last wait left it.
    left: LoadState,
}

impl<'a> Watch<'a> {
    fn new(ctx: &'a ToolContext, page: u64, before: LoadState, at_ms: u64, expect: Expect) -> Self {
        let now = Instant::now();
        let call = CALL_END.try_with(|end| end.checked_sub(SNAPSHOT_TIME).unwrap_or(now));
        let until = (now + LOAD_LIMIT).min(call.unwrap_or(now + LOAD_LIMIT));
        Self {
            ctx,
            page,
            left: before.clone(),
            before,
            at_ms,
            expect,
            until,
        }
    }

    /// `None` when the engine does not report the loads of this page.
    pub(crate) async fn start(
        ctx: &'a ToolContext,
        tab: Option<&Tab>,
        before: &Before,
        expect: Expect,
    ) -> Option<Self> {
        let page = match &before.page {
            Some(page) => page.clone(),
            // A tab that slept has its page only since the address was given.
            None if matches!(expect, Expect::Load) => {
                let now = Before::now(ctx.browser.as_ref(), tab.map(|tab| tab.key)).await;
                (now.page?.0, LoadState::default())
            }
            None => return None,
        };
        Some(Self::new(ctx, page.0, page.1, before.at_ms, expect))
    }

    /// Whether the page went on to another one since the last wait.
    pub(crate) fn went_on(&self) -> bool {
        self.ctx.browser.load_state(self.page).is_some_and(|state| {
            state.navigations > self.left.navigations || (state.pending && !self.left.pending)
        })
    }

    /// Whether the action asked for a document and the page before it stayed: a download
    /// or an empty answer. Ask after the snapshot, when the engine told all it had to.
    pub(crate) fn led_nowhere(&self) -> bool {
        self.ctx.browser.load_state(self.page).is_some_and(|state| {
            state.asked > self.before.asked && state.shown == self.before.shown
        })
    }

    /// How many requests the page sent since the action that have no whole answer now: its
    /// calls, and scripts, stylesheets and frames. One of the latter may be from the cache
    /// ([`PART_LIMIT`]).
    pub(crate) fn running(&self) -> (usize, usize) {
        let state = self.ctx.browser.load_state(self.page);
        state.map_or((0, 0), |state| self.unanswered(&state))
    }

    /// Follow the tab the action opened, if the app selected one since `before`.
    pub(crate) async fn popup(&mut self, before: &Before) -> bool {
        let tabs = self.ctx.browser.tabs().await.unwrap_or_default();
        let opened = tabs
            .iter()
            .find(|tab| tab.active && tab.number > before.newest && tab.id != self.page);
        let Some(tab) = opened else {
            return false;
        };
        self.page = tab.id;
        self.before = LoadState::default();
        self.left = LoadState::default();
        true
    }

    /// Wait until the page the action led to is there and quiet. It is there with its
    /// document; the load event and the requests get [`THERE_LIMIT`] more.
    pub(crate) async fn arrived(&mut self) -> Result<(), Missing> {
        let start = Instant::now();
        let mut seen = None;
        let mut changed = (start, 0);
        let mut there = None;
        let mut answered = None;
        let mut renewed = start;
        let mut painted = (start, 0);
        loop {
            if renewed.elapsed() >= RENEW {
                renewed = Instant::now();
                self.keep_running().await;
            }
            // A tab that closed has nothing to wait for.
            let Some(state) = self.ctx.browser.load_state(self.page) else {
                return Ok(());
            };
            let now = Instant::now();
            // The page that was loading before a step in the history is not that step.
            let other = self.before.pending && matches!(self.expect, Expect::Move);
            let navigated =
                state.navigations > self.before.navigations || (self.before.pending && !other);
            if other && !navigated && now - start >= START_LIMIT {
                return Err(Missing::NoEntry);
            }
            // A navigation still pending here leads nowhere, so it has no load to wait for.
            let loading = navigated && state.loading && !state.pending;
            let (calls, parts) = if state.pending || loading {
                (0, 0)
            } else {
                self.unanswered(&state)
            };
            let key = (
                (state.navigations, state.pending, state.loading, state.shown),
                (state.sent_count, state.input_waits, calls, parts),
            );
            if seen != Some(key) {
                seen = Some(key);
                changed = (now, state.frames);
            }
            let quiet = now - changed.0;
            if painted.1 != state.frames {
                painted = (now, state.frames);
            }
            let nowhere = state.pending && self.nowhere(&state, now, quiet, &mut answered);
            if nowhere {
                let browser = &self.ctx.browser;
                browser.leads_nowhere(self.page, state.navigations);
            }
            if state.pending && !nowhere {
                there = None;
                if now >= self.until {
                    return Err(Missing::NotAnswered);
                }
            } else if !state.input_waits || now - start >= INPUT_LIMIT {
                let (since, frames) = *there.get_or_insert((now, state.frames));
                let waited = now - since;
                let moved = navigated || (!other && state.shown > self.before.shown);
                let reacts = matches!(self.expect, Expect::React(_)) && !navigated;
                let react = match self.expect {
                    Expect::React(time) if reacts => time,
                    Expect::Load | Expect::Move if !moved => START_LIMIT,
                    _ => Duration::ZERO,
                };
                let behind = reacts
                    && now - painted.0 < STILL
                    && state.frames < (frames + REACT_FRAMES).max(changed.1 + QUIET_FRAMES);
                let busy = loading || calls > 0 || (parts > 0 && quiet < PART_LIMIT) || behind;
                let done = waited >= react && !busy && quiet >= QUIET;
                if done || waited >= THERE_LIMIT || now >= self.until {
                    match self.expect {
                        Expect::Load if !moved => return Err(Missing::NotStarted),
                        Expect::Move if !moved => return Err(Missing::NoEntry),
                        _ => {}
                    }
                    self.left = state;
                    return Ok(());
                }
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Ask for the tab's address: without a command for 5 seconds a tab counts as left,
    /// and its frames come slower or not at all.
    async fn keep_running(&self) {
        let browser = &self.ctx.browser;
        let tabs = browser.tabs().await.unwrap_or_default();
        let tab = tabs.iter().find(|tab| tab.id == self.page);
        if let Some(page) = tab.and_then(|tab| browser.for_tab_number(tab.number)) {
            let _ = page.page().await;
        }
    }

    /// Whether the pending navigation leads to no page.
    fn nowhere(
        &self,
        state: &LoadState,
        now: Instant,
        quiet: Duration,
        answered: &mut Option<Instant>,
    ) -> bool {
        let Some((url, at_ms)) = &state.awaited else {
            return quiet >= NOWHERE_LIMIT;
        };
        // The capture has a request once its answer began. The request before a redirect
        // has the same address and an earlier answer.
        let begun = self.rows(at_ms + 1, |rows| rows.iter().any(|row| row.url == *url));
        // Another address: the document came and its first part takes long.
        if !begun || state.shown > self.before.shown {
            *answered = None;
            return false;
        }
        now - *answered.get_or_insert(now) >= NOWHERE_LIMIT
    }

    /// Requests the page sent since the action that have no whole answer yet: `fetch`
    /// calls, and scripts, stylesheets and frames. One that failed stays in the count,
    /// since the capture never gets it.
    fn unanswered(&self, state: &LoadState) -> (usize, usize) {
        let ours = |sent: &SentRequest| sent.number > self.before.sent_count;
        if !state.sent.iter().any(ours) {
            return (0, 0);
        }
        // A call from before the action may be on its way to the same address: each one
        // takes the first answer that began after it went out.
        let since = self.at_ms.saturating_sub(EARLIER_MS);
        self.rows(since, |rows| {
            let mut whole: Vec<&StoredRequest> = rows.to_vec();
            whole.retain(|row| row.completed_at.is_some());
            whole.sort_by_key(|row| row.started_at);
            let (mut calls, mut parts) = (0, 0);
            for sent in state.sent.iter().filter(|sent| sent.at_ms >= since) {
                let answer = whole
                    .iter()
                    .position(|row| row.started_at >= sent.at_ms && row.url == sent.url);
                match answer {
                    Some(at) => drop(whole.remove(at)),
                    None if !ours(sent) => {}
                    None if sent.call => calls += 1,
                    None => parts += 1,
                }
            }
            (calls, parts)
        })
    }

    /// Read the page's captured requests since `since`, without the checks the engine
    /// sends before a call to another site: they have the address of the call.
    fn rows<T>(&self, since: u64, read: impl FnOnce(&[&StoredRequest]) -> T) -> T {
        let filter = ListFilter {
            tab_id: Some(self.page),
            since: Some(since),
            limit: Some(500),
            ..ListFilter::default()
        };
        let traffic = lock(&self.ctx.traffic);
        let mut rows = traffic.list(&filter);
        rows.retain(|row| !row.method.eq_ignore_ascii_case("OPTIONS"));
        read(&rows)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rever_core::traffic::RequestPatch;
    use rever_tools_api::tool::{Input, Tool};
    use serde_json::{Value, json};

    use super::*;
    use crate::browser::{
        BrowserClick, BrowserClickModified, BrowserHistory, BrowserHover, BrowserNavigate,
        BrowserPressKey, BrowserScroll, BrowserSnapshot,
    };
    use crate::test_support::{FakeBrowser, call, context};
    use crate::{Args, tab_target};

    type Chapter = (u64, LoadState, Value);

    /// A page with one button, at `/<name>`.
    fn page(name: &str) -> Value {
        json!({
            "meta": { "url": format!("https://a.test/{name}"), "title": name },
            "nodes": [
                { "nodeId": "1", "role": { "value": "RootWebArea" }, "name": { "value": name }, "childIds": ["2"] },
                { "nodeId": "2", "role": { "value": "button" }, "name": { "value": "Save" }, "backendDOMNodeId": 10 }
            ]
        })
    }

    #[tokio::test]
    async fn the_page_before_an_action_is_of_the_tab_named_when_one_in_front_closed() {
        let (browser, ctx) = context(FakeBrowser {
            tab_pages: (0..3).map(|_| Arc::new(FakeBrowser::new())).collect(),
            ..FakeBrowser::new()
        });
        *browser.story.lock().unwrap() = vec![(0, idle(), page("one"))];
        *browser.tabs.lock().unwrap() = [1, 12, 13]
            .map(|number| TabInfo {
                number,
                id: 100 + u64::from(number),
                ..TabInfo::default()
            })
            .into();
        browser.close_after_lists(1, 1);
        let tab = tab_target(&ctx, &Args(json!({ "tab": "t12" }))).await;
        let tab = tab.unwrap().unwrap();
        let before = Before::now(browser.as_ref(), Some(tab.key)).await;
        assert_eq!(before.page.map(|(id, _)| id), Some(112));
        // A tab that closed has no page, not the page of another tab.
        let gone = Before::now(browser.as_ref(), Some(TabKey::Number(1))).await;
        assert!(gone.page.is_none());
    }

    /// The first page, loaded.
    fn idle() -> LoadState {
        LoadState {
            navigations: 1,
            shown: 1,
            ..LoadState::default()
        }
    }

    /// A navigation that waits for its document.
    fn pending() -> LoadState {
        LoadState {
            navigations: 2,
            asked: 1,
            pending: true,
            loading: true,
            awaited: Some(("https://a.test/new".to_owned(), now_ms())),
            ..idle()
        }
    }

    /// The new page, loading or loaded.
    fn there(loading: bool) -> LoadState {
        LoadState {
            navigations: 2,
            asked: 1,
            shown: 2,
            loading,
            ..idle()
        }
    }

    /// The old page until `start`, the new one from `shown` on and loaded at `loaded`.
    fn to_a_new_page(start: u64, shown: u64, loaded: u64) -> Vec<Chapter> {
        vec![
            (0, idle(), page("old")),
            (start, pending(), page("old")),
            (shown, there(true), page("new")),
            (loaded, there(false), page("new")),
        ]
    }

    fn calls_sent(count: u64) -> LoadState {
        let sent = |number| SentRequest {
            number,
            url: "https://a.test/api".to_owned(),
            at_ms: now_ms(),
            call: true,
        };
        LoadState {
            sent: (1..=count).map(sent).collect(),
            sent_count: count,
            ..idle()
        }
    }

    /// Run a tool in a page that goes through `story`. The result and how long it took.
    async fn run(
        tool: &dyn Tool,
        args: Value,
        story: Vec<Chapter>,
    ) -> (Result<String, String>, u128) {
        let (browser, ctx) = told(story).await;
        // The key tool asks whether the page has the focus.
        browser
            .evaluations
            .lock()
            .unwrap()
            .push_back(Ok(json!(true)));
        let start = Instant::now();
        let result = call(tool, &ctx, args).await;
        (result, start.elapsed().as_millis())
    }

    /// The page of `story`, with the ref `r1` handed out.
    async fn told(story: Vec<Chapter>) -> (std::sync::Arc<FakeBrowser>, ToolContext) {
        let browser = FakeBrowser {
            story: std::sync::Mutex::new(story),
            tab_pages: vec![std::sync::Arc::default()],
            ..FakeBrowser::new()
        };
        let (browser, ctx) = context(browser);
        *browser.tabs.lock().unwrap() = vec![TabInfo {
            id: 7,
            number: 1,
            active: true,
            ..TabInfo::default()
        }];
        call(&BrowserSnapshot, &ctx, json!({})).await.unwrap();
        (browser, ctx)
    }

    fn enter() -> Value {
        json!({ "key": "Enter" })
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_that_navigates_answers_with_the_new_page_soon_after_its_load() {
        let (text, took) = run(&BrowserPressKey, enter(), to_a_new_page(20, 60, 120)).await;
        let text = text.unwrap();
        assert!(text.contains("url: https://a.test/new\n"), "{text}");
        assert!((220..350).contains(&took), "{took}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_that_sets_nothing_off_takes_a_third_of_a_second() {
        let story = vec![(0, idle(), page("old"))];
        let (text, took) = run(&BrowserPressKey, enter(), story).await;
        assert!(text.unwrap().contains("url: https://a.test/old\n"));
        assert!((300..450).contains(&took), "{took}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_server_is_waited_for_and_the_old_page_never_shown() {
        let story = to_a_new_page(20, 6000, 6100);
        let (text, took) = run(&BrowserPressKey, enter(), story).await;
        let text = text.unwrap();
        assert!(text.contains("url: https://a.test/new\n"), "{text}");
        assert!((6100..6400).contains(&took), "{took}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_wait_keeps_its_tab_running() {
        let (browser, ctx) = told(to_a_new_page(20, 5000, 5100)).await;
        call(&BrowserClick, &ctx, json!({ "ref": "r1" }))
            .await
            .unwrap();
        assert_eq!(browser.tab_pages[0].calls(), ["page", "page"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_never_answers_ends_without_a_snapshot_of_the_old_page() {
        let story = to_a_new_page(20, 60_000, 60_000);
        let (text, took) = run(&BrowserPressKey, enter(), story).await;
        let text = text.unwrap();
        assert!(text.starts_with("pressed Enter\n\nThe action was done, so do not repeat it."));
        assert!(!text.contains("a.test/old"), "{text}");
        assert!((10_000..10_200).contains(&took), "{took}");
    }

    /// A captured request of the page at `url`, answered at `started_at`.
    fn row(id: &str, method: &str, url: &str, started_at: u64) -> RequestPatch {
        RequestPatch {
            request_id: id.to_owned(),
            url: Some(url.to_owned()),
            method: Some(method.to_owned()),
            started_at: Some(started_at),
            completed_at: Some(started_at),
            tab_id: Some(7),
            ..RequestPatch::default()
        }
    }

    /// A click whose call still waits for its answer: the page shows nothing new, and the
    /// agent has to hear that it may still come.
    #[tokio::test(start_paused = true)]
    async fn a_page_that_did_not_change_yet_is_told_from_one_that_did_not_react() {
        use rever_tools_api::caller::{AgentId, as_external_agent};
        use rever_tools_api::tool::{TabAgent, TabOwner};
        let shop = || {
            let mut page = page("shop");
            for i in 0..40 {
                let id = format!("t{i}");
                let inside = page["nodes"][0]["childIds"].as_array_mut().unwrap();
                inside.push(json!(id));
                let name = format!("Product number {i}");
                let nodes = page["nodes"].as_array_mut().unwrap();
                nodes.push(json!({ "nodeId": id, "role": { "value": "StaticText" }, "name": { "value": name } }));
            }
            page
        };
        let sent = vec![(0, idle(), shop()), (20, calls_sent(1), shop())];
        for (story, running) in [(sent, true), (vec![(0, idle(), shop())], false)] {
            let (browser, ctx) = told(story).await;
            {
                let mut tabs = browser.tabs.lock().unwrap();
                tabs[0].opened_by = TabOwner::Agent;
                tabs[0].agent = Some(TabAgent {
                    label: "claude".to_owned(),
                    gone: false,
                    mine: true,
                });
            }
            let tab = Tab {
                key: TabKey::Number(1),
                number: 1,
                browser: ctx.browser.clone(),
                whole: false,
            };
            let before = Before::now(ctx.browser.as_ref(), Some(tab.key)).await;
            let answer = || async {
                let answer = crate::browser::snapshot_after_in(
                    &ctx,
                    Some(&tab),
                    &before,
                    Expect::STEP,
                    "clicked r1",
                );
                let agent = AgentId::from_wire(Some("pid:1:1"));
                as_external_agent(agent, answer).await.unwrap()
            };
            answer().await;
            *browser.acted.lock().unwrap() = Some(Instant::now());
            let text = answer().await;
            assert!(text.contains(crate::short_answer::NOTHING), "{text}");
            let note = "[1 request(s) of this action had not finished when the page was read";
            assert_eq!(text.contains(note), running, "{text}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_redirect_to_a_slow_page_is_waited_for() {
        // The request after a redirect names the first address, which has its answer.
        let story = to_a_new_page(20, 7000, 7100);
        let (_, at_ms) = story[1].1.awaited.clone().unwrap();
        let (_, ctx) = told(story).await;
        let redirect = row("1", "POST", "https://a.test/new", at_ms);
        lock(&ctx.traffic).upsert(redirect, at_ms);
        let text = call(&BrowserClick, &ctx, json!({ "ref": "r1" })).await;
        let text = text.unwrap();
        assert!(text.contains("url: https://a.test/new\n"), "{text}");
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_answer_of_its_own_request_ends_the_wait_for_a_call() {
        let api = "https://a.test/api";
        let later = now_ms() + 1000;
        let cases = [
            // The check the engine sends before a call to another site.
            (1, vec![row("1", "OPTIONS", api, later)], true),
            // The answer of a call that went out before the action.
            (0, vec![row("1", "POST", api, later)], true),
            (1, vec![row("1", "POST", api, later)], false),
            (
                0,
                vec![row("1", "POST", api, later), row("2", "POST", api, later)],
                false,
            ),
        ];
        for (ours, rows, waits) in cases {
            // One call goes out after the action, and another one before it for `ours` 0.
            let count = 2 - ours;
            let story = vec![
                (0, calls_sent(count - 1), page("old")),
                (20, calls_sent(count), page("old")),
            ];
            let (_, ctx) = told(story).await;
            for row in rows {
                lock(&ctx.traffic).upsert(row, later);
            }
            let start = Instant::now();
            call(&BrowserClick, &ctx, json!({ "ref": "r1" }))
                .await
                .unwrap();
            let took = start.elapsed();
            assert_eq!(took > Duration::from_millis(1400), waits, "{took:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_step_that_keeps_the_address_did_not_open_an_empty_page() {
        // Back over `history.pushState(1, '')`: a navigation without a document.
        let step = LoadState {
            navigations: 2,
            ..idle()
        };
        let story = vec![(0, idle(), page("old")), (10, step, page("old"))];
        let args = json!({ "direction": "back" });
        let (text, _) = run(&BrowserHistory, args, story).await;
        let text = text.unwrap();
        assert!(
            text.starts_with("went back to https://a.test/old\n\n---"),
            "{text}"
        );
    }

    /// The page drops what `lost` counts and paints `then` 80 ms after it.
    fn dropped(lost: LoadState, then: LoadState) -> Vec<Chapter> {
        let waits = LoadState {
            input_waits: true,
            ..idle()
        };
        vec![
            (0, waits, page("old")),
            (10, lost, page("old")),
            (80, LoadState { frames: 1, ..then }, page("old")),
        ]
    }

    #[tokio::test(start_paused = true)]
    async fn a_hover_the_page_did_not_see_is_done_again_with_the_next_frame() {
        let lost = LoadState {
            moves_lost: 1,
            ..idle()
        };
        let (browser, ctx) = told(dropped(lost.clone(), lost)).await;
        call(&BrowserHover, &ctx, json!({ "ref": "r1" }))
            .await
            .unwrap();
        // The engine ignores a move to the place the pointer is at.
        let to = |x| Input::MouseMove { x, y: 50.0 };
        assert_eq!(browser.inputs(), [to(100.0), to(100.5)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_press_does_not_go_out_again_in_another_page() {
        let lost = LoadState {
            input_lost: 1,
            ..idle()
        };
        let another = LoadState {
            shown: 2,
            ..lost.clone()
        };
        let (browser, ctx) = told(dropped(lost, another)).await;
        let error = call(&BrowserClick, &ctx, json!({ "ref": "r1" })).await;
        assert!(error.unwrap_err().contains("Nothing was pressed"));
        assert_eq!(browser.inputs().len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn an_image_that_hangs_ends_the_wait_1500_ms_after_the_page_is_there() {
        let story = to_a_new_page(20, 60, 60_000);
        let (text, took) = run(&BrowserPressKey, enter(), story).await;
        assert!(text.unwrap().contains("url: https://a.test/new\n"));
        assert!((1500..1700).contains(&took), "{took}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_page_that_polls_forever_ends_the_wait() {
        let story = (0..200)
            .map(|n| (n * 50, calls_sent(n.min(60)), page("old")))
            .collect();
        let (text, took) = run(&BrowserPressKey, enter(), story).await;
        assert!(text.unwrap().contains("url: https://a.test/old\n"));
        assert!((1500..1700).contains(&took), "{took}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_page_that_answers_a_call_and_navigates_then_is_followed() {
        let sent = |state: LoadState| LoadState {
            sent: calls_sent(1).sent,
            sent_count: 1,
            ..state
        };
        let story = vec![
            (0, idle(), page("old")),
            (20, sent(idle()), page("old")),
            (640, sent(pending()), page("old")),
            (700, there(false), page("new")),
        ];
        let (browser, ctx) = told(story).await;
        let traffic = ctx.traffic.clone();
        let answer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            let patch = RequestPatch {
                request_id: "1".to_owned(),
                url: Some("https://a.test/api".to_owned()),
                method: Some("POST".to_owned()),
                resource_type: Some("XHR".to_owned()),
                completed_at: Some(now_ms()),
                tab_id: Some(7),
                ..RequestPatch::default()
            };
            lock(&traffic).upsert(patch, now_ms());
        });
        let text = call(&BrowserClick, &ctx, json!({ "ref": "r1" })).await;
        let text = text.unwrap();
        answer.await.unwrap();
        assert!(text.contains("url: https://a.test/new\n"), "{text}");
        assert!(!browser.inputs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn back_and_forward_answer_with_the_page_they_led_to() {
        for direction in ["back", "forward"] {
            // The engine reports the start of a step in the history twice.
            let mut story = to_a_new_page(10, 60, 120);
            for (_, state, _) in &mut story[1..] {
                state.navigations = 3;
            }
            let args = json!({ "direction": direction });
            let (text, took) = run(&BrowserHistory, args, story).await;
            let text = text.unwrap();
            assert!(
                text.starts_with(&format!("went {direction} to https://a.test/new\n")),
                "{text}"
            );
            assert!(text.contains("url: https://a.test/new\n"), "{text}");
            assert!((220..300).contains(&took), "{took}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn back_inside_the_page_needs_no_navigation() {
        let moved = LoadState { shown: 2, ..idle() };
        let story = vec![(0, idle(), page("old")), (10, moved, page("old#1"))];
        let args = json!({ "direction": "back" });
        let (text, took) = run(&BrowserHistory, args, story).await;
        assert!(text.unwrap().contains("url: https://a.test/old#1\n"));
        assert!((100..200).contains(&took), "{took}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_step_past_the_end_of_the_history_is_an_error() {
        let story = vec![(0, idle(), page("old"))];
        let args = json!({ "direction": "forward" });
        let (text, _) = run(&BrowserHistory, args, story).await;
        assert_eq!(text, Err("There is nothing to go forward to.".to_owned()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_page_that_was_loading_is_not_a_step_in_the_history() {
        for shown in [60, 5_000] {
            let mut story = to_a_new_page(0, shown, shown + 60);
            story.remove(0);
            let args = json!({ "direction": "back" });
            let (text, took) = run(&BrowserHistory, args, story).await;
            assert_eq!(text, Err("There is nothing to go back to.".to_owned()));
            assert!((1000..1100).contains(&took), "{took}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_navigation_that_does_not_start_is_an_error() {
        let story = vec![(0, idle(), page("old"))];
        let args = json!({ "url": "https://a.test/new" });
        let (text, _) = run(&BrowserNavigate, args, story).await;
        let error = text.unwrap_err();
        assert!(error.contains("did not start to load"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_without_a_page_says_so() {
        let stopped = LoadState {
            navigations: 2,
            asked: 1,
            ..idle()
        };
        let story = vec![
            (0, idle(), page("old")),
            (10, pending(), page("old")),
            (50, stopped, page("old")),
        ];
        let args = json!({ "url": "https://a.test/file.zip" });
        let (text, _) = run(&BrowserNavigate, args, story).await;
        let text = text.unwrap();
        assert!(text.contains("[the address opened no page"), "{text}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_navigation_the_engine_never_ends_leads_nowhere_once_it_was_answered() {
        // An empty answer while an image of the page before it still loads.
        let story = vec![
            (0, idle(), page("old")),
            (10, pending(), page("old")),
            (60_000, idle(), page("old")),
        ];
        let (_, ctx) = told(story).await;
        let empty = row("1", "GET", "https://a.test/new", now_ms() + 1000);
        lock(&ctx.traffic).upsert(empty, now_ms());
        let start = Instant::now();
        let text = call(&BrowserClick, &ctx, json!({ "ref": "r1" })).await;
        assert!(text.unwrap().contains("url: https://a.test/old\n"));
        assert!((3000..3400).contains(&start.elapsed().as_millis()));
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_does_not_wait_for_the_load_it_replaces() {
        // The old page waits for a server that never answers.
        let mut story = to_a_new_page(0, 60, 120);
        story.remove(0);
        let (browser, ctx) = told(story).await;
        browser
            .input(Input::MouseMove { x: 1.0, y: 1.0 })
            .await
            .unwrap();
        let start = Instant::now();
        let args = json!({ "url": "https://a.test/new" });
        let text = call(&BrowserNavigate, &ctx, args).await.unwrap();
        assert!(text.contains("url: https://a.test/new\n"), "{text}");
        assert!(start.elapsed() < Duration::from_millis(600));
        // The snapshot comes after it.
        let asked = "navigate:https://a.test/new".to_owned();
        assert!(browser.calls().contains(&asked));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_press_goes_out_again_with_the_next_frame() {
        let lost = LoadState {
            input_lost: 1,
            ..idle()
        };
        let story = dropped(lost.clone(), lost);
        let (browser, ctx) = told(story).await;
        call(&BrowserClick, &ctx, json!({ "ref": "r1" }))
            .await
            .unwrap();
        // The page did not see the first move either, and the engine ignores a move to
        // the place the pointer is at.
        let click = |x| {
            [
                Input::MouseMove { x, y: 50.0 },
                Input::MouseDown { x, y: 50.0 },
                Input::MouseUp { x, y: 50.0 },
            ]
        };
        assert_eq!(browser.inputs(), [click(100.0), click(100.5)].concat());
    }

    /// Double-click a page that dropped `lost` presses and showed the document `shown`
    /// after that: what the tool said, and how many presses it sent.
    async fn double_click(lost: u64, shown: u64) -> (Result<String, String>, usize) {
        let lost = LoadState {
            input_lost: lost,
            ..idle()
        };
        let then = LoadState {
            shown,
            ..lost.clone()
        };
        let (browser, ctx) = told(dropped(lost, then)).await;
        let args = json!({ "ref": "r1", "clickCount": 2 });
        let said = call(&BrowserClickModified, &ctx, args).await;
        let down = |input: &&Input| matches!(input, Input::MouseButton { down: true, .. });
        (said, browser.inputs().iter().filter(down).count())
    }

    #[tokio::test(start_paused = true)]
    async fn a_script_that_just_came_gets_frames_to_run() {
        // A frame every 60 ms. The script comes with frame 8 and opens the box at frame 13.
        let story = (0..60)
            .map(|n| {
                let state = LoadState {
                    frames: n,
                    sent_count: u64::from(n >= 8),
                    ..idle()
                };
                (n * 60, state, page(if n < 13 { "closed" } else { "open" }))
            })
            .collect();
        let (text, took) = run(&BrowserClick, json!({ "ref": "r1" }), story).await;
        assert!(text.unwrap().contains("url: https://a.test/open\n"));
        assert!((840..920).contains(&took), "{took}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_page_short_of_processor_time_gets_longer_to_react() {
        // It paints every `frame` ms and opens what the click asked for after 7 frames.
        let click = async |frame: u64| {
            let story = (0..60)
                .map(|n| {
                    let shown = if n < 7 { "closed" } else { "open" };
                    (
                        n * frame,
                        LoadState {
                            frames: n,
                            ..idle()
                        },
                        page(shown),
                    )
                })
                .collect();
            run(&BrowserClick, json!({ "ref": "r1" }), story).await
        };
        for (frame, least, most) in [(16, 300, 350), (60, 720, 800), (250, 1500, 1600)] {
            let (text, took) = click(frame).await;
            let text = text.unwrap();
            let open = text.contains("url: https://a.test/open\n");
            // A page that needs longer than the limit is not waited for.
            assert_eq!(open, frame < 250, "{frame}: {text}");
            assert!((least..most).contains(&took), "{frame}: {took}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_double_click_the_page_dropped_goes_out_again() {
        let (said, presses) = double_click(2, 1).await;
        assert!(said.is_ok(), "{said:?}");
        assert_eq!(presses, 4);
    }

    #[tokio::test(start_paused = true)]
    async fn half_a_double_click_does_not_go_out_again() {
        // The click that landed changed nothing, or it opened another page.
        for shown in [1, 2] {
            let (said, presses) = double_click(1, shown).await;
            let error = said.unwrap_err();
            assert!(error.contains("Part of the gesture reached"), "{error}");
            assert_eq!(presses, 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_click_sends_one_move_and_a_press_and_a_scroll_starts_there() {
        let (browser, ctx) = told(vec![(0, idle(), page("old"))]).await;
        call(&BrowserClick, &ctx, json!({ "ref": "r1" }))
            .await
            .unwrap();
        let (x, y) = (100.0, 50.0);
        assert_eq!(
            browser.inputs(),
            [
                Input::MouseMove { x, y },
                Input::MouseDown { x, y },
                Input::MouseUp { x, y }
            ]
        );
        browser.inputs.lock().unwrap().clear();
        let _ = call(&BrowserScroll, &ctx, json!({ "deltaY": 50 })).await;
        assert!(
            matches!(browser.inputs()[0], Input::Wheel { x: at, y: down, .. } if (at, down) == (x, y))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn human_walks_the_pointer_and_is_refused_with_a_tab() {
        let (browser, ctx) = told(vec![(0, idle(), page("old"))]).await;
        let start = Instant::now();
        call(&BrowserClick, &ctx, json!({ "ref": "r1", "human": true }))
            .await
            .unwrap();
        let moves = browser
            .inputs()
            .iter()
            .filter(|input| matches!(input, Input::MouseMove { .. }))
            .count();
        assert!(moves >= 12, "{moves}");
        assert!(start.elapsed() >= Duration::from_millis(900));
        browser.inputs.lock().unwrap().clear();
        let args = json!({ "ref": "r1", "human": true, "tab": 0 });
        assert_eq!(
            call(&BrowserClick, &ctx, args).await,
            Err(crate::HUMAN_IN_TAB.to_owned())
        );
        assert!(browser.inputs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_popup_is_followed_to_its_page() {
        let (browser, ctx) = told(vec![(0, idle(), page("old"))]).await;
        // The app selects the tab the click opened, which loads for a while.
        let opened = browser.clone();
        let popup = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut tabs = opened.tabs.lock().unwrap();
            tabs[0].active = false;
            tabs.push(TabInfo {
                id: 8,
                number: 2,
                active: true,
                ..TabInfo::default()
            });
            let first = LoadState {
                navigations: 1,
                pending: true,
                loading: true,
                ..LoadState::default()
            };
            *opened.story.lock().unwrap() =
                vec![(0, first, page("blank")), (900, idle(), page("popup"))];
        });
        let text = call(&BrowserClick, &ctx, json!({ "ref": "r1" })).await;
        popup.await.unwrap();
        assert!(text.unwrap().contains("url: https://a.test/popup\n"));
    }

    #[tokio::test(start_paused = true)]
    async fn two_clicks_on_one_spot_do_not_make_a_double_click() {
        let (_, ctx) = told(vec![(0, idle(), page("old"))]).await;
        let click = || crate::gestures::click_ref(&ctx, "r1", crate::human_input::Pointer::Direct);
        click().await.unwrap();
        let start = Instant::now();
        click().await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(300));
    }

    #[tokio::test(start_paused = true)]
    async fn a_snapshot_of_a_page_being_left_says_so() {
        let (_, ctx) = told(vec![(0, pending(), page("old"))]).await;
        let text = call(&BrowserSnapshot, &ctx, json!({})).await.unwrap();
        assert!(text.starts_with("[another page is loading in this tab"));
    }
}
