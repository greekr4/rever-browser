//! What Servo reports about each page's loads and input, kept where a tool can read it
//! without a trip through the main thread: a tool that waits for a page asks many times
//! a second, and every command to the main thread redraws the window.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use net::request_interceptor::FIRST_URL_HEADER;
use rever_core::traffic::resource_type_of;
use rever_tools_api::tool::{LoadState, SentRequest};
use servo::{
    InputEventId, InputEventResult, LoadStatus, WebDriverLoadStatus, WebDriverLoadStatusMessage,
    WebResourceRequest,
};
use servo_base::generic_channel::{self, GenericSender};
use url::Url;

use crate::engine::webview_key;

/// How many of a page's last requests are kept. A tool looks at those its own action set
/// off, so an older one matters only while the tool runs.
const SENT_KEPT: usize = 64;

/// The pages by their [`webview_key`].
#[derive(Clone, Default)]
pub struct PageLoads(Arc<Mutex<HashMap<u64, Page>>>);

#[derive(Default)]
struct Page {
    state: LoadState,
    /// The address of the document shown.
    url: Option<Url>,
    /// `Started` is the last load status Servo reported: it does not report the one of
    /// the next document then.
    started: bool,
    /// The last navigation ended.
    ended: bool,
    /// Goes up when a document arrives, for one of them maybe twice.
    documents: u64,
    /// The address of the document the last navigation asked for first.
    document: Option<String>,
    /// [`LoadState::shown`] when the last navigation asked for its document.
    shown_before: u64,
    /// The tools' input events the page has not handled yet, and whether each one is a
    /// press.
    waiting: Vec<(InputEventId, bool)>,
}

impl Page {
    /// The document of the last navigation is there.
    fn arrived(&mut self) {
        self.documents += 1;
        self.state.pending = false;
        self.state.awaited = None;
        // The page before it takes its open requests with it, and Servo drops the
        // events it had not handled.
        self.state.sent.clear();
        self.waiting.clear();
        self.state.input_waits = false;
    }
}

impl PageLoads {
    fn pages(&self) -> MutexGuard<'_, HashMap<u64, Page>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn with(&self, page: u64, change: impl FnOnce(&mut Page)) {
        if let Some(page) = self.pages().get_mut(&page) {
            change(page);
        }
    }

    pub fn get(&self, page: u64) -> Option<LoadState> {
        self.pages().get(&page).map(|page| page.state.clone())
    }

    /// A number that changes when the page shows another document. `None` when the page is
    /// closed.
    pub fn documents(&self, page: u64) -> Option<u64> {
        self.pages().get(&page).map(|page| page.documents)
    }

    /// Where Servo sends the navigations of the pages it is asked to watch. A thread of
    /// its own takes them: the message does not wake the main thread.
    pub fn listen(&self) -> Option<GenericSender<WebDriverLoadStatusMessage>> {
        let (sender, statuses) = generic_channel::channel::<WebDriverLoadStatusMessage>()?;
        let loads = self.clone();
        std::thread::Builder::new()
            .name("page loads".to_owned())
            .spawn(move || {
                while let Ok(message) = statuses.recv() {
                    loads.navigation(webview_key(message.webview_id), message.status);
                }
            })
            .ok()?;
        Some(sender)
    }

    /// A page that was just made. Servo reports no start for its first load, and takes
    /// its status for `Started` already.
    pub fn opened(&self, page: u64) {
        let state = LoadState {
            navigations: 1,
            pending: true,
            loading: true,
            changed_at: Some(Instant::now()),
            ..LoadState::default()
        };
        let page_of = Page {
            state,
            started: true,
            ..Page::default()
        };
        self.pages().insert(page, page_of);
    }

    pub fn closed(&self, page: u64) {
        self.pages().remove(&page);
    }

    pub fn navigation(&self, page: u64, status: WebDriverLoadStatus) {
        self.with(page, |page| {
            match status {
                WebDriverLoadStatus::NavigationStart => {
                    page.state.navigations += 1;
                    page.state.pending = true;
                    page.state.loading = true;
                    page.ended = false;
                    page.document = None;
                }
                WebDriverLoadStatus::NavigationStop | WebDriverLoadStatus::Complete => {
                    page.state.pending = false;
                    page.state.loading = false;
                    page.state.awaited = None;
                    page.ended = true;
                }
                // Servo never sends it.
                WebDriverLoadStatus::Blocked => return,
            }
            page.state.changed_at = Some(Instant::now());
        });
    }

    /// The navigation that was the last one at `navigations` leads to no page, which Servo
    /// does not say when it cut the load of the page before it.
    pub fn leads_nowhere(&self, page: u64, navigations: u64) {
        if self.get(page).map(|state| state.navigations) == Some(navigations) {
            self.navigation(page, WebDriverLoadStatus::NavigationStop);
        }
    }

    /// The load status the page itself reports. Servo asks for a new document to be shown
    /// right before it reports it as `Started`.
    // shortcut: when the main thread is late, `Started` of a page whose script goes on at
    // once may come after the request of the next one and end its wait too early; the wait
    // for the load bounds that. Match the two when Servo names the document in the status.
    pub fn status(&self, page: u64, status: LoadStatus) {
        self.with(page, |page| {
            page.started = status == LoadStatus::Started;
            if status == LoadStatus::Complete {
                // The load had waited for its scripts, stylesheets and frames. One from
                // the cache would look open: the captured traffic has no answer for it.
                page.state.sent.retain(|sent| sent.call);
            }
            if page.started {
                page.arrived();
                page.state.shown += 1;
            } else if status == LoadStatus::Complete && page.state.awaited.is_none() {
                // The blank page of a new window: Servo reports no navigation for it.
                page.state.pending = false;
                page.state.loading = false;
            } else {
                return;
            }
            page.state.changed_at = Some(Instant::now());
        });
    }

    /// The page went to a download and came back by itself. For who waits for the page it
    /// stayed where it was, as with an answer that opens no page.
    pub fn stayed(&self, page: u64, shown_before: u64) {
        self.with(page, |page| page.state.shown = shown_before);
    }

    /// What [`LoadState::shown`] was before the last navigation asked for its document.
    pub fn shown_before(&self, page: u64) -> u64 {
        self.pages().get(&page).map_or(0, |page| page.shown_before)
    }

    /// The page is loaded again. Servo takes its status for `Started` from here on.
    pub fn reloads(&self, page: u64) {
        self.with(page, |page| page.started = true);
    }

    /// The page's history changed and it shows `url` now. While a document is on its way
    /// that may still be a script of the page before it which changes the address, so
    /// [`Self::status`] tells when the document is there.
    pub fn shows(&self, page: u64, url: &Url) {
        self.with(page, |page| {
            let another = page.url.as_ref() != Some(url);
            // A step in the history to a page that was kept asks for no document.
            let kept = another && page.state.awaited.is_none();
            if page.state.pending && (page.started || kept) {
                page.arrived();
            } else if !another {
                return;
            }
            page.url = Some(url.clone());
            page.state.shown += 1;
            page.state.changed_at = Some(Instant::now());
        });
    }

    /// A request on its way out. The captured traffic has it only once it is answered, and
    /// then mostly under the address its redirects began at, so that one counts here.
    pub fn sent(&self, page: u64, request: &WebResourceRequest) {
        let kind = resource_type_of(&format!("{:?}", request.destination));
        let document = kind == "Document" && request.is_for_main_frame;
        if document || matches!(kind, "Document" | "Script" | "Stylesheet" | "XHR") {
            let first = request.headers.get(FIRST_URL_HEADER);
            let first = first.and_then(|first| first.to_str().ok());
            let url = first.map_or_else(|| request.url.to_string(), str::to_owned);
            self.asked(page, url, document, kind == "XHR");
        }
    }

    /// `document`: Servo takes it for the page's own. So it does with the document of a
    /// frame that goes on to another address by itself: only the first address since a
    /// navigation started is the page's, and the same one after a redirect.
    fn asked(&self, page: u64, url: String, document: bool, call: bool) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let at_ms = now.map_or(0, |now| now.as_millis() as u64);
        self.with(page, |page| {
            page.state.changed_at = Some(Instant::now());
            if document && page.document.as_ref().is_none_or(|first| *first == url) {
                page.document = Some(url.clone());
                page.shown_before = page.state.shown;
                page.state.asked += 1;
                page.state.awaited = Some((url, at_ms));
                // A late status of the page before it may have said the page is there.
                if !page.ended {
                    page.state.pending = true;
                    page.state.loading = true;
                }
                return;
            }
            page.state.sent_count += 1;
            if page.state.sent.len() == SENT_KEPT {
                page.state.sent.pop_front();
            }
            page.state.sent.push_back(SentRequest {
                number: page.state.sent_count,
                url,
                at_ms,
                call,
            });
        });
    }

    pub fn painted(&self, page: u64) {
        self.with(page, |page| page.state.frames += 1);
    }

    /// A tool sent these events to the page; `true` marks a press.
    pub fn input(&self, page: u64, events: Vec<(InputEventId, bool)>) {
        self.with(page, |page| {
            page.waiting.extend(events);
            page.state.input_waits = !page.waiting.is_empty();
        });
    }

    /// The page is done with an event: a tool's, or the user's, which is not counted.
    pub fn handled(&self, page: u64, event: InputEventId, result: InputEventResult) {
        self.with(page, |page| {
            let Some(at) = page.waiting.iter().position(|(id, _)| *id == event) else {
                return;
            };
            if result.contains(InputEventResult::DispatchFailed) {
                let (_, press) = page.waiting.remove(at);
                if press {
                    page.state.input_lost += 1;
                } else {
                    page.state.moves_lost += 1;
                }
            } else {
                // The page takes them in order. Servo says nothing about one whose handler
                // removed the frame it was in.
                page.waiting.drain(..=at);
            }
            page.state.input_waits = !page.waiting.is_empty();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    /// A page at `https://a.test/` that finished loading.
    fn loaded() -> PageLoads {
        let loads = PageLoads::default();
        loads.opened(7);
        asks(&loads, "https://a.test/");
        loads.shows(7, &url("https://a.test/"));
        // Servo reports no `Started` for the first page: it is there with its address.
        assert_eq!(now(&loads), (1, false, true));
        loads.navigation(7, WebDriverLoadStatus::Complete);
        loads.status(7, LoadStatus::Complete);
        loads
    }

    /// The page asks for a document.
    fn asks(loads: &PageLoads, url: &str) {
        loads.asked(7, url.to_owned(), true, false);
    }

    fn now(loads: &PageLoads) -> (u64, bool, bool) {
        let state = loads.get(7).unwrap();
        (state.navigations, state.pending, state.loading)
    }

    #[test]
    fn a_navigation_is_pending_until_its_document_is_there_and_loading_until_it_ends() {
        let loads = loaded();
        assert_eq!(now(&loads), (1, false, false));
        loads.navigation(7, WebDriverLoadStatus::NavigationStart);
        asks(&loads, "https://a.test/next");
        assert_eq!(now(&loads), (2, true, true));
        // The page before it goes on: a frame of it navigates, a script writes the address.
        loads.shows(7, &url("https://a.test/"));
        loads.shows(7, &url("https://a.test/?q=1"));
        assert_eq!(now(&loads), (2, true, true));
        loads.shows(7, &url("https://a.test/next"));
        loads.status(7, LoadStatus::Started);
        assert_eq!(now(&loads), (2, false, true));
        loads.navigation(7, WebDriverLoadStatus::Complete);
        assert_eq!(now(&loads), (2, false, false));
    }

    #[test]
    fn a_page_that_came_back_from_a_download_counts_as_the_one_that_stayed() {
        let loads = loaded();
        let before = loads.get(7).unwrap();
        loads.navigation(7, WebDriverLoadStatus::NavigationStart);
        asks(&loads, "https://a.test/file");
        loads.shows(7, &url("https://a.test/file"));
        loads.status(7, LoadStatus::Started);
        let shown = loads.shown_before(7);
        // The way back.
        loads.navigation(7, WebDriverLoadStatus::NavigationStart);
        loads.shows(7, &url("https://a.test/"));
        assert_ne!(loads.get(7).unwrap().shown, before.shown);
        loads.stayed(7, shown);
        let after = loads.get(7).unwrap();
        assert_eq!(after.shown, before.shown);
        assert!(after.asked > before.asked);
    }

    #[test]
    fn the_same_address_again_is_another_page_in_either_order_of_the_reports() {
        for started_first in [true, false] {
            let loads = loaded();
            let shown = loads.get(7).unwrap().shown;
            loads.navigation(7, WebDriverLoadStatus::NavigationStart);
            asks(&loads, "https://a.test/");
            if started_first {
                loads.status(7, LoadStatus::Started);
            }
            loads.shows(7, &url("https://a.test/"));
            loads.status(7, LoadStatus::Started);
            assert_eq!(now(&loads), (2, false, true));
            assert!(loads.get(7).unwrap().shown > shown);
        }
    }

    #[test]
    fn a_reload_is_there_once_the_history_says_so() {
        let loads = loaded();
        loads.reloads(7);
        loads.navigation(7, WebDriverLoadStatus::NavigationStart);
        asks(&loads, "https://a.test/");
        assert_eq!(now(&loads), (2, true, true));
        loads.shows(7, &url("https://a.test/"));
        assert_eq!(now(&loads), (2, false, true));
    }

    #[test]
    fn a_step_to_a_page_that_was_kept_is_there_with_its_address() {
        // Servo reports no `Started` for it, and the two reports come over two channels.
        // The page may have the address of the one left.
        for (address, told_first) in [
            ("https://a.test/before", true),
            ("https://a.test/before", false),
            ("https://a.test/", true),
            ("https://a.test/", false),
        ] {
            let loads = loaded();
            loads.navigation(7, WebDriverLoadStatus::NavigationStart);
            if told_first {
                loads.shows(7, &url(address));
            }
            loads.navigation(7, WebDriverLoadStatus::NavigationStop);
            loads.shows(7, &url(address));
            assert_eq!(now(&loads), (2, false, false));
        }
    }

    #[test]
    fn a_loaded_page_has_no_open_scripts_but_those_it_asked_for_since() {
        let loads = loaded();
        loads.asked(7, "https://a.test/app.js".to_owned(), false, false);
        loads.asked(7, "https://a.test/api".to_owned(), false, true);
        loads.status(7, LoadStatus::Complete);
        loads.asked(7, "https://a.test/lazy.js".to_owned(), false, false);
        let sent = loads.get(7).unwrap().sent;
        let left: Vec<_> = sent.iter().map(|sent| (sent.number, sent.call)).collect();
        assert_eq!(left, [(2, true), (3, false)]);
    }

    #[test]
    fn a_late_report_of_the_page_before_does_not_end_the_navigation_its_script_started() {
        let loads = loaded();
        loads.navigation(7, WebDriverLoadStatus::NavigationStart);
        loads.status(7, LoadStatus::Started);
        asks(&loads, "https://a.test/home");
        assert_eq!(now(&loads), (2, true, true));
    }

    #[test]
    fn a_navigation_that_stops_leaves_nothing_to_wait_for() {
        let loads = loaded();
        loads.navigation(7, WebDriverLoadStatus::NavigationStart);
        loads.navigation(7, WebDriverLoadStatus::NavigationStop);
        // Its request may be told late.
        asks(&loads, "https://a.test/next");
        assert_eq!(now(&loads), (2, false, false));
        loads.closed(7);
        assert_eq!(loads.get(7), None);
    }

    #[test]
    fn a_navigation_that_leads_nowhere_is_over_unless_another_one_started() {
        let loads = loaded();
        loads.navigation(7, WebDriverLoadStatus::NavigationStart);
        asks(&loads, "https://a.test/empty");
        loads.leads_nowhere(7, 1);
        assert_eq!(now(&loads), (2, true, true));
        loads.leads_nowhere(7, 2);
        assert_eq!(now(&loads), (2, false, false));
    }

    #[test]
    fn a_frame_that_goes_on_by_itself_is_no_navigation_of_the_page() {
        let loads = loaded();
        loads.navigation(7, WebDriverLoadStatus::NavigationStart);
        asks(&loads, "https://a.test/next");
        loads.shows(7, &url("https://a.test/next"));
        loads.status(7, LoadStatus::Started);
        let asked = loads.get(7).unwrap().asked;
        asks(&loads, "https://ads.test/frame");
        let state = loads.get(7).unwrap();
        assert_eq!((state.pending, state.asked), (false, asked));
        assert_eq!(state.sent.len(), 1);
    }

    #[test]
    fn events_before_a_handled_one_are_not_waited_for_and_a_dropped_one_keeps_them() {
        let loads = loaded();
        let event = || servo::InputEvent::MouseLeftViewport(Default::default());
        let ids = [event(), event(), event()].map(|event| servo::InputEventAndId::from(event).id);
        loads.input(7, vec![(ids[0], false), (ids[1], true), (ids[2], false)]);
        loads.handled(7, ids[2], InputEventResult::DispatchFailed);
        let state = loads.get(7).unwrap();
        assert_eq!(
            (state.input_waits, state.input_lost, state.moves_lost),
            (true, 0, 1)
        );
        loads.handled(7, ids[1], InputEventResult::empty());
        assert!(!loads.get(7).unwrap().input_waits);
    }

    #[test]
    fn a_window_opened_without_an_address_is_there_once_its_blank_page_is() {
        let loads = PageLoads::default();
        loads.opened(7);
        loads.status(7, LoadStatus::Complete);
        assert_eq!(now(&loads), (1, false, false));
    }
}
