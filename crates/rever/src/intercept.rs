//! Request interception over Servo's resource load hook: the engine behind the
//! intercept and override tools (`rever_tools_debug::intercept::InterceptEngine`).
//!
//! Servo shows every HTTP request before it is sent and lets the app answer it
//! with a response of its own, cancel it, or let it go: that is the request
//! stage. The response stage, and changing the headers of a request that goes on
//! to the network, are in the patched `servo-net` (`net::tap::NetworkEditors`),
//! whose callbacks run on the network threads.
//!
//! Still out of reach: a held request's URL, method and body cannot be changed,
//! and a response's status cannot (its headers and body can).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use net::request_interceptor::FIRST_URL_HEADER;
use net::tap::PageBody;
use rever_core::traffic::{self, LetGo, RequestPatch, TrafficStore};
use rever_scope::scope::stops_page_fetch;
use rever_scope::{fence, ip_guard, match_replace, own_send};
use rever_tools_api::tool::{BoxFuture, unsupported};
use rever_tools_debug::intercept::{
    ContinueRequest, FulfillRequest, HeaderEntry, InterceptEngine, InterceptRule, InterceptState,
    Mode, PausedRequest, Stage,
};
use servo::{WebResourceLoad, WebResourceResponse};

use crate::bridge::{AppBrowser, Command};
use crate::page_loads::PageLoads;

/// The requests a modify rule holds, and the pages that wait for them.
#[derive(Clone, Default)]
pub struct Held {
    /// By the id the tools name them with.
    loads: Rc<RefCell<HashMap<String, HeldLoad>>>,
    pages: PageLoads,
}

/// A request that waits for a decision of the agent.
struct HeldLoad {
    load: WebResourceLoad,
    /// The request key of the tab that sent it.
    tab: Option<u64>,
    since: Instant,
    /// Set when its tab asked for another document after it, which may still lead to
    /// none: how many the tab had shown by then. One more since, and its page is gone.
    left_at: Option<u64>,
    /// Who sent it, when it may write to an own site the scan reports on.
    sender: Option<fence::Sender>,
}

impl Held {
    pub fn new(pages: PageLoads) -> Self {
        Self {
            pages,
            ..Self::default()
        }
    }

    /// The request key of the tab whose request is held under `id`.
    pub fn tab_of(&self, id: &str) -> Option<u64> {
        self.loads.borrow().get(id)?.tab
    }

    /// The tab asks for a main document: what its page sent before goes when that comes.
    fn leaves_page(&self, tab: Option<u64>) {
        let Some(tab) = tab else { return };
        let shown = self.pages.documents(tab);
        for older in self.loads.borrow_mut().values_mut() {
            if older.tab == Some(tab) {
                older.left_at = older.left_at.or(shown);
            }
        }
    }

    /// The held requests nobody can decide on any more, or did in time, with what becomes
    /// of each: one of a page that is gone is cancelled as the page's others are, one that
    /// waited for [`HOLD`] goes on.
    pub fn overdue(&self, now: Instant) -> Vec<(String, Decision)> {
        let mut due = Vec::new();
        for (id, held) in self.loads.borrow().iter() {
            let gone = held.tab.is_some_and(|tab| {
                let shown = self.pages.documents(tab);
                // A tab that is closed or asleep has none.
                shown.is_none() || (held.left_at.is_some() && held.left_at != shown)
            });
            if gone {
                due.push((id.clone(), Decision::Fail));
            } else if now.saturating_duration_since(held.since) >= HOLD {
                due.push((id.clone(), Decision::Continue));
            }
        }
        due
    }

    /// Carry out `decision` on the request held under `id`, and take it off the list of
    /// `state`. False when nothing is. One that goes on keeps its row: the engine reports
    /// it when it is sent ([`TrafficStore::find_let_go`]).
    pub fn decide(
        &self,
        state: &InterceptState,
        traffic: &Mutex<TrafficStore>,
        id: &str,
        decision: Decision,
    ) -> bool {
        let Some(held) = self.loads.borrow_mut().remove(id) else {
            return false;
        };
        state.release(id);
        if matches!(decision, Decision::Continue) {
            let request = &held.load.request;
            if let Some(sender) = held.sender {
                let url = request.url.to_string();
                fence::note_own_write(request.method.as_str(), &url, sender);
            }
            let mut traffic = locked(traffic);
            if traffic.get(id).is_some() {
                let patch = RequestPatch {
                    request_id: id.to_owned(),
                    let_go: Some(LetGo::OnItsWay(crate::app::now_ms())),
                    ..RequestPatch::default()
                };
                traffic.upsert(patch, 0);
            }
        }
        answer(held.load, decision);
        true
    }
}

/// How long a request or a response waits for the agent before it goes on unchanged. A
/// response has its network task wait with it.
pub(crate) const HOLD: Duration = Duration::from_secs(60);

/// A request the agent let go with changed headers: its method, its URL, the headers.
type RequestEdit = (String, String, Vec<(String, String)>);

/// What the network threads and the tools share.
#[derive(Default)]
pub struct NetEdits {
    /// Header changes for a request the agent let go, by method and URL: the next
    /// such request to be sent takes them.
    requests: Mutex<Vec<RequestEdit>>,
    /// The responses whose body waits for the agent, by the id the tools use, each with
    /// its status, which the page has already.
    responses: Mutex<HashMap<String, (u16, Sender<Decision>)>>,
    next_response: AtomicU64,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The `headers` HTTP can carry. One the agent mistyped is left out rather than failing the
/// load.
fn header_pairs(headers: &[(String, String)]) -> impl Iterator<Item = (HeaderName, HeaderValue)> {
    headers.iter().filter_map(|(name, value)| {
        let name = HeaderName::from_bytes(name.as_bytes()).ok()?;
        Some((name, HeaderValue::from_str(value).ok()?))
    })
}

fn set_headers(map: &mut HeaderMap, headers: &[(String, String)]) {
    for (name, value) in header_pairs(headers) {
        map.insert(name, value);
    }
}

/// The `headers` a tool gives for one message. Two of one name are two, as with the cookies
/// a server sets.
fn header_map(headers: &[(String, String)]) -> HeaderMap {
    header_pairs(headers).collect()
}

/// Install the response stage and the request header changes on the network
/// stack. Once, before the first page load.
pub fn install_editors(
    state: Arc<InterceptState>,
    edits: Arc<NetEdits>,
    headers_came: impl Fn(&str, &mut HeaderMap) + Send + Sync + 'static,
) {
    let response_rule = {
        let state = state.clone();
        move |url: &str| state.matching_rule(url, Stage::Response)
    };
    let (for_headers, for_body) = (response_rule.clone(), response_rule);
    let (request_edits, held) = (edits.clone(), edits);
    net::tap::set_network_editors(net::tap::NetworkEditors {
        // A beacon whose body is read and that is the user's goes out all the same.
        wants_body: Box::new(|url, method, tab| {
            tab.is_none_or(fence::is_scan_tab)
                && fence::writes_to_own_site(method.as_str(), url.as_str())
        }),
        request: Box::new(move |url, method, headers| {
            // A one-shot edit the agent queued for this exact request, if any.
            let mut waiting = locked(&request_edits.requests);
            let found = waiting
                .iter()
                .position(|(m, u, _)| m == method.as_str() && u == url.as_str());
            if let Some(at) = found {
                // They take the place of what the page gave under their names.
                headers.extend(header_map(&waiting.remove(at).2));
            }
            // The user's standing Match & Replace header rules, applied to every
            // outgoing request (live page loads and the Repeater's replays alike).
            set_headers(headers, &match_replace::header_edits(url.as_str()));
        }),
        response_headers: Box::new(move |url, headers| {
            let keep_back = match for_headers(url.as_str()) {
                None => false,
                Some(rule) => match rule.mode {
                    Mode::Log => false,
                    Mode::Block => true,
                    Mode::Modify => {
                        set_headers(headers, &rule.modify_headers.unwrap_or_default());
                        true
                    }
                },
            };
            headers_came(url.as_str(), headers);
            keep_back
        }),
        response_body: Box::new(move |url, method, status, _headers, body| {
            let Some(rule) = for_body(url.as_str()) else {
                return body;
            };
            match (rule.mode, rule.replace_body) {
                (Mode::Log, _) => body,
                // Too late to fail the load: the page gets an empty body.
                (Mode::Block, _) => Vec::new(),
                (Mode::Modify, Some(replacement)) => replacement.into_bytes(),
                (Mode::Modify, None) => {
                    let n = held.next_response.fetch_add(1, Ordering::Relaxed) + 1;
                    let request_id = format!("servo-r{n}");
                    let (decide, decided) = channel();
                    locked(&held.responses).insert(request_id.clone(), (status, decide));
                    state.hold(PausedRequest {
                        stage: Stage::Response,
                        request_id: request_id.clone(),
                        url: url.to_string(),
                        method: method.to_string(),
                        resource_type: "Other".to_owned(),
                    });
                    let decision = decided.recv_timeout(HOLD);
                    locked(&held.responses).remove(&request_id);
                    state.release(&request_id);
                    match decision {
                        // Its status is the one of the response, and it has no headers.
                        Ok(Decision::Fulfill { body, .. }) => body,
                        Ok(Decision::Fail) => Vec::new(),
                        Ok(Decision::Continue) | Err(_) => body,
                    }
                }
            }
        }),
    });
}

/// What the agent decided for a held request.
pub enum Decision {
    Continue,
    Fulfill {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Fail,
}

pub use rever_core::traffic::HOOK_ID;

/// Decides each request as Servo is about to send it: the first matching rule
/// blocks it, answers it with the rule's body, or holds it for the agent.
///
/// A request that is answered here is never sent, so `note` records it: the capture
/// shows what the page tried to send. A request answered with a response names its
/// row in [`held_id`], and the engine then taps its body and its status, in that
/// order: the Client shelf takes a call in once it has a status, so it reads the
/// body too. A blocked or held request has no status. `tab` is
/// the sending tab's request key, or `None` for a request no tab sent (a beacon).
pub fn on_load(
    state: Arc<InterceptState>,
    held: Held,
    note: impl Fn(RequestPatch),
) -> impl FnMut(Option<u64>, WebResourceLoad) {
    let mut next_id = 0u64;
    move |tab, mut load| {
        // Notes of the engine for the app: the page sent no such headers.
        let first = load.request.headers.remove(FIRST_URL_HEADER);
        let body = net::tap::take_body(&mut load.request.headers);
        let url = load.request.url.to_string();
        let resource_type = {
            let destination = format!("{:?}", load.request.destination);
            traffic::resource_type_of(&destination).to_owned()
        };
        next_id += 1;
        let request_id = format!("{HOOK_ID}{next_id}");
        let noted = |status: Option<u16>| {
            note(answered_patch(
                &request_id,
                &url,
                load.request.method.as_str(),
                &resource_type,
                &load.request.headers,
                tab,
                status,
            ));
        };
        // The fence comes before any rule: while a crawl holds it, a request that
        // would change server state gets an empty 204 here and is only recorded.
        // As in the TypeScript, only for a request inside the scope that was set:
        // the crawl's own report draws the same line. The strict fence of an
        // exploring scan holds the writes outside the scope too, and for the scan's
        // own requests WebSocket handshakes (their frames would never pass this
        // hook) and destructive paths. A scan that only watches holds these paths in
        // its tabs too. The rules of the Scope editor hold for what an
        // agent or a scan makes a page send, whatever the fences do.
        let page = load.request.referrer_url.as_ref().map(|page| page.as_str());
        let sender = fence::Sender {
            scan: fence::is_the_scans(tab, page),
            page_request: matches!(resource_type.as_str(), "Document" | "XHR" | "Other"),
            websocket: is_websocket_handshake(&load.request.headers),
        };
        if resource_type == "Document" && tab.is_some_and(fence::is_scan_tab) {
            fence::add_scan_page(&url);
        }
        let leaves = load.request.is_for_main_frame;
        if leaves {
            held.leaves_page(tab);
        }
        let method = load.request.method.as_str();
        let first = first.as_ref().and_then(|first| first.to_str().ok());
        // A page that goes on by a script or a `<meta>` starts anew: only the referrer names it.
        let led_from = [first, page.filter(|_| leaves)];
        let reason = fence::rule_hold_reason(tab, page, &url, sender, leaves)
            .or_else(|| fence::hold_reason(method, &url))
            .or_else(|| fence::strict_hold_reason(tab, &url, led_from, sender))
            .or_else(|| fence::watch_hold_reason(tab, &url, led_from, sender))
            .or_else(|| own_site_hold(method, &url, &load.request.headers, body.as_ref(), sender))
            // Its body is spent: whatever the rule says by now, it cannot be sent.
            .or_else(|| {
                matches!(body, Some(PageBody::Unreadable)).then_some(fence::FenceReason::Mutation)
            })
            // IP-level backstop for what the hostname fence admitted: a scoped
            // host must not resolve into ranges the network may never reach (DNS
            // rebinding into the analyst's own network or cloud metadata).
            // Loopback and lab hosts are exempt by name: reaching them is the
            // point of a lab target.
            .or_else(|| {
                let judged = fence::is_fence_active()
                    && !fence::is_loopback_host(&url)
                    && !fence::is_lab_host(&url);
                judged.then(|| ip_guard::block_reason(&url)).flatten()
            });
        if let Some(tab) = tab.filter(|_| leaves && reason.is_none()) {
            fence::agent_page(tab, &url);
        }
        // A tool that fetches from this page cannot tell our 204 from an answer of the site.
        let stops = first.map(|first| stops_page_fetch(tab, first, &url, reason.is_some()));
        if stops.unwrap_or(reason.is_some()) {
            if let Some(reason) = reason {
                fence::record_page_block(tab, load.request.method.as_str(), &url, reason);
            }
            noted(None);
            let held_back = Decision::Fulfill {
                status: 204,
                headers: held_id(&request_id),
                body: Vec::new(),
            };
            return answer(load, held_back);
        }
        let queries = |bytes: &[u8]| own_send::is_graphql_query(&String::from_utf8_lossy(bytes));
        let only_queries = matches!(&body, Some(PageBody::Read(bytes)) if queries(bytes));
        let goes = || {
            if !only_queries {
                fence::note_own_write(load.request.method.as_str(), &url, sender);
            }
        };
        // Dropping the load lets the request go to the network.
        let Some(rule) = state.matching_rule(&url, Stage::Request) else {
            return goes();
        };
        match (rule.mode, rule.replace_body) {
            (Mode::Log, _) => goes(),
            (Mode::Block, _) => {
                noted(None);
                answer(load, Decision::Fail);
            }
            (Mode::Modify, Some(body)) => {
                // No held id: the rule stands in for the server, and its row keeps no
                // request body (the engine taps only what the fence held).
                noted(Some(200));
                let fulfill = Decision::Fulfill {
                    status: 200,
                    headers: rule.modify_headers.unwrap_or_default(),
                    body: body.into_bytes(),
                };
                answer(load, fulfill);
            }
            (Mode::Modify, None) => {
                noted(None);
                state.hold(PausedRequest {
                    stage: Stage::Request,
                    request_id: request_id.clone(),
                    url,
                    method: load.request.method.to_string(),
                    resource_type,
                });
                let waits = HeldLoad {
                    load,
                    tab,
                    since: Instant::now(),
                    left_at: None,
                    sender: (!only_queries).then_some(sender),
                };
                held.loads.borrow_mut().insert(request_id, waits);
            }
        }
    }
}

/// [`own_send::page_hold_reason`] with what the headers and the body of a request say.
fn own_site_hold(
    method: &str,
    url: &str,
    headers: &HeaderMap,
    body: Option<&PageBody>,
    sender: fence::Sender,
) -> Option<fence::FenceReason> {
    let pairs = headers
        .iter()
        .filter_map(|(name, value)| Some((name.as_str(), value.to_str().ok()?)));
    let text = match body {
        Some(PageBody::Read(bytes)) => Some(String::from_utf8_lossy(bytes)),
        _ => None,
    };
    let request = own_send::Outgoing::new(method, url, pairs, text.as_deref());
    own_send::page_hold_reason(&request, sender)
}

/// The header that names the captured row of a request answered here. The engine
/// takes it off the answer, reads the request's body and taps it under that id, so a
/// held write keeps its payload ([`net::request_interceptor::HELD_ID_HEADER`]).
fn held_id(request_id: &str) -> Vec<(String, String)> {
    vec![(
        net::request_interceptor::HELD_ID_HEADER.to_owned(),
        request_id.to_owned(),
    )]
}

/// The headers a tool's fulfil answers with. The held id header is the app's own: one a
/// tool set would make the engine tap the paused request as another captured row.
fn tool_headers(request: &FulfillRequest) -> Vec<(String, String)> {
    request
        .response_headers
        .iter()
        .flatten()
        .filter(|header| {
            !header
                .name
                .eq_ignore_ascii_case(net::request_interceptor::HELD_ID_HEADER)
        })
        .map(|header| (header.name.clone(), header.value.clone()))
        .collect()
}

/// What the capture records for a request answered here. It names the tab, so an
/// action's triggered requests show a write the fence held as that tab's.
fn answered_patch(
    request_id: &str,
    url: &str,
    method: &str,
    resource_type: &str,
    request_headers: &HeaderMap,
    tab: Option<u64>,
    status: Option<u16>,
) -> RequestPatch {
    let mut headers = traffic::Headers::new();
    for (name, value) in request_headers {
        let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
        headers.insert(name.as_str().to_owned(), value);
    }
    RequestPatch {
        request_id: request_id.to_owned(),
        url: Some(url.to_owned()),
        method: Some(method.to_owned()),
        resource_type: Some(resource_type.to_owned()),
        request_headers: Some(headers),
        status,
        tab_id: tab,
        ..RequestPatch::default()
    }
}

/// Whether a request is a WebSocket opening handshake. Servo sends it through the
/// fetch with an `http` or `https` URL and an `Upgrade: websocket` header.
fn is_websocket_handshake(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::UPGRADE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

/// Carry out a decision on a request. Dropping it is what "continue" means.
pub fn answer(load: WebResourceLoad, decision: Decision) {
    let response = WebResourceResponse::new(load.request.url.clone().into_url());
    match decision {
        Decision::Continue => {}
        Decision::Fail => load.intercept(response).cancel(),
        Decision::Fulfill {
            status,
            headers,
            body,
        } => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
            let reason = status.canonical_reason().unwrap_or_default();
            let response = response
                .headers(header_map(&headers))
                .status_code(status)
                .status_message(reason.as_bytes().to_vec());
            let mut intercepted = load.intercept(response);
            intercepted.send_body_data(body);
            intercepted.finish();
        }
    }
}

/// The tools' side: runs on any thread and asks the main thread, where the held
/// requests live.
pub struct AppIntercept {
    pub browser: Arc<AppBrowser>,
    pub edits: Arc<NetEdits>,
    /// To look a held request up by its id; weak, since the state owns this engine.
    pub state: Weak<InterceptState>,
}

impl AppIntercept {
    fn decide(&self, request_id: &str, decision: Decision) -> BoxFuture<'_, Result<(), String>> {
        // A held response waits on a network thread and is answered from here.
        if let Some((_, waiting)) = locked(&self.edits.responses).remove(request_id) {
            let sent = waiting.send(decision);
            return Box::pin(async move {
                sent.map_err(|_| "the response is no longer waiting".to_owned())
            });
        }
        let request_id = request_id.to_owned();
        self.browser
            .ask(|answer| Command::Decide(request_id, decision, answer))
    }

    /// Refuses to change more than the body of a held response: its status and its
    /// headers went to the page before the body was read.
    fn only_the_body(
        &self,
        request_id: &str,
        status: Option<i64>,
        headers: &Option<Vec<HeaderEntry>>,
    ) -> Result<(), String> {
        let Some(&(sent, _)) = locked(&self.edits.responses).get(request_id) else {
            return Ok(());
        };
        let changes = status.is_some_and(|status| status != i64::from(sent))
            || headers.as_ref().is_some_and(|headers| !headers.is_empty());
        if !changes {
            return Ok(());
        }
        Err(format!(
            "{request_id} is a held response: the page has its status {sent} and its headers already, so only its body can change. Fulfill it with responseCode {sent} and without headers. An intercept_add rule with stage Response and modifyHeaders sets headers"
        ))
    }
}

impl InterceptEngine for AppIntercept {
    /// The hooks read the rule list on every request and response, so there is nothing to
    /// switch on. Only the pages kept for going back were loaded under the old list.
    fn apply_rules<'a>(&'a self, _: &'a [InterceptRule]) -> BoxFuture<'a, Result<(), String>> {
        self.browser.ask(Command::DropKeptPages)
    }

    fn continue_request<'a>(
        &'a self,
        request: &'a ContinueRequest,
    ) -> BoxFuture<'a, Result<(), String>> {
        if request.post_data.is_some() || request.url.is_some() || request.method.is_some() {
            let what = "changing a paused request's URL, method or body";
            return Box::pin(async move { Err(unsupported(what)) });
        }
        if let Err(refusal) = self.only_the_body(&request.request_id, None, &request.headers) {
            return Box::pin(async move { Err(refusal) });
        }
        let mut queued = None;
        if let Some(headers) = &request.headers {
            // The request leaves under the same method and URL it was held with.
            let held = self.state.upgrade().and_then(|state| {
                let pending = state.pending();
                pending
                    .into_iter()
                    .find(|held| held.request_id == request.request_id)
            });
            if let Some(held) = held {
                let headers = headers
                    .iter()
                    .map(|header| (header.name.clone(), header.value.clone()))
                    .collect();
                let edit: RequestEdit = (held.method, held.url, headers);
                locked(&self.edits.requests).push(edit.clone());
                queued = Some(edit);
            }
        }
        let decided = self.decide(&request.request_id, Decision::Continue);
        Box::pin(async move {
            let decided = decided.await;
            // It went on without them: the next request there is not the one they are for.
            if let (Err(_), Some(edit)) = (&decided, queued) {
                locked(&self.edits.requests).retain(|waiting| *waiting != edit);
            }
            decided
        })
    }

    fn fulfill_request<'a>(
        &'a self,
        request: &'a FulfillRequest,
    ) -> BoxFuture<'a, Result<(), String>> {
        let body = match request.body.as_deref().map(|body| BASE64.decode(body)) {
            Some(Ok(body)) => body,
            Some(Err(_)) => return Box::pin(async { Err("body is not base64".to_owned()) }),
            None => Vec::new(),
        };
        let (status, headers) = (Some(request.response_code), &request.response_headers);
        if let Err(refusal) = self.only_the_body(&request.request_id, status, headers) {
            return Box::pin(async move { Err(refusal) });
        }
        let fulfill = Decision::Fulfill {
            status: u16::try_from(request.response_code).unwrap_or(200),
            headers: tool_headers(request),
            body,
        };
        self.decide(&request.request_id, fulfill)
    }

    fn fail_request<'a>(
        &'a self,
        request_id: &'a str,
        _error_reason: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        self.decide(request_id, Decision::Fail)
    }
}

/// The fences and the scope are process wide: one test at a time holds them.
#[cfg(test)]
pub(crate) fn fence_serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn a_page_deletes_nothing_on_an_own_site_with_a_header_either() {
        use fence::{FenceReason, OwnSiteScan};
        let _serial = fence_serial();
        let _own = crate::scan::own_hosts_for_test(&["notes.own-site.test"]);
        let sender = fence::Sender {
            scan: true,
            page_request: true,
            websocket: false,
        };
        let held = |pairs: &[(&'static str, &'static str)]| {
            let url = "https://notes.own-site.test/notes/7";
            let body = PageBody::Read(b"title=x".to_vec());
            own_site_hold("POST", url, &headers(pairs), Some(&body), sender)
        };
        fence::set_own_site_scan(Some(OwnSiteScan::Forms(
            "https://notes.own-site.test/".to_owned(),
        )));
        let answers = [
            held(&[]),
            held(&[("x-http-method-override", "PATCH")]),
            held(&[("x-http-method-override", "delete")]),
            held(&[("x-apollo-operation-name", "PlaceOrder")]),
        ];
        fence::set_own_site_scan(None);
        assert_eq!(
            answers,
            [
                None,
                None,
                Some(FenceReason::DestructivePath),
                Some(FenceReason::Mutation)
            ]
        );
    }

    /// The page side of a held request's body stream: it answers the `n`th ask for a
    /// chunk with `answer(n)`, or never when that is None, and stops at `Some(None)`
    /// by closing its channel.
    fn page_body(
        answer: impl Fn(usize) -> Option<Option<net_traits::request::BodyChunkResponse>>
        + Send
        + 'static,
    ) -> net::request_interceptor::BodyStream {
        use net_traits::request::BodyChunkRequest;
        let (sender, asks) = ipc_channel::ipc::channel::<BodyChunkRequest>().unwrap();
        std::thread::spawn(move || {
            let mut to = None;
            let mut asked = 0;
            while let Ok(ask) = asks.recv() {
                match ask {
                    BodyChunkRequest::Connect(chan) => to = Some(chan),
                    BodyChunkRequest::Chunk => {
                        asked += 1;
                        match answer(asked) {
                            Some(Some(reply)) => {
                                let _ = to.as_ref().map(|to| to.send(reply));
                            }
                            Some(None) => to = None,
                            None => {}
                        }
                    }
                    BodyChunkRequest::Extract(_) => {}
                }
            }
        });
        Arc::new(parking_lot::Mutex::new(Some(sender)))
    }

    fn chunk(bytes: Vec<u8>) -> Option<Option<net_traits::request::BodyChunkResponse>> {
        Some(Some(net_traits::request::BodyChunkResponse::Chunk(
            servo_base::generic_channel::GenericSharedMemory::from_vec(bytes),
        )))
    }

    #[test]
    fn two_headers_of_one_name_are_both_set() {
        let given = ["a=1", "b=2"].map(|value| ("Set-Cookie".to_owned(), value.to_owned()));
        let mut page = HeaderMap::new();
        set_headers(&mut page, &[("set-cookie".to_owned(), "old=1".to_owned())]);
        page.extend(header_map(&given));
        let values: Vec<_> = page.get_all("set-cookie").iter().collect();
        assert_eq!(values, ["a=1", "b=2"]);
    }

    #[tokio::test]
    async fn of_a_held_response_only_the_body_can_change() {
        let (commands, _queue) = futures::channel::mpsc::unbounded();
        let (wake, _wakes) = futures::channel::mpsc::unbounded();
        let engine = AppIntercept {
            browser: Arc::new(AppBrowser::new(commands, wake, Default::default())),
            edits: Arc::default(),
            state: Weak::new(),
        };
        let (decide, decided) = channel();
        locked(&engine.edits.responses).insert("servo-r1".to_owned(), (404, decide));
        let header = HeaderEntry {
            name: "x-a".to_owned(),
            value: "1".to_owned(),
        };
        let fulfill = |response_code, response_headers| FulfillRequest {
            request_id: "servo-r1".to_owned(),
            response_code,
            response_headers,
            body: Some(BASE64.encode("mine")),
        };
        let headers = Some(vec![header]);
        for refused in [fulfill(500, None), fulfill(404, headers.clone())] {
            let refusal = engine.fulfill_request(&refused).await.unwrap_err();
            assert!(refusal.contains("its status 404"), "{refusal}");
        }
        let request = ContinueRequest {
            request_id: "servo-r1".to_owned(),
            headers,
            ..Default::default()
        };
        assert!(engine.continue_request(&request).await.is_err());
        // It still waits, and gets the body it can get.
        assert!(decided.try_recv().is_err());
        let done = engine
            .fulfill_request(&fulfill(404, Some(Vec::new())))
            .await;
        assert_eq!(done, Ok(()));
        assert!(matches!(
            decided.try_recv(),
            Ok(Decision::Fulfill { body, .. }) if body == b"mine"
        ));
    }

    #[tokio::test]
    async fn every_change_of_the_rules_drops_the_kept_pages() {
        use futures::StreamExt;
        let (commands, mut queue) = futures::channel::mpsc::unbounded();
        let (wake, _wakes) = futures::channel::mpsc::unbounded();
        let main_thread = tokio::spawn(async move {
            let mut dropped = 0;
            while let Some(command) = queue.next().await {
                let Command::DropKeptPages(answer) = command else {
                    panic!("another command");
                };
                dropped += 1;
                let _ = answer.send(Ok(()));
            }
            dropped
        });
        let state = Arc::new(InterceptState::default());
        state.set_engine(Arc::new(AppIntercept {
            browser: Arc::new(AppBrowser::new(commands, wake, Default::default())),
            edits: Arc::default(),
            state: Arc::downgrade(&state),
        }));
        let rule = InterceptRule {
            id: "r1".to_owned(),
            url_pattern: "*".to_owned(),
            mode: Mode::Log,
            stage: Stage::Request,
            modify_headers: None,
            replace_body: None,
        };
        state.add_rule(rule).await.unwrap();
        state.remove_rule("r1").await;
        drop(state);
        assert_eq!(main_thread.await.unwrap(), 2);
    }

    const WAIT: std::time::Duration = std::time::Duration::from_millis(300);

    /// The engine's channel counts its wait in whole milliseconds, so it ends up to one early.
    #[track_caller]
    fn waited_once(started: std::time::Instant) {
        let waited = started.elapsed();
        let early = std::time::Duration::from_millis(1);
        assert!(waited + early >= WAIT && waited < WAIT * 5, "{waited:?}");
    }

    /// The engine's read of a held request's body: up to its cap, every chunk, a page
    /// that never answers, one that takes too long and a closed stream. Run from the
    /// headless engine test, after the engine started: a body chunk's shared memory reads
    /// Servo's options, which the engine must be the first to set.
    pub(crate) async fn held_body_reads() {
        a_held_body_over_the_cap_is_cut_and_marked().await;
        a_held_body_reads_every_chunk_until_done().await;
        a_page_that_never_answers_gives_an_empty_body_after_the_wait().await;
        a_page_that_drips_its_body_is_waited_for_once().await;
        a_closed_or_missing_stream_gives_an_empty_body_at_once().await;
    }

    async fn a_held_body_over_the_cap_is_cut_and_marked() {
        use net::request_interceptor::{HELD_BODY_MAX, held_body};
        let part = HELD_BODY_MAX / 3 * 2;
        let stream = page_body(move |_| chunk(vec![b'a'; part]));
        let (body, cut) = held_body(stream, WAIT).await;
        assert_eq!((body.len(), cut), (HELD_BODY_MAX, true));
        // Exactly at the cap and then done is the whole body.
        let stream = page_body(|asked| match asked {
            1 => chunk(vec![b'a'; HELD_BODY_MAX]),
            _ => Some(Some(net_traits::request::BodyChunkResponse::Done)),
        });
        let (body, cut) = held_body(stream, WAIT).await;
        assert_eq!((body.len(), cut), (HELD_BODY_MAX, false));
    }

    async fn a_held_body_reads_every_chunk_until_done() {
        let stream = page_body(|asked| match asked {
            1 => chunk(b"made-".to_vec()),
            2 => chunk(b"up".to_vec()),
            _ => Some(Some(net_traits::request::BodyChunkResponse::Done)),
        });
        let read = net::request_interceptor::held_body(stream, WAIT).await;
        assert_eq!(read, (b"made-up".to_vec(), false));
    }

    async fn a_page_that_never_answers_gives_an_empty_body_after_the_wait() {
        let started = std::time::Instant::now();
        let stream = page_body(|asked| (asked == 1).then(|| chunk(b"a".to_vec())).flatten());
        let read = net::request_interceptor::held_body(stream, WAIT).await;
        assert_eq!(read, (Vec::new(), false));
        waited_once(started);
    }

    async fn a_page_that_drips_its_body_is_waited_for_once() {
        let started = std::time::Instant::now();
        // Each chunk comes within the wait, and all of them take three times as long.
        let stream = page_body(|asked| {
            std::thread::sleep(WAIT / 4);
            match asked {
                1..=12 => chunk(b"a".to_vec()),
                _ => Some(Some(net_traits::request::BodyChunkResponse::Done)),
            }
        });
        let read = net::request_interceptor::held_body(stream, WAIT).await;
        assert_eq!(read, (Vec::new(), false));
        waited_once(started);
    }

    async fn a_closed_or_missing_stream_gives_an_empty_body_at_once() {
        use net::request_interceptor::held_body;
        let started = std::time::Instant::now();
        let gone = Arc::new(parking_lot::Mutex::new(None));
        assert_eq!(held_body(gone, WAIT).await, (Vec::new(), false));
        let closed = page_body(|_| Some(None));
        assert_eq!(held_body(closed, WAIT).await, (Vec::new(), false));
        assert!(started.elapsed() < WAIT, "{:?}", started.elapsed());
    }

    #[test]
    fn a_tool_cannot_name_the_row_a_fulfilled_request_is_tapped_under() {
        use rever_tools_debug::intercept::HeaderEntry;
        let entry = |name: &str, value: &str| HeaderEntry {
            name: name.to_owned(),
            value: value.to_owned(),
        };
        let request = FulfillRequest {
            request_id: "servo-9".to_owned(),
            response_code: 200,
            response_headers: Some(vec![
                entry("X-Rever-Held-Id", "servo-7"),
                entry("content-type", "text/plain"),
            ]),
            body: None,
        };
        assert_eq!(
            tool_headers(&request),
            [("content-type".to_owned(), "text/plain".to_owned())]
        );
    }

    #[test]
    fn a_held_write_names_its_tab() {
        let patch = answered_patch(
            "servo-1",
            "https://shop.example.test/cart",
            "POST",
            "XHR",
            &HeaderMap::new(),
            Some(42),
            Some(204),
        );
        assert_eq!((patch.tab_id, patch.status), (Some(42), Some(204)));
    }

    #[test]
    fn an_upgrade_to_websocket_is_a_handshake_in_any_case() {
        assert!(is_websocket_handshake(&headers(&[(
            "upgrade",
            "WebSocket"
        )])));
    }

    #[test]
    fn a_request_without_an_upgrade_is_not_a_handshake() {
        assert!(!is_websocket_handshake(&headers(&[("accept", "*/*")])));
    }

    #[test]
    fn an_upgrade_to_another_protocol_is_not_a_handshake() {
        assert!(!is_websocket_handshake(&headers(&[("upgrade", "h2c")])));
    }
}
