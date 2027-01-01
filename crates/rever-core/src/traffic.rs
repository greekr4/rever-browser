//! The captured-traffic store. Port of `src/main/traffic-store.ts`: same
//! limits, same merge-on-upsert and newest-first listing, so tools built on it
//! return what the Electron app returned.
//!
//! The TypeScript keeps module-level state; here it is one `TrafficStore`, and
//! "now" is passed in. Body sizes are counted in UTF-16 code units, as
//! JavaScript's `string.length` does, so the limits cut where the TypeScript cuts.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Serialize;
use serde_json::Value;

use crate::call_kind::{CallKind, call_kind};
use crate::secret_scan::mask_body_secrets;

pub const MAX_ENTRIES: usize = 500;
/// The rows held while a scan runs: the machine checks of a Red Team scan read the calls of
/// all its pages at the end. The budgets for bodies and frames stay as they are.
pub const SCAN_ENTRIES: usize = 5_000;
/// Per-body ceiling. 8MB sits above webcrack's 5MB deobfuscation limit, so large
/// JS bundles survive intact; longer bodies are truncated and flagged.
pub const MAX_BODY_CHARS: usize = 8 * 1024 * 1024;
/// Budget for all bodies together, in bytes held; past it the oldest bodies are
/// dropped (metadata stays).
pub const MAX_TOTAL_BODY_BYTES: usize = 128 * 1024 * 1024;
/// What the bodies may hold after the system reported memory pressure: see
/// [`TrafficStore::release_bodies`].
pub const PRESSURE_BODY_BYTES: usize = 16 * 1024 * 1024;
/// The body error of a response body given back under memory pressure.
pub const RELEASED_BODY: &str = "Released when the system ran low on memory";
/// A binary body is cut to this many bytes before base64, which grows it by a third
/// to about [`MAX_BODY_CHARS`].
pub const MAX_BINARY_BODY_BYTES: usize = MAX_BODY_CHARS / 4 * 3;
/// Cap frames per request so a single long-lived socket can't grow unbounded
/// even while its request stays inside the ring buffer.
pub const MAX_WS_FRAMES_PER_REQUEST: usize = 2000;
/// Budget for the payloads of all WebSocket frames together, in bytes held; past it the
/// oldest frames of the socket that holds the most are dropped. The frame that just came
/// does not count, so a huge one does not push out the frames of every other socket.
pub const MAX_TOTAL_WS_FRAME_BYTES: usize = 32 * 1024 * 1024;
/// What the frames may hold after the system reported memory pressure: see
/// [`TrafficStore::release_bodies`].
pub const PRESSURE_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// How long the row of a request that was let go waits for the engine to report it. One
/// that got no answer would take the next request to its address for itself.
const LET_GO_MS: u64 = 2 * 60 * 1000;
/// How many sockets that still get frames keep their row when the ring is full. Their
/// frames stay within [`MAX_TOTAL_WS_FRAME_BYTES`] as before.
const LIVE_SOCKETS: usize = 8;
/// A socket that got a frame within this time is taken for open.
const LIVE_SOCKET_MS: u64 = 10 * 60 * 1000;
pub const MAX_CONSOLE: usize = 1000;
/// A longer console line is cut to this many bytes; its end says how long it was.
pub const MAX_CONSOLE_TEXT_BYTES: usize = 64 * 1024;
/// How the end of a cut console line starts.
const CONSOLE_CUT: &str = "… [cut, the whole line had ";
pub const MAX_EXCEPTIONS: usize = 200;
pub const MAX_IMPORTED: usize = 5_000;
/// Budget for the bodies of all imported requests together, in bytes held; a body that
/// does not fit is left out (its row stays and is marked).
pub const MAX_IMPORTED_BODY_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_PENDING_EXTRA_RESPONSE_HEADERS: usize = 1000;

/// Capture order, like the JavaScript object it replaces: setting a name that
/// is already there keeps its place.
pub type Headers = indexmap::IndexMap<String, String>;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallFrame {
    pub function_name: String,
    pub url: String,
    pub line_number: i64,
    pub column_number: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredRequest {
    // Field order is the TypeScript's key order; paged tool output cuts by it.
    pub url: String,
    pub host: String,
    pub method: String,
    pub resource_type: String,
    /// Epoch milliseconds.
    pub started_at: u64,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoded_data_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_headers: Option<Headers>,
    /// Text as-is, or base64 when `request_post_data_base64` is set. To read or search it
    /// take [`StoredRequest::request_text`], to send it again
    /// [`StoredRequest::request_bytes`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_post_data: Option<String>,
    /// Set when the request body is no UTF-8 text: a file upload, protobuf, EUC-KR.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_post_data_base64: Option<bool>,
    /// Set when the request body was cut: at [`MAX_BODY_CHARS`], at the engine's cap for a
    /// request it answered itself, or dropped by the body budget. Only the API scan's parameter tables read
    /// it so far.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_post_data_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_headers: Option<Headers>,
    /// Text as-is, or base64 when `response_body_base64` is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_body_base64: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_body_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_body_error: Option<String>,
    /// The tab that sent it; the store is shared by every tab.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiator_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiator_stack: Option<Vec<CallFrame>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiator_url: Option<String>,
    /// Sent or answered while the user held its tab after an agent handed it off: an
    /// outside caller sees no bodies, headers or query of it. Never cleared.
    #[serde(skip)]
    pub user_held: bool,
    /// Whether an intercept rule held it and let it go.
    #[serde(skip)]
    pub let_go: LetGo,
    /// The last address of its redirects, which is the one that answered: `url` is where they
    /// began.
    #[serde(skip)]
    pub went_to: Option<String>,
    #[serde(skip)]
    pub name: NameOnce,
}

/// What a call says it does (`rever_analysis::operation::named`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CallName {
    /// Each operation once: a batch has several, and most calls have none.
    pub names: Vec<String>,
    /// Only a usual field (`action=list`) says it, which can as well be a value.
    pub by_field: bool,
}

/// The [`CallName`] of a row, which is read out of its body once. A copy starts without
/// one: who copies a row changes what it says, or hides it.
#[derive(Debug, Default)]
pub struct NameOnce(OnceLock<CallName>);

impl NameOnce {
    pub fn get_or(&self, read: impl FnOnce() -> CallName) -> &CallName {
        self.0.get_or_init(read)
    }

    /// The name when it was read before.
    pub fn known(&self) -> Option<&CallName> {
        self.0.get()
    }
}

impl Clone for NameOnce {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PartialEq for NameOnce {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// What became of a request that an intercept rule held. The hook gave it an id of its own
/// ([`HOOK_ID`]), and the engine reports it under another one when it is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LetGo {
    /// It was not held, or it still is, or it got its answer here.
    #[default]
    No,
    /// It goes out since that time (epoch milliseconds), and the engine has not reported
    /// it. The engine does so when the answer begins, and never when there is none.
    OnItsWay(u64),
    /// The engine reported it: the row is about what was sent.
    Sent,
}

impl StoredRequest {
    /// Whether the app answered this request itself, or holds it, so that it never went out.
    pub fn kept_back(&self) -> bool {
        self.request_id.starts_with(HOOK_ID) && self.let_go == LetGo::No
    }

    /// Whether the fence answered this request, with its 204. The answer that an intercept rule
    /// of the user gives stays what the user wrote.
    pub fn held_by_fence(&self) -> bool {
        self.kept_back() && self.status == Some(204)
    }

    /// The status for a list that a person reads: [`HELD`] for a call that the fence held.
    pub fn site_status(&self) -> Option<u16> {
        if self.held_by_fence() {
            Some(HELD)
        } else {
            self.status
        }
    }

    /// Whether only the request hook saw this request: the row has neither the body nor
    /// what the engine adds when it sends one, the cookies.
    pub fn seen_by_the_hook_only(&self) -> bool {
        self.request_id.starts_with(HOOK_ID) && self.let_go != LetGo::Sent
    }

    /// Whether the page sent a body that the capture has nothing of. The answer of an
    /// intercept rule leaves only the type of it. The scan's fence, which answers 204, has
    /// the body read first: none means none.
    pub fn body_left_out(&self) -> bool {
        self.seen_by_the_hook_only()
            && self.status != Some(204)
            && self.request_post_data.is_none()
            && !["GET", "HEAD"].contains(&self.method.as_str())
            && self
                .request_headers
                .iter()
                .flat_map(|headers| headers.keys())
                .any(|name| name.eq_ignore_ascii_case("content-type"))
    }

    /// The request body as text to read or to search. A binary one has U+FFFD where its
    /// bytes are no text, so it never goes out like this.
    pub fn request_text(&self) -> Option<Cow<'_, str>> {
        let body = self.request_post_data.as_deref()?;
        Some(body_text(body, self.request_post_data_base64 == Some(true)))
    }

    /// The request body byte for byte as it was sent.
    pub fn request_bytes(&self) -> Option<Cow<'_, [u8]>> {
        let body = self.request_post_data.as_deref()?;
        // The store wrote the base64 itself, and an import checked what it took over.
        body_bytes(body, self.request_post_data_base64 == Some(true)).ok()
    }

    /// The bytes of the request body here against the `content-length` it was sent with:
    /// `Less` when the answer came before the whole body was sent, which leaves the start of
    /// it. `Equal` when no header names a length. The engine reports the headers and the body
    /// of what went out together, so a request that a rule changed agrees with itself.
    pub fn body_by_its_length(&self) -> Ordering {
        let mut headers = self.request_headers.iter().flatten();
        let length = headers.find(|(name, _)| name.eq_ignore_ascii_case("content-length"));
        let Some(sent) = length.and_then(|(_, length)| length.parse::<usize>().ok()) else {
            return Ordering::Equal;
        };
        self.request_bytes().map_or(0, |body| body.len()).cmp(&sent)
    }

    /// [`StoredRequest::request_text`] when the capture has the whole body: for what is made
    /// of its fields and sent later.
    pub fn whole_request_text(&self) -> Option<Cow<'_, str>> {
        self.request_text()
            .filter(|_| self.check_body_is_whole().is_ok())
    }

    /// An error when the store cut or left out the request body, or got only the start of it,
    /// or a HAR file wrote U+FFFD for bytes that are no text: sent without it, or with a part
    /// of it, this would be another request, and the answer no answer to this one.
    pub fn check_body_is_whole(&self) -> Result<(), String> {
        let id = &self.request_id;
        let length = self.body_by_its_length();
        let short = length.is_lt();
        let lost = || {
            self.request_post_data_base64 != Some(true)
                && self
                    .request_post_data
                    .as_ref()
                    .is_some_and(|body| body.contains('\u{fffd}'))
        };
        let what = if self.request_post_data_truncated == Some(true) || self.body_left_out() {
            format!("the body of request {id} was not kept whole")
        } else if short && self.request_post_data.is_some() {
            format!("the capture has only the start of the body of request {id}")
        } else if short {
            format!("the capture has nothing of the body of request {id}")
        } else if length.is_gt() && lost() {
            format!("the capture has lost bytes of the body of request {id}")
        } else {
            return Ok(());
        };
        Err(format!(
            "{what}, so it cannot be sent again as it was: \
             pass a body of your own if this tool takes one, or pick another request"
        ))
    }
}

/// A partial update keyed by request id: `None` fields leave the stored value alone.
#[derive(Clone, Debug, Default)]
pub struct RequestPatch {
    pub request_id: String,
    pub url: Option<String>,
    /// Derived from `url` when left out.
    pub host: Option<String>,
    pub method: Option<String>,
    pub resource_type: Option<String>,
    pub started_at: Option<u64>,
    pub completed_at: Option<u64>,
    pub status: Option<u16>,
    pub mime_type: Option<String>,
    pub encoded_data_length: Option<u64>,
    pub request_headers: Option<Headers>,
    pub request_post_data: Option<String>,
    pub request_post_data_base64: Option<bool>,
    pub request_post_data_truncated: Option<bool>,
    pub response_headers: Option<Headers>,
    pub response_body: Option<String>,
    pub response_body_base64: Option<bool>,
    pub response_body_truncated: Option<bool>,
    pub response_body_error: Option<String>,
    pub tab_id: Option<u64>,
    pub initiator_type: Option<String>,
    pub initiator_stack: Option<Vec<CallFrame>>,
    pub initiator_url: Option<String>,
    /// Set to `Some(true)` only: see [`StoredRequest::user_held`].
    pub user_held: Option<bool>,
    pub let_go: Option<LetGo>,
    /// See [`StoredRequest::went_to`].
    pub went_to: Option<String>,
}

/// Which store `list` reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Source {
    /// Captured in this app.
    #[default]
    Live,
    /// Loaded by import_har.
    Import,
    All,
}

#[derive(Clone, Debug, Default)]
pub struct ListFilter {
    /// Substring of the host.
    pub host: Option<String>,
    pub tab_id: Option<u64>,
    /// Case-insensitive substring of the method or the resource type. `XHR` and `Fetch` ask
    /// for the same rows ([`is_of_type`]).
    pub method_or_type: Option<String>,
    pub since: Option<u64>,
    /// Paging cursor: the boundary entry's `started_at`, and with `before_id` its
    /// request id. The boundary entry itself is never returned again, so every
    /// page makes progress (an inclusive cursor loops forever once a single entry
    /// fills a page on its own). Without `before_id` the boundary millisecond is
    /// inclusive: HAR entries carry no request ids, so a caller paging by
    /// timestamp alone can't name the boundary and would lose same-ms siblings.
    ///
    /// HAR export uses the upper bound to page backwards through a large capture.
    pub before: Option<u64>,
    pub before_id: Option<String>,
    /// Default 50.
    pub limit: Option<usize>,
    pub source: Source,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WsDirection {
    Sent,
    Received,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WsFrame {
    pub direction: WsDirection,
    pub opcode: u8,
    pub payload_data: String,
    /// Epoch milliseconds.
    pub timestamp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mask: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleEntry {
    pub ts: u64,
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_trace: Option<Value>,
    /// Added while the user held a tab: a caller outside the app never sees it.
    #[serde(skip)]
    pub user_held: bool,
}

impl ConsoleEntry {
    /// Masks the secrets of a line the store cut, for a caller outside the app. The note
    /// about the cut keeps it from reading as a form or base64, and without its end it is no
    /// JSON either: as other text it would show secrets the whole line hid. So it is masked
    /// without the note, and then JSON in it once more, up to its last whole value.
    pub fn mask_cut_text(&mut self) {
        // Only a cut line is longer than the limit.
        if self.text.len() <= MAX_CONSOLE_TEXT_BYTES {
            return;
        }
        let Some(note) = self.text.rfind(CONSOLE_CUT) else {
            return;
        };
        let note = self.text.split_off(note);
        let mut text = mask_body_secrets(&self.text).into_owned();
        if let Some((from, to, json)) = cut_json(&text) {
            text.replace_range(from..to, &mask_body_secrets(&json));
        }
        self.text = text + &note;
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeException {
    pub ts: u64,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_trace: Option<Value>,
    /// Added while the user held a tab: a caller outside the app never sees it.
    #[serde(skip)]
    pub user_held: bool,
    /// Which exception of this run it is, from 1: two can be equal in everything else.
    #[serde(skip)]
    pub number: u64,
}

/// What the store has of one socket's frames.
#[derive(Default)]
struct SocketFrames {
    /// Oldest first. A view holds them weakly: what goes here is gone there too.
    frames: VecDeque<Arc<WsFrame>>,
    /// The bytes of their payloads.
    bytes: usize,
    /// How many older ones went for a limit.
    dropped: usize,
}

impl SocketFrames {
    /// Returns the bytes that are free now.
    fn drop_oldest(&mut self) -> usize {
        let Some(oldest) = self.frames.pop_front() else {
            return 0;
        };
        let freed = oldest.payload_data.len();
        self.bytes -= freed;
        self.dropped += 1;
        freed
    }
}

struct PendingExtraHeaders {
    request_id: String,
    status_code: u16,
    headers: Headers,
}

/// Called before a live row (true) or just a body (false) leaves the ring.
/// The observer runs synchronously and must not reenter the store.
pub type EvictionObserver = Box<dyn Fn(Arc<StoredRequest>, bool) + Send + Sync>;

#[derive(Default)]
pub struct TrafficStore {
    before_eviction: Option<EvictionObserver>,
    /// See [`TrafficStore::set_scanning`].
    scanning: bool,
    order: VecDeque<String>,
    /// The rows at the front of `order` that were looked at and are calls or pages: see
    /// [`TrafficStore::next_to_go`].
    old_calls: usize,
    entries: HashMap<String, Arc<StoredRequest>>,
    // In UTF-16 code units, like the per-body cap.
    total_body_bytes: usize,
    ws_frames: HashMap<String, SocketFrames>,
    /// The held requests that were let go and that the engine has not reported yet
    /// ([`LetGo::OnItsWay`]), oldest first.
    on_their_way: Vec<String>,
    /// The row of each held request that was let go, by the id the engine gave it.
    rows_of_let_go: HashMap<String, String>,
    console_logs: VecDeque<ConsoleEntry>,
    runtime_exceptions: VecDeque<RuntimeException>,
    /// The number of the newest one.
    last_exception: u64,
    /// Set while the user holds any tab: see [`TrafficStore::set_console_held`].
    console_held: bool,
    // Imported captures are kept apart from the live ring buffer so loading a
    // large HAR can't push out what the user is capturing right now. Ids are
    // `har:<importId>:<index>`.
    import_order: VecDeque<String>,
    imported: HashMap<String, Arc<StoredRequest>>,
    // Oldest first. shortcut: lookups scan at most 1000 entries; switch to an
    // ordered map if the cap grows.
    pending_extra_response_headers: VecDeque<PendingExtraHeaders>,
}

impl TrafficStore {
    pub fn observe_evictions(&mut self, observer: Option<EvictionObserver>) {
        self.before_eviction = observer;
    }

    /// The store holds [`SCAN_ENTRIES`] rows while a scan runs, and the newest
    /// [`MAX_ENTRIES`] of them once it ended.
    pub fn set_scanning(&mut self, scanning: bool, now_ms: u64) {
        self.scanning = scanning;
        self.evict(now_ms);
    }

    /// Take references under the traffic lock. Copy and inspect bodies after
    /// releasing it. Only a concurrent patch needs copy-on-write.
    pub fn live_snapshot(&self) -> Vec<Arc<StoredRequest>> {
        self.newest(usize::MAX)
    }

    /// The first `rows` of [`Self::live_snapshot`]: what is read many times a second takes
    /// [`MAX_ENTRIES`], also while a scan makes the store hold more.
    pub fn newest(&self, rows: usize) -> Vec<Arc<StoredRequest>> {
        self.order
            .iter()
            .rev()
            .take(rows)
            .filter_map(|id| self.entries.get(id).cloned())
            .collect()
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn get(&self, request_id: &str) -> Option<&StoredRequest> {
        self.entries
            .get(request_id)
            .or_else(|| self.imported.get(request_id))
            .map(Arc::as_ref)
    }

    /// The row of what the engine calls `engine_id`: that id, but for a request an
    /// intercept rule held. That one has a row since then, which is the one the tools and
    /// the lists know.
    pub fn row_of<'a>(&'a self, engine_id: &'a str) -> &'a str {
        self.rows_of_let_go
            .get(engine_id)
            .map_or(engine_id, String::as_str)
    }

    /// The engine reports the request `sent`: when it is one that a rule let go, its id
    /// stands for the row of that one from here on. The oldest comes first.
    pub fn find_let_go(&mut self, engine_id: &str, sent: (&str, &str, Option<u64>), now_ms: u64) {
        // This runs for every request, and hardly ever is one on its way.
        if self.on_their_way.is_empty() {
            return;
        }
        // One the app answered has the id of its row, and a later hop goes to its first one.
        let known =
            self.entries.contains_key(engine_id) || self.rows_of_let_go.contains_key(engine_id);
        if known || engine_id.starts_with(HOOK_ID) {
            return;
        }
        let entries = &self.entries;
        self.on_their_way.retain(|id| {
            let row = entries.get(id);
            row.is_some_and(|row| {
                matches!(row.let_go, LetGo::OnItsWay(at) if at.saturating_add(LET_GO_MS) >= now_ms)
            })
        });
        let (method, url, tab) = sent;
        let Some(at) = self.on_their_way.iter().position(|id| {
            entries
                .get(id)
                .is_some_and(|row| row.method == method && row.url == url && row.tab_id == tab)
        }) else {
            return;
        };
        let id = self.on_their_way.remove(at);
        if let Some(row) = self.entries.get_mut(&id) {
            row_mut(row).let_go = LetGo::Sent;
        }
        self.rows_of_let_go.insert(engine_id.to_owned(), id);
    }

    /// Drops the live capture; console logs, exceptions and imports stay.
    pub fn clear(&mut self) {
        if let Some(observe) = &self.before_eviction {
            for id in &self.order {
                if let Some(row) = self.entries.remove(id) {
                    observe(row, true);
                }
            }
        }
        self.order.clear();
        self.old_calls = 0;
        self.entries.clear();
        self.ws_frames.clear();
        self.on_their_way.clear();
        self.rows_of_let_go.clear();
        self.pending_extra_response_headers.clear();
        self.total_body_bytes = 0;
    }

    /// Insert a new request or merge into the one with the same id.
    pub fn upsert(&mut self, mut patch: RequestPatch, now_ms: u64) {
        if patch.response_body.as_mut().is_some_and(cap_body) {
            patch.response_body_truncated = Some(true);
        }
        // One large upload must not empty the whole budget.
        if patch.request_post_data.as_mut().is_some_and(cap_body) {
            patch.request_post_data_truncated = Some(true);
        }
        if !self.entries.contains_key(&patch.request_id) {
            self.order.push_back(patch.request_id.clone());
        }
        if let Some(LetGo::OnItsWay(_)) = patch.let_go {
            self.on_their_way.push(patch.request_id.clone());
        }
        let entry = self
            .entries
            .entry(patch.request_id.clone())
            .or_insert_with(|| {
                Arc::new(StoredRequest {
                    request_id: patch.request_id.clone(),
                    resource_type: "Other".into(),
                    started_at: now_ms,
                    ..StoredRequest::default()
                })
            });
        let entry = row_mut(entry);
        // An answer brings the address again.
        if patch.url.as_ref().is_some_and(|url| *url != entry.url)
            || patch.request_headers.is_some()
            || patch.request_post_data.is_some()
        {
            entry.name = NameOnce::default();
        }
        if let Some(url) = patch.url {
            entry.host = host_of(&url);
            entry.url = url;
        }
        if let Some(body) = patch.response_body {
            let old = entry.response_body.as_ref().map_or(0, String::len);
            self.total_body_bytes = self.total_body_bytes.saturating_sub(old) + body.len();
            entry.response_body = Some(body);
            // A body that comes after a release is the body: the release mark goes.
            if entry.response_body_error.as_deref() == Some(RELEASED_BODY) {
                entry.response_body_error = None;
                entry.response_body_truncated = None;
            }
        }
        // Request bodies count in the same budget.
        if let Some(body) = patch.request_post_data {
            let old = entry.request_post_data.as_ref().map_or(0, String::len);
            self.total_body_bytes = self.total_body_bytes.saturating_sub(old) + body.len();
            entry.request_post_data = Some(body);
            // The marks are about this body and not about one it replaces.
            entry.request_post_data_base64 = patch.request_post_data_base64;
            entry.request_post_data_truncated = patch.request_post_data_truncated;
        }
        macro_rules! merge {
            ($($field:ident),*) => { $( if let Some(value) = patch.$field { entry.$field = value.into(); } )* };
        }
        merge!(
            host,
            method,
            resource_type,
            started_at,
            completed_at,
            status,
            mime_type,
            encoded_data_length,
            request_headers,
            request_post_data_truncated,
            response_headers,
            response_body_base64,
            response_body_truncated,
            response_body_error,
            tab_id,
            initiator_type,
            initiator_stack,
            initiator_url,
            user_held,
            let_go,
            went_to
        );
        self.evict(now_ms);
    }

    /// The sockets whose rows stay in a full ring: the ones that got a frame last, at
    /// most [`LIVE_SOCKETS`], each within [`LIVE_SOCKET_MS`]. The engine does not say when
    /// a socket closes. Without its row the frames to come would be lost.
    fn live_sockets(&self, now_ms: u64) -> HashSet<String> {
        let mut live: Vec<(u64, &String)> = self
            .ws_frames
            .iter()
            .filter_map(|(id, socket)| Some((socket.frames.back()?.timestamp, id)))
            .filter(|(at, _)| at.saturating_add(LIVE_SOCKET_MS) >= now_ms)
            .collect();
        live.sort_unstable_by(|a, b| b.cmp(a));
        live.truncate(LIVE_SOCKETS);
        live.into_iter().map(|(_, id)| id.clone()).collect()
    }

    /// The place in `order` of the row that goes first: the oldest that is neither a call nor
    /// a page (a picture, a style, a script), and without one the oldest of all. The newest
    /// [`MAX_ENTRIES`] rows are not looked at: the answer can change what a row is, and it may
    /// still be on its way. The rows of `live` ([`Self::live_sockets`]) stay either way.
    fn next_to_go(&mut self, live: &HashSet<String>) -> usize {
        let old = self.order.len().saturating_sub(MAX_ENTRIES);
        while self.old_calls < old {
            let id = &self.order[self.old_calls];
            let stays = self
                .entries
                .get(id)
                .is_some_and(|row| site_call(row).is_some() || row.resource_type == "Document");
            if !stays && !live.contains(id) {
                return self.old_calls;
            }
            self.old_calls += 1;
        }
        let oldest = self.order.iter().position(|id| !live.contains(id));
        let at = oldest.unwrap_or_default();
        if at < self.old_calls {
            self.old_calls -= 1;
        }
        at
    }

    fn evict(&mut self, now_ms: u64) {
        let room = if self.scanning {
            SCAN_ENTRIES
        } else {
            MAX_ENTRIES
        };
        let mut live = None;
        while self.order.len() > room {
            let live = live.get_or_insert_with(|| self.live_sockets(now_ms));
            let at = self.next_to_go(live);
            let Some(oldest) = self.order.remove(at) else {
                break;
            };
            if let Some(entry) = self.entries.remove(&oldest) {
                let freed = entry.response_body.as_ref().map_or(0, String::len)
                    + entry.request_post_data.as_ref().map_or(0, String::len);
                self.total_body_bytes = self.total_body_bytes.saturating_sub(freed);
                if let Some(observe) = &self.before_eviction {
                    observe(entry, true);
                }
            }
            // Free any WebSocket frames keyed by this request id — otherwise the
            // frame map grows forever as requests churn through the ring buffer.
            self.ws_frames.remove(&oldest);
            self.rows_of_let_go.retain(|_, row| *row != oldest);
        }
        self.empty_bodies(MAX_TOTAL_BODY_BYTES, false);
    }

    /// The system is low on memory: empty the oldest response bodies until the bodies
    /// held fit [`PRESSURE_BODY_BYTES`]. A row the user holds keeps its body, request
    /// bodies stay (a replay needs them), and a row keeps its metadata with
    /// [`RELEASED_BODY`] where its body was. Returns how many bodies went.
    ///
    /// WebSocket frames go too, down to [`PRESSURE_WS_FRAME_BYTES`], but not those of a
    /// row the user holds.
    pub fn release_bodies(&mut self) -> usize {
        self.drop_frames(PRESSURE_WS_FRAME_BYTES, None);
        self.empty_bodies(PRESSURE_BODY_BYTES, true)
    }

    /// Empty the oldest response bodies first, and the oldest request bodies only when
    /// that was not enough, until the bodies held fit `budget`. The entry itself stays
    /// so its metadata (URL, status, ...) is still reachable. Under `pressure` only
    /// response bodies of rows the user does not hold go, and say why.
    fn empty_bodies(&mut self, budget: usize, pressure: bool) -> usize {
        let mut emptied = 0;
        let kinds: &[bool] = if pressure { &[false] } else { &[false, true] };
        for &requests in kinds {
            for id in &self.order {
                if self.total_body_bytes <= budget {
                    return emptied;
                }
                let Some(entry) = self.entries.get_mut(id) else {
                    continue;
                };
                if pressure && entry.user_held {
                    continue;
                }
                let body = if requests {
                    &entry.request_post_data
                } else {
                    &entry.response_body
                };
                if body.as_ref().is_none_or(String::is_empty) {
                    continue;
                }
                if let Some(observe) = &self.before_eviction {
                    observe(Arc::clone(entry), false);
                }
                let entry = row_mut(entry);
                let (body, truncated) = if requests {
                    (
                        &mut entry.request_post_data,
                        &mut entry.request_post_data_truncated,
                    )
                } else {
                    (&mut entry.response_body, &mut entry.response_body_truncated)
                };
                if let Some(body) = body.take_if(|body| !body.is_empty()) {
                    self.total_body_bytes = self.total_body_bytes.saturating_sub(body.len());
                    *truncated = Some(true);
                    if requests {
                        entry.request_post_data_base64 = None;
                    }
                    emptied += 1;
                    if pressure {
                        entry.response_body_error = Some(RELEASED_BODY.to_owned());
                    }
                }
            }
        }
        emptied
    }

    /// Newest first.
    pub fn list(&self, filter: &ListFilter) -> Vec<&StoredRequest> {
        self.rows(filter).into_iter().map(Arc::as_ref).collect()
    }

    /// [`Self::list`] to read after the traffic lock is released, as
    /// [`Self::live_snapshot`].
    pub fn snapshot(&self, filter: &ListFilter) -> Vec<Arc<StoredRequest>> {
        self.rows(filter).into_iter().cloned().collect()
    }

    fn rows(&self, filter: &ListFilter) -> Vec<&Arc<StoredRequest>> {
        let limit = filter.limit.unwrap_or(50);
        let live = || scan(&self.order, &self.entries, filter, limit);
        let import = || scan(&self.import_order, &self.imported, filter, limit);
        match filter.source {
            Source::Live => live(),
            Source::Import => import(),
            Source::All => {
                let mut all = live();
                all.extend(import());
                all.sort_by_key(|entry| std::cmp::Reverse(entry.started_at));
                all.truncate(limit);
                all
            }
        }
    }

    // ── WebSocket frames ────────────────────────────────────────────────────

    pub fn append_ws_frame(&mut self, request_id: &str, mut frame: WsFrame) {
        // A socket whose entry left the ring keeps no frames: they could never be freed.
        if !self.entries.contains_key(request_id) {
            return;
        }
        // The text made from a binary payload can hold twice its length.
        frame.payload_data.shrink_to_fit();
        let new = frame.payload_data.len();
        let socket = self.ws_frames.entry(request_id.to_owned()).or_default();
        socket.bytes += new;
        socket.frames.push_back(Arc::new(frame));
        if socket.frames.len() > MAX_WS_FRAMES_PER_REQUEST {
            socket.drop_oldest();
        }
        self.drop_frames(MAX_TOTAL_WS_FRAME_BYTES, Some((request_id, new)));
    }

    /// Drop the oldest frame of the socket that can give the most, again and again, until
    /// all that can go fits `budget`. After an append `newest` is its socket and size: that
    /// frame stays. Without it (memory pressure) the frames of a row the user holds stay,
    /// and the other sockets do not pay for them.
    fn drop_frames(&mut self, budget: usize, newest: Option<(&str, usize)>) {
        let entries = &self.entries;
        // The bytes a socket can give.
        let spare = |id: &str, socket: &SocketFrames| match newest {
            Some((appended, new)) if appended == id => socket.bytes - new,
            None if entries.get(id).is_some_and(|entry| entry.user_held) => 0,
            _ => socket.bytes,
        };
        let sockets = self.ws_frames.iter();
        let mut held: usize = sockets.map(|(id, socket)| spare(id, socket)).sum();
        while held > budget {
            let sockets = self.ws_frames.iter_mut();
            let Some((_, largest)) = sockets.max_by_key(|(id, socket)| spare(id, socket)) else {
                return;
            };
            held -= largest.drop_oldest();
        }
    }

    /// How many older frames of a socket went for one of the limits.
    pub fn ws_frames_dropped(&self, request_id: &str) -> usize {
        let socket = self.ws_frames.get(request_id);
        socket.map_or(0, |socket| socket.dropped)
    }

    /// Oldest first; with `since`, only frames at or after that timestamp.
    pub fn ws_frames(&self, request_id: &str, since: Option<u64>) -> Vec<&Arc<WsFrame>> {
        self.ws_frames
            .get(request_id)
            .into_iter()
            .flat_map(|socket| &socket.frames)
            .filter(|frame| since.is_none_or(|since| frame.timestamp >= since))
            .collect()
    }

    /// The WebSocket `row` with its messages as what it sent and what it got, a line for each:
    /// for who looks for a text in the answers of a site.
    pub fn with_messages(&self, row: &StoredRequest) -> StoredRequest {
        let lines = |direction: WsDirection| {
            let frames = self.ws_frames(&row.request_id, None).into_iter();
            let frames = frames.filter(|frame| frame.direction == direction && frame.opcode == 1);
            let lines: Vec<&str> = frames.map(|frame| frame.payload_data.as_str()).collect();
            Some(lines.join("\n")).filter(|lines| !lines.is_empty())
        };
        StoredRequest {
            request_post_data: lines(WsDirection::Sent),
            response_body: lines(WsDirection::Received),
            ..row.clone()
        }
    }

    pub fn web_socket_count(&self) -> usize {
        self.order
            .iter()
            .filter(|id| {
                self.entries
                    .get(*id)
                    .is_some_and(|entry| entry.resource_type == "WebSocket")
            })
            .count()
    }

    // ── Console logs ────────────────────────────────────────────────────────

    /// While `held`, every console line and exception added is marked `user_held`.
    /// A console event names no tab, and the console panel's own lines none either,
    /// so the app sets this while the user holds any tab.
    pub fn set_console_held(&mut self, held: bool) {
        self.console_held = held;
    }

    pub fn append_console(&mut self, mut entry: ConsoleEntry) {
        entry.user_held |= self.console_held;
        let whole = entry.text.len();
        if whole > MAX_CONSOLE_TEXT_BYTES {
            entry
                .text
                .truncate(entry.text.floor_char_boundary(MAX_CONSOLE_TEXT_BYTES));
            entry.text.push_str(&format!("{CONSOLE_CUT}{whole} bytes]"));
            // truncate keeps the whole allocation.
            entry.text.shrink_to_fit();
        }
        self.console_logs.push_back(entry);
        if self.console_logs.len() > MAX_CONSOLE {
            self.console_logs.pop_front();
        }
    }

    pub fn console_since(&self, since: Option<u64>) -> Vec<&ConsoleEntry> {
        self.console_logs
            .iter()
            .filter(|entry| since.is_none_or(|since| entry.ts >= since))
            .collect()
    }

    pub fn console_count(&self) -> usize {
        self.console_logs.len()
    }

    pub fn clear_console(&mut self) {
        self.console_logs.clear();
    }

    // ── Runtime exceptions ──────────────────────────────────────────────────

    pub fn append_exception(&mut self, mut entry: RuntimeException) {
        entry.user_held |= self.console_held;
        self.last_exception += 1;
        entry.number = self.last_exception;
        self.runtime_exceptions.push_back(entry);
        if self.runtime_exceptions.len() > MAX_EXCEPTIONS {
            self.runtime_exceptions.pop_front();
        }
    }

    pub fn exceptions(&self) -> Vec<&RuntimeException> {
        self.runtime_exceptions.iter().collect()
    }

    pub fn exception_count(&self) -> usize {
        self.runtime_exceptions.len()
    }

    // ── Imported captures (import_har) ──────────────────────────────────────

    /// Returns how many bodies were left out for [`MAX_IMPORTED_BODY_BYTES`], those of
    /// earlier imports included.
    pub fn import_requests(&mut self, requests: Vec<StoredRequest>) -> usize {
        let new: HashSet<String> = requests.iter().map(|r| r.request_id.clone()).collect();
        for mut request in requests {
            if request.response_body.as_mut().is_some_and(cap_body) {
                request.response_body_truncated = Some(true);
            }
            if !self.imported.contains_key(&request.request_id) {
                self.import_order.push_back(request.request_id.clone());
            }
            let id = request.request_id.clone();
            self.imported.insert(id, Arc::new(request));
        }
        while self.import_order.len() > MAX_IMPORTED {
            let Some(oldest) = self.import_order.pop_front() else {
                break;
            };
            self.imported.remove(&oldest);
        }
        self.fit_imported_bodies(&new)
    }

    /// Leave out the bodies that do not fit [`MAX_IMPORTED_BODY_BYTES`]; their rows stay and
    /// are marked. The rows of the `new` import come first and in their order, then the
    /// others from the newest back. Request bodies go before all response bodies: a replay
    /// needs them.
    fn fit_imported_bodies(&mut self, new: &HashSet<String>) -> usize {
        let (mut held, mut left_out) = (0, 0);
        for requests in [true, false] {
            let order = self.import_order.iter();
            let others = order.clone().rev().filter(|id| !new.contains(*id));
            for id in order.filter(|id| new.contains(*id)).chain(others) {
                let Some(entry) = self.imported.get_mut(id) else {
                    continue;
                };
                let body = if requests {
                    &entry.request_post_data
                } else {
                    &entry.response_body
                };
                let bytes = body.as_ref().map_or(0, String::len);
                if held + bytes <= MAX_IMPORTED_BODY_BYTES {
                    held += bytes;
                    continue;
                }
                let entry = row_mut(entry);
                if requests {
                    entry.request_post_data = None;
                    entry.request_post_data_truncated = Some(true);
                    entry.request_post_data_base64 = None;
                } else {
                    entry.response_body = None;
                    entry.response_body_truncated = Some(true);
                }
                left_out += 1;
            }
        }
        left_out
    }

    pub fn clear_imports(&mut self) {
        self.import_order.clear();
        self.imported.clear();
    }

    pub fn import_count(&self) -> usize {
        self.import_order.len()
    }

    // ── responseReceivedExtraInfo merge ─────────────────────────────────────
    // Network.responseReceived.response.headers omits Set-Cookie (verified against
    // Chrome via CDP: the event's header map carries no Set-Cookie even when the
    // server sets one). Chromium delivers the complete raw header block in
    // Network.responseReceivedExtraInfo instead — the same event Puppeteer uses
    // for rawHeaders. Ordering of the two events is not guaranteed, so whichever
    // arrives first is buffered here and merged when the other lands.
    //
    // Redirect hops share the requestId, so a buffered block may belong to an
    // earlier hop than the response being stored. The block's own statusCode is
    // kept alongside so callers can tell a 302's headers from the final 200's.

    pub fn merge_extra_response_headers(
        &mut self,
        request_id: &str,
        extra_headers: Headers,
        status_code: u16,
    ) {
        // responseReceived already arrived — merge in place. ExtraInfo is the
        // raw authoritative block, so it wins for shared names (Chromium folds
        // repeated Set-Cookie into one '\n'-joined value). A block whose
        // statusCode doesn't match belongs to a different hop of this requestId:
        // if its responseReceived hasn't landed yet (redirect, auth retry) it is
        // re-buffered so that event's statusCode check can pick it up; a truly
        // stale block just expires via the cap.
        if let Some(existing) = self.entries.get_mut(request_id)
            && existing.status.is_none_or(|status| status == status_code)
            && let Some(headers) = &mut row_mut(existing).response_headers
        {
            headers.extend(extra_headers);
            return;
        }
        let pending = &mut self.pending_extra_response_headers;
        if pending.len() >= MAX_PENDING_EXTRA_RESPONSE_HEADERS {
            pending.pop_front();
        }
        // A block that replaces a buffered one keeps that one's place in line.
        match pending.iter_mut().find(|p| p.request_id == request_id) {
            Some(buffered) => {
                buffered.status_code = status_code;
                buffered.headers = extra_headers;
            }
            None => pending.push_back(PendingExtraHeaders {
                request_id: request_id.to_owned(),
                status_code,
                headers: extra_headers,
            }),
        }
    }

    pub fn take_pending_extra_response_headers(
        &mut self,
        request_id: &str,
        status_code: u16,
    ) -> Option<Headers> {
        let pending = &mut self.pending_extra_response_headers;
        let index = pending.iter().position(|p| p.request_id == request_id)?;
        let extra = pending.remove(index)?;
        // Only hand the block over when it describes the response that just
        // arrived — a redirect hop's block shares the requestId but not the status.
        (extra.status_code == status_code).then_some(extra.headers)
    }

    pub fn discard_pending_extra_response_headers(&mut self, request_id: &str) {
        self.pending_extra_response_headers
            .retain(|p| p.request_id != request_id);
    }
}

/// JavaScript's `string.length`.
#[cfg(test)]
fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// Byte length of the longest prefix that fits in `units` UTF-16 code units:
/// where JavaScript's `slice(0, units)` cuts. A surrogate pair split by the cut
/// is left out whole, since a Rust string can't hold the lone half.
pub(crate) fn utf16_prefix_len(text: &str, units: usize) -> usize {
    let mut seen = 0;
    text.char_indices()
        .find(|(_, c)| {
            seen += c.len_utf16();
            seen > units
        })
        .map_or(text.len(), |(at, _)| at)
}

/// The JSON, or the JSON lines, in a text that was cut: where it is, and what it says up to
/// its last whole value with what is open there closed. JSON may start behind a guard
/// (`)]}'`), a call (`cb({`) or a word. A cut inside of it leaves the rest of the text out,
/// since what holds that rest can make it a secret. `None` when that is no JSON.
fn cut_json(text: &str) -> Option<(usize, usize, String)> {
    let from = text.find(['{', '['])?;
    let mut open = Vec::new();
    // Where the last whole value ends, and how many brackets are open there.
    let mut whole = (from, 0);
    let (mut quoted, mut escaped) = (false, false);
    for (at, byte) in text.bytes().enumerate().skip(from) {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            _ if quoted => {}
            b'{' | b'[' => {
                open.push(if byte == b'{' { '}' } else { ']' });
                whole = (at + 1, open.len());
            }
            b'}' | b']' => {
                open.pop()?;
                whole = (at + 1, open.len());
            }
            b',' if !open.is_empty() => whole = (at, open.len()),
            _ => {}
        }
    }
    let (end, depth) = whole;
    let closed: String = text[from..end]
        .chars()
        .chain(open[..depth].iter().rev().copied())
        .collect();
    let values = serde_json::Deserializer::from_str(&closed).into_iter::<serde::de::IgnoredAny>();
    for value in values {
        value.ok()?;
    }
    Some((from, if depth == 0 { end } else { text.len() }, closed))
}

/// Truncates a body longer than `MAX_BODY_CHARS`; true when it cut.
fn cap_body(body: &mut String) -> bool {
    // UTF-16 never needs more units than UTF-8 needs bytes, so a body this
    // short in bytes is under the cap without counting.
    if body.len() <= MAX_BODY_CHARS {
        return false;
    }
    let keep = utf16_prefix_len(body, MAX_BODY_CHARS);
    let over = keep < body.len();
    body.truncate(keep);
    // truncate keeps the whole allocation: a 30MB body held 40MB after the cut.
    body.shrink_to_fit();
    over
}

/// The row to change. Somebody who still reads it keeps it as it was, and the store gets a
/// copy. A copy has no name, but the row of the store keeps the one it had: its body may be
/// gone by now.
fn row_mut(row: &mut Arc<StoredRequest>) -> &mut StoredRequest {
    let name = row.name.known().cloned();
    let row = Arc::make_mut(row);
    row.name = NameOnce(name.map(OnceLock::from).unwrap_or_default());
    row
}

/// Whether the resource type `kind` holds `needle`, in lower case. XHR and Fetch are one kind:
/// the capture writes XHR for both, since the engine does not tell them apart
/// ([`resource_type_of`]), and a HAR file has both.
pub fn is_of_type(kind: &str, needle: &str) -> bool {
    const BY_A_SCRIPT: [&str; 2] = ["xhr", "fetch"];
    let kind = kind.to_lowercase();
    kind.contains(needle)
        || (BY_A_SCRIPT.contains(&kind.as_str())
            && BY_A_SCRIPT.iter().any(|name| name.contains(needle)))
}

fn scan<'a>(
    ids: &VecDeque<String>,
    store: &'a HashMap<String, Arc<StoredRequest>>,
    filter: &ListFilter,
    limit: usize,
) -> Vec<&'a Arc<StoredRequest>> {
    let needle = filter
        .method_or_type
        .as_ref()
        .map(|needle| needle.to_lowercase());
    // Position of the boundary entry: tells older same-millisecond siblings from the boundary.
    let boundary = filter
        .before_id
        .as_ref()
        .and_then(|id| ids.iter().position(|o| o == id));
    let mut result = Vec::new();
    for (index, id) in ids.iter().enumerate().rev() {
        if result.len() >= limit {
            break;
        }
        let Some(entry) = store.get(id) else {
            continue;
        };
        if filter
            .host
            .as_ref()
            .is_some_and(|host| !entry.host.contains(host.as_str()))
        {
            continue;
        }
        if filter.tab_id.is_some() && entry.tab_id != filter.tab_id {
            continue;
        }
        if let Some(needle) = &needle
            && !entry.method.to_lowercase().contains(needle)
            && !is_of_type(&entry.resource_type, needle)
        {
            continue;
        }
        if filter.since.is_some_and(|since| entry.started_at < since) {
            continue;
        }
        if let Some(before) = filter.before {
            if entry.started_at > before {
                continue;
            }
            if entry.started_at == before {
                // Keep only entries strictly older than the boundary — earlier in
                // `ids` means inserted earlier.
                let boundary_or_newer = match boundary {
                    Some(boundary) => index >= boundary,
                    // The boundary was evicted: siblings can't be ordered against
                    // it, so only it is excluded by id (callers dedupe by request id).
                    None => filter.before_id.as_deref() == Some(entry.request_id.as_str()),
                };
                if boundary_or_newer {
                    continue;
                }
            }
        }
        result.push(entry);
    }
    result
}

/// How the id of a row starts that the request hook noted: the app answered or held the
/// request itself. A request that went out has an id of the engine's.
pub const HOOK_ID: &str = "servo-";

/// Servo's fetch destination (its Debug name) → the CDP `Network.ResourceType`
/// names the rest of rever filters on.
pub fn resource_type_of(destination: &str) -> &'static str {
    match destination {
        "Document" | "IFrame" | "Frame" => "Document",
        "Style" => "Stylesheet",
        "Script" | "Worker" | "SharedWorker" | "ServiceWorker" => "Script",
        "Image" => "Image",
        "Font" => "Font",
        "Audio" | "Video" | "Track" => "Media",
        "WebSocket" => "WebSocket",
        "Manifest" => "Manifest",
        // XHR and fetch() have no destination.
        "None" => "XHR",
        _ => "Other",
    }
}

/// The header `lines` of a request or an answer as a capture keeps them: the values of a repeated
/// header are joined with a newline, as CDP does. An answer can set two cookies.
pub fn joined_headers(lines: impl IntoIterator<Item = (String, String)>) -> Headers {
    let mut map = Headers::new();
    for (name, value) in lines {
        map.entry(name)
            .and_modify(|all| *all = format!("{all}\n{value}"))
            .or_insert(value);
    }
    map
}

/// The media type of a `Content-Type` header value, lowercased and without parameters.
pub fn mime_of(headers: &Headers) -> String {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| {
            value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

/// Bodies not kept in the store: pictures, media and fonts are most of a page's bytes
/// and say little about its API. `fetch_body` gets one when it is wanted.
pub fn skips_body(mime: &str) -> bool {
    ["image/", "video/", "audio/", "font/"]
        .iter()
        .any(|kind| mime.starts_with(kind))
        || mime.contains("font-woff")
        || mime.contains("x-font")
}

/// The file extensions that mark a request as asset or data noise rather than a
/// real API call: static assets plus the data JSON a framework (Next.js
/// `_next/data/*.json`) ships.
pub const NOISE_ASSET_EXTENSIONS: &[&str] = &[
    ".js", ".css", ".map", ".json", ".woff", ".woff2", ".ttf", ".otf", ".png", ".jpg", ".jpeg",
    ".gif", ".svg", ".ico", ".webp", ".avif", ".mp4", ".eot", ".wasm",
];

/// The paths of a framework's own files: Next.js bundles, page data and dev tooling.
pub const NOISE_PATHS: &[&str] = &[
    "/_next/static/",
    "/_next/data/",
    "/__nextjs_",
    "/_next/webpack-hmr",
];

/// The folders of the translations and animations a page loads. A `.json` in one is no API.
pub const NOISE_JSON_FOLDERS: &[&str] = &[
    "locales",
    "locale",
    "i18n",
    "l10n",
    "translations",
    "lang",
    "langs",
    "lottie",
    "lotties",
    "animations",
];

/// The lower case path of a URL or bare path: query and fragment dropped, since they
/// can hold anything.
fn lower_path(url: &str) -> String {
    url.split(['?', '#'])
        .next()
        .unwrap_or(url)
        .to_ascii_lowercase()
}

/// Whether a URL or bare path is a framework's own file: its path holds one of
/// [`NOISE_PATHS`]. What an API scan's report and export leave out; a path that only
/// ends like an asset can be a real API (`/products.json`, a JSONP `/config.js`).
pub fn is_framework_path(url: &str) -> bool {
    let lower = lower_path(url);
    NOISE_PATHS.iter().any(|part| lower.contains(part))
}

/// Whether a URL or bare path points at static-asset or data noise: a framework file
/// ([`is_framework_path`]) or a path that ends in one of [`NOISE_ASSET_EXTENSIONS`].
/// A `.json` under `/api/` is an API's answer, not noise. Only for a request that is no
/// call: what a call is told by is its request and answer ([`is_static_request`]).
fn is_noise_asset(url: &str) -> bool {
    if is_framework_path(url) {
        return true;
    }
    let lower = lower_path(url);
    if lower.ends_with(".json") && lower.contains("/api/") {
        return false;
    }
    NOISE_ASSET_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// The API Map's default filter: what a scan report leaves out
/// ([`hidden_report_endpoint`]) and every script's call whose path ends in `.json`,
/// `/api/` included. The panel has a switch that shows them.
pub fn hidden_map_endpoint(kind: CallKind, method: &str, url: &str) -> bool {
    hidden_report_endpoint(kind, method, url)
        || (kind.is_call() && lower_path(url).ends_with(".json"))
}

/// Whether `word` reads as a part of an ending (`json`, `v1`): up to 8 letters and digits
/// after a first letter. A longer word is a signature or another value.
fn is_ending_word(word: &str) -> bool {
    word.len() <= 8
        && word.starts_with(|c: char| c.is_ascii_alphabetic())
        && word.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The ending of a path segment that names a file (`.json` of `<uuid>.json`), or an empty
/// text: a dot and one short word.
pub fn file_ending(segment: &str) -> &str {
    segment
        .rfind('.')
        .map(|at| &segment[at..])
        .filter(|ending| is_ending_word(&ending[1..]))
        .unwrap_or_default()
}

/// What stands after the id a path segment starts with: every ending behind a whole UUID
/// (`.v1.json`) when they are 16 bytes or less, else its [`file_ending`]. What stands
/// behind a colon goes: one address does not tell a value (`:alice`) from a method.
pub fn after_id(segment: &str) -> &str {
    let endings = |rest: &str| {
        rest.len() <= 16
            && rest
                .strip_prefix('.')
                .is_some_and(|words| words.split('.').all(is_ending_word))
    };
    segment
        .split_at_checked(36)
        .filter(|(id, rest)| id.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && endings(rest))
        .map_or_else(|| file_ending(segment), |(_, rest)| rest)
}

/// Stands among the status codes of an endpoint for a call that the fence of a scan held
/// ([`StoredRequest::site_status`]): the site gave no status. It is never exported.
pub const HELD: u16 = 1;

/// `code` as a list shows it, with `held` for [`HELD`].
pub fn status_text(code: u16, held: &str) -> String {
    match code {
        HELD => held.to_owned(),
        code => code.to_string(),
    }
}

/// Whether every answer an address gave was 404: a guess at something that is not
/// there. A 401, 403, 405 or 5xx comes from something, and no answer proves nothing.
pub fn only_missing(statuses: &[u16]) -> bool {
    !statuses.is_empty() && statuses.iter().all(|status| *status == 404)
}

/// Whether the lower case `path` ([`lower_path`]) is a `.json` in one of
/// [`NOISE_JSON_FOLDERS`]. The file name never counts (`/languages.json`). A segment
/// `api`, or a version (`v1`) before the folder, says that it may be an API after all.
fn is_translation_or_animation(path: &str) -> bool {
    // The host is no folder.
    let path = match path.split_once("://") {
        Some((scheme, rest)) if !scheme.contains('/') => {
            rest.split_once('/').map_or("", |(_, path)| path)
        }
        _ => path,
    };
    let mut folders: Vec<&str> = path.split('/').collect();
    let version = |segment: &&str| {
        let number = segment.strip_prefix('v');
        number.is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()))
    };
    folders.pop().is_some_and(|file| file.ends_with(".json"))
        && !folders.contains(&"api")
        && folders
            .iter()
            .position(|folder| NOISE_JSON_FOLDERS.contains(folder))
            .is_some_and(|at| !folders[..at].iter().any(version))
}

/// What both scan reports, their exports and the scan's activity leave out: browser
/// preflights, framework files and static files. A path that ends in `.json` is one only
/// in a folder of translations or animations ([`NOISE_JSON_FOLDERS`]): just calls the
/// pages made with fetch or XHR get this far (`rever_api_export::capture::is_api_call`),
/// so the page asked for it as data. A `.json` the page loaded as a script, an image or
/// its manifest never does. A file name says nothing of the other kinds of call, whose
/// request and answer told what they are (a picture the user downloads).
pub fn hidden_report_endpoint(kind: CallKind, method: &str, url: &str) -> bool {
    method.eq_ignore_ascii_case("OPTIONS") || is_static_call(kind, method, url)
}

/// The names of the version or cache mark a page puts behind the address of a file.
const CACHE_MARKS: &[&str] = &["v", "ver", "version", "t", "ts", "_", "hash"];

/// Whether `value` can be a version or a cache mark: one plain word. `?v=https://...` is
/// a value the server works with, whatever its name says.
pub fn is_plain_mark(value: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    value.bytes().all(plain)
}

/// Whether the query of `url` holds more than a version or a cache mark
/// ([`CACHE_MARKS`], or a bare number or hash): a value the server works with, as an
/// image proxy's `?url=` or a download script's `?file=`.
fn query_holds_a_value(url: &str) -> bool {
    let address = url.split('#').next().unwrap_or(url);
    let query = address.split_once('?').map_or("", |(_, query)| query);
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .any(|pair| {
            let (word, is_mark) = match pair.split_once('=') {
                Some((name, value)) => (
                    value,
                    CACHE_MARKS
                        .iter()
                        .any(|mark| name.eq_ignore_ascii_case(mark)),
                ),
                None => (pair, pair.bytes().any(|b| b.is_ascii_digit())),
            };
            !(is_mark && is_plain_mark(word))
        })
}

/// Whether a request to the address of a file asks for the file and nothing else. One
/// that writes there (`DELETE /files/7.png`) does not, nor one whose query holds a value
/// (`/thumb.jpg?url=...`): the server works for both.
pub fn asks_for_a_file(method: &str, url: &str) -> bool {
    ["GET", "HEAD", ""]
        .iter()
        .any(|reads| method.eq_ignore_ascii_case(reads))
        && !query_holds_a_value(url)
}

/// Whether a call only fetched a file of the page: [`hidden_report_endpoint`] without
/// the preflights.
fn is_static_call(kind: CallKind, method: &str, url: &str) -> bool {
    let path = lower_path(url);
    // A framework's bundles and dev tools take no value, whatever their query says. Its
    // page data and its image proxy do.
    if NOISE_PATHS
        .iter()
        .any(|part| *part != "/_next/data/" && path.contains(part))
    {
        return true;
    }
    if kind.is_call() && !asks_for_a_file(method, url) {
        return false;
    }
    path.split('/').any(|segment| segment == "_next")
        || (kind.is_call()
            && (is_translation_or_animation(&path)
                || NOISE_ASSET_EXTENSIONS
                    .iter()
                    .any(|ext| *ext != ".json" && path.ends_with(ext))))
}

/// What kind of call of the site `row` is, or `None` for anything a list of its calls
/// leaves out. The rule API Scan counts by, shared with Red Team's endpoints, the CLI
/// editor and `find_api_base`. A JSONP script is not in it (see [`call_kind`]).
pub fn site_call(row: &StoredRequest) -> Option<CallKind> {
    call_kind(row).filter(|kind| !hidden_report_endpoint(*kind, &row.method, &row.url))
}

/// Whether "hide static" leaves `row` out of the traffic list: a file the page is made
/// of. A call of the site stays by the rule of [`site_call`], and so does a preflight,
/// which is no file.
pub fn is_static_request(row: &StoredRequest) -> bool {
    match call_kind(row) {
        Some(kind) => is_static_call(kind, &row.method, &row.url),
        None => {
            matches!(
                row.resource_type.as_str(),
                "Image" | "Stylesheet" | "Font" | "Media"
            ) || is_noise_asset(&row.url)
        }
    }
}

/// A body as the store keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedBody {
    pub text: String,
    /// `text` is the base64 of the bytes.
    pub base64: bool,
    /// Only the first [`MAX_BINARY_BODY_BYTES`] of a binary body are in `text`. A text
    /// body is cut by the store, which says so itself.
    pub cut: bool,
}

/// How a response body is stored: text bodies as-is, everything else base64 (cut to
/// [`MAX_BINARY_BODY_BYTES`] first).
pub fn encode_body(body: Vec<u8>, mime: &str) -> EncodedBody {
    let textual = mime.starts_with("text/")
        || ["json", "javascript", "xml", "x-www-form-urlencoded"]
            .iter()
            .any(|kind| mime.contains(kind));
    if textual {
        encode_request_body(body)
    } else {
        encode_binary(&body)
    }
}

/// How a request body is stored: as text when its bytes are text, whatever its type
/// says, and as base64 otherwise.
pub fn encode_request_body(body: Vec<u8>) -> EncodedBody {
    match String::from_utf8(body) {
        Ok(text) => EncodedBody {
            text,
            base64: false,
            cut: false,
        },
        Err(error) => encode_binary(error.as_bytes()),
    }
}

fn encode_binary(body: &[u8]) -> EncodedBody {
    let kept = &body[..body.len().min(MAX_BINARY_BODY_BYTES)];
    EncodedBody {
        text: BASE64.encode(kept),
        base64: true,
        cut: kept.len() < body.len(),
    }
}

/// The bytes of a body that is kept as `text`, or as their base64.
pub fn body_bytes(text: &str, base64: bool) -> Result<Cow<'_, [u8]>, String> {
    if !base64 {
        return Ok(Cow::Borrowed(text.as_bytes()));
    }
    BASE64
        .decode(text.trim())
        .map(Cow::Owned)
        .map_err(|error| format!("the body is marked as base64 and does not decode: {error}"))
}

/// A body that is kept as `text`, or as the base64 of its bytes, to read or to search:
/// U+FFFD stands for what is no text. A copy that was cut reads up to its end.
pub fn body_text(text: &str, base64: bool) -> Cow<'_, str> {
    if !base64 {
        return Cow::Borrowed(text);
    }
    // Four characters of base64 are three bytes.
    let whole = text.floor_char_boundary(text.len() / 4 * 4);
    match body_bytes(&text[..whole], true) {
        Ok(bytes) => Cow::Owned(String::from_utf8_lossy(&bytes).into_owned()),
        Err(_) => Cow::Borrowed(text),
    }
}

/// `host[:port]` of a URL, or empty when it has none.
pub fn host_of(url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else {
        return String::new();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.rsplit('@').next().unwrap_or_default().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_assets_are_detected_by_path_extension_only() {
        // Static assets and framework data json are noise.
        for url in [
            "https://x.com/_next/static/chunks/main.js",
            "https://x.com/app.css",
            "https://x.com/_next/data/build/home.json",
            "https://x.com/fonts/inter.woff2",
            "https://x.com/img/logo.svg?v=2",
            "https://x.com/hero.png#frag",
            "/_next/static/chunk.map",
        ] {
            assert!(is_noise_asset(url), "{url} should be noise");
        }
        // Real API calls are not.
        for url in [
            "https://api.x.com/v1/users",
            "https://x.com/graphql",
            "https://x.com/api/login?next=/home.json",
            "https://x.com/users/42",
        ] {
            assert!(!is_noise_asset(url), "{url} should not be noise");
        }
    }

    #[test]
    fn only_a_short_ending_is_kept_behind_an_id() {
        let id = "9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8";
        for ending in [".json", ".geojson", ".tar.gz", ".v1.json"] {
            assert_eq!(after_id(&format!("{id}{ending}")), ending);
        }
        // A signature or a name behind the id is another value, and each would be a row.
        for (rest, kept) in [
            (".aGVsbG8gc2VjcmV0c2ln", ""),
            (".aGVsbG8gc2VjcmV0c2ln.json", ".json"),
            (".one.two.three.four.five", ".five"),
            (".v1.a-b", ""),
            (":alice", ""),
            (":alice.json", ".json"),
        ] {
            assert_eq!(after_id(&format!("{id}{rest}")), kept, "{rest}");
        }
        assert_eq!(file_ending("12.csv"), ".csv");
        assert_eq!(file_ending("12.aGVsbG8gc2VjcmV0c2ln"), "");
    }

    #[test]
    fn framework_paths_are_noise_and_an_api_json_is_not() {
        for url in [
            "https://x.com/_next/webpack-hmr",
            "https://x.com/__nextjs_original-stack-frame?file=a",
            "https://x.com/_next/data/build/api/list.json",
        ] {
            assert!(is_noise_asset(url), "{url} should be noise");
        }
        for url in ["https://x.com/api/v1/items.json", "/api/feed.json?page=2"] {
            assert!(!is_noise_asset(url), "{url} should not be noise");
        }
    }

    #[test]
    fn a_json_path_is_hidden_on_the_map_and_not_in_a_report() {
        for url in [
            "/products.json",
            "https://x.com/api/items.JSON?page=2",
            "/users/{id0}.json",
            "/ko.json",
            "/languages.json",
            "/locales.json",
            "/messages/12.json",
            "/countries/kr.json",
        ] {
            assert!(
                hidden_map_endpoint(CallKind::Call, "GET", url),
                "{url} on the map"
            );
            assert!(
                !hidden_report_endpoint(CallKind::Call, "GET", url),
                "{url} in a report"
            );
        }
    }

    #[test]
    fn preflights_framework_files_and_static_files_are_hidden_everywhere() {
        for (method, url) in [
            ("OPTIONS", "/api/items.json"),
            ("GET", "/_next/data/b1/home.json"),
            ("GET", "/_next/image"),
            ("GET", "/config.js"),
            ("GET", "/config.js.map?v=.json"),
            ("GET", "/fonts/inter.woff2"),
        ] {
            assert!(
                hidden_map_endpoint(CallKind::Call, method, url),
                "{url} on the map"
            );
            assert!(
                hidden_report_endpoint(CallKind::Call, method, url),
                "{url} in a report"
            );
        }
        assert!(!hidden_map_endpoint(CallKind::Call, "GET", "/api/items"));
        assert!(!hidden_report_endpoint(CallKind::Call, "GET", "/api/items"));
    }

    #[test]
    fn a_call_of_the_site_is_listed_and_a_static_file_is_hidden() {
        // Each with whether it is a call of the site and whether "hide static" hides it.
        for (method, kind, path, mime, call, is_static) in [
            ("GET", "XHR", "/products.json", "", true, false),
            ("POST", "Document", "/contact", "text/html", true, false),
            ("GET", "Document", "/bill", "application/pdf", true, false),
            ("GET", "WebSocket", "/live", "", true, false),
            ("GET", "Other", "/news", "text/event-stream", true, false),
            ("GET", "Fetch", "/locales/ko.json", "", false, true),
            ("GET", "Fetch", "/_next/data/b/home.json", "", false, true),
            ("GET", "XHR", "/cart.svg", "", false, true),
            ("DELETE", "XHR", "/files/7.png", "", true, false),
            ("GET", "Script", "/app.js", "", false, true),
            ("GET", "Manifest", "/manifest.json", "", false, true),
            ("GET", "Image", "/logo", "image/png", false, true),
            // Neither: a page, a script made by the server, a preflight.
            ("GET", "Document", "/", "text/html", false, false),
            ("GET", "Script", "/widget", "text/javascript", false, false),
            ("OPTIONS", "XHR", "/products", "", false, false),
        ] {
            let row = StoredRequest {
                method: method.to_owned(),
                url: format!("https://x.com{path}"),
                resource_type: kind.to_owned(),
                status: Some(200),
                mime_type: Some(mime.to_owned()),
                ..StoredRequest::default()
            };
            assert_eq!(site_call(&row).is_some(), call, "{method} {path}");
            assert_eq!(is_static_request(&row), is_static, "{method} {path}");
        }
    }

    /// The addresses of files as sites write them, with and without a value in the query.
    #[test]
    fn a_file_address_with_a_value_in_its_query_is_a_call() {
        let sent = |method: &str, kind: &str, path: &str| StoredRequest {
            method: method.to_owned(),
            url: format!("https://shop.test{path}"),
            resource_type: kind.to_owned(),
            status: Some(200),
            ..StoredRequest::default()
        };
        for path in [
            "/thumb.jpg?url=https%3A%2F%2Fcdn.test%2Fa.jpg",
            "/thumb.jpg?url=https://cdn.test/a.jpg&v=3",
            "/media/resize.webp?src=/uploads/7.webp&w=640",
            "/files/get.png?file=../../etc/passwd",
            "/export/chart.svg?id=1042",
            "/i18n/messages.json?lang=ko&ns=cart",
            "/_next/image?url=%2Fhero.png&w=640&q=75",
            "/_next/data/9xK2/product.json?slug=red-shoe",
            // The name of a mark with more than a mark in it.
            "/thumb.jpg?v=https://cdn.test/a.jpg",
            "/thumb.jpg?t=%2Fetc%2Fpasswd",
            // A bare word is no number and no hash.
            "/photo.jpg?download",
            "/photo.jpg?../secret1.jpg",
        ] {
            let row = sent("GET", "Fetch", path);
            assert!(
                site_call(&row).is_some() && !is_static_request(&row),
                "{path}"
            );
            // An element's load is a part of the page, and a preflight is no call.
            let element = sent("GET", "Image", path);
            assert!(site_call(&element).is_none(), "{path} as an image");
            assert_eq!(site_call(&sent("OPTIONS", "Fetch", path)), None, "{path}");
        }
        assert!(is_static_request(&sent(
            "GET",
            "Image",
            "/thumb.jpg?url=/a.jpg"
        )));
        for path in [
            "/logo.svg",
            "/logo.svg?",
            "/logo.svg?v=2",
            "/wp-content/themes/shop/icons.svg?ver=6.4.2",
            "/img/banner.webp?version=2026-12-24_1",
            "/img/banner.webp?t=1766540000&_=1766540000123",
            "/img/banner.webp?TS=1766540000",
            "/img/banner.webp?hash=9f86d081884c7d65",
            "/fonts/icons.woff2?1766540000",
            "/fonts/icons.woff2?a1b2c3d4",
            "/fonts/icons.eot?-3b8xk2",
            "/sprite.svg?v=2#cart?url=x",
            "/pkg/app_bg.wasm",
            "/locales/ko/common.json?v=1.4.0",
            "/_next/data/9xK2/about.json",
            // A bundle takes no value: the query names the deployment or the module.
            "/_next/static/chunks/app.js?dpl=dpl_9xK2&file=main",
            "/__nextjs_original-stack-frame?file=app.js",
        ] {
            let row = sent("GET", "XHR", path);
            assert!(
                site_call(&row).is_none() && is_static_request(&row),
                "{path}"
            );
        }
    }

    #[test]
    fn a_json_file_in_a_folder_of_translations_or_animations_is_hidden() {
        for folder in [
            "locales",
            "locale",
            "i18n",
            "l10n",
            "translations",
            "lang",
            "langs",
            "lottie",
            "lotties",
            "animations",
        ] {
            let path = format!("/assets/{folder}/a.json");
            assert!(
                hidden_report_endpoint(CallKind::Call, "GET", &path),
                "{path}"
            );
        }
        for url in [
            "/locales/ko.json",
            "/Locales/en/common.JSON?v=3",
            "/locales/{id0}.json",
            "https://x.com/assets/i18n/en-US.json",
            "https://api.x.com/static/lottie/loader.json",
            // The version is of the file and not of an API.
            "/locales/v2/ko.json",
        ] {
            assert!(hidden_report_endpoint(CallKind::Call, "get", url), "{url}");
        }
        for (method, url) in [
            ("GET", "/api/translations/42.json"),
            ("GET", "/translations/api/42.json"),
            ("GET", "https://x.com/v1/locales/ko.json"),
            ("GET", "/app/V2/lang/list.json"),
            ("POST", "/locales/ko.json"),
            ("GET", "/locales/ko"),
            ("GET", "/my-locales/ko.json"),
            // The host is no folder.
            ("GET", "http://lang/ko.json"),
            ("GET", "http://lang:8080/products/12.json"),
        ] {
            assert!(
                !hidden_report_endpoint(CallKind::Call, method, url),
                "{method} {url}"
            );
        }
        // The host `api` is no segment of the path either.
        assert!(hidden_report_endpoint(
            CallKind::Call,
            "GET",
            "http://api/locales/ko.json"
        ));
        assert!(hidden_report_endpoint(
            CallKind::Call,
            "GET",
            "http://v1/locales/ko.json"
        ));
        // A downloaded picture is a file of the site, a framework's own socket is not.
        assert!(!hidden_report_endpoint(
            CallKind::Download,
            "GET",
            "/files/7.png"
        ));
        assert!(!hidden_map_endpoint(
            CallKind::Download,
            "GET",
            "/files/7.json"
        ));
        assert!(hidden_report_endpoint(
            CallKind::WebSocket,
            "GET",
            "/_next/webpack-hmr"
        ));
    }

    #[test]
    fn only_the_framework_paths_are_framework_files() {
        for url in [
            "https://x.com/_next/data/b1/x.json",
            "https://x.com/_next/static/chunks/a.js?v=1",
            "/__nextjs_original-stack-frame",
        ] {
            assert!(is_framework_path(url), "{url} is a framework file");
        }
        for url in [
            "/v1/export.json",
            "/products.json",
            "/users/{id0}.json",
            "/config.js",
            "https://api.x.com/v1/items.json",
        ] {
            assert!(!is_framework_path(url), "{url} is not a framework file");
        }
    }

    fn request(id: &str, url: &str, method: &str) -> RequestPatch {
        RequestPatch {
            request_id: id.into(),
            url: Some(url.into()),
            method: Some(method.into()),
            ..RequestPatch::default()
        }
    }

    /// What [`encode_body`] makes of a body that fits, and whether that is base64.
    fn encoded(body: &[u8], mime: &str) -> (String, bool) {
        let stored = encode_body(body.to_vec(), mime);
        assert!(!stored.cut);
        (stored.text, stored.base64)
    }

    #[test]
    fn new_requests_are_stored_with_defaults_and_listed_newest_first() {
        let mut store = TrafficStore::default();
        store.upsert(request("a", "https://a.test:8443/x", "GET"), 100);
        store.upsert(request("b", "https://b.test/y", "POST"), 200);

        let listed: Vec<&str> = store
            .list(&ListFilter::default())
            .iter()
            .map(|r| r.request_id.as_str())
            .collect();
        assert_eq!(listed, ["b", "a"]);
        let a = store.get("a").unwrap();
        assert_eq!(
            (a.host.as_str(), a.resource_type.as_str(), a.started_at),
            ("a.test:8443", "Other", 100)
        );
    }

    #[test]
    fn reinserting_same_id_merges_fields() {
        let mut store = TrafficStore::default();
        store.upsert(request("a", "https://a.test/login", "POST"), 100);
        store.upsert(
            RequestPatch {
                request_id: "a".into(),
                status: Some(200),
                response_body: Some("{\"ok\":true}".into()),
                ..RequestPatch::default()
            },
            999,
        );

        let a = store.get("a").unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(
            (a.method.as_str(), a.status, a.started_at),
            ("POST", Some(200), 100)
        );
        assert_eq!(a.response_body.as_deref(), Some("{\"ok\":true}"));
    }

    #[test]
    fn a_row_keeps_its_name_until_its_request_changes_and_a_copy_has_none() {
        let named = |row: &StoredRequest, name: &str| {
            let said = || CallName {
                names: vec![name.to_owned()],
                by_field: false,
            };
            row.name.get_or(said).names[0].clone()
        };
        let mut store = TrafficStore::default();
        store.upsert(request("a", "https://a.test/gql", "POST"), 1);
        assert_eq!(named(store.get("a").unwrap(), "first"), "first");
        // The answer says nothing about the request, and names its address again.
        let mut answer = response("a", 200, headers([("x", "1")]));
        answer.response_body = Some("{}".into());
        answer.url = Some("https://a.test/gql".into());
        store.upsert(answer, 2);
        let row = store.get("a").unwrap();
        assert_eq!(named(row, "second"), "first");
        assert_eq!(named(&row.clone(), "of the copy"), "of the copy");
        assert_eq!(*row, row.clone());
        store.upsert(
            RequestPatch {
                request_id: "a".into(),
                request_post_data: Some("{}".into()),
                ..RequestPatch::default()
            },
            3,
        );
        assert_eq!(named(store.get("a").unwrap(), "third"), "third");
    }

    #[test]
    fn a_row_keeps_its_name_without_its_body_also_while_somebody_reads_it() {
        let mut store = TrafficStore::default();
        let sent = RequestPatch {
            request_post_data: Some("{}".into()),
            ..request("a", "https://a.test/gql", "POST")
        };
        store.upsert(sent, 1);
        let name = CallName {
            names: vec!["Shell".into()],
            by_field: false,
        };
        let reads = store.live_snapshot();
        reads[0].name.get_or(|| name.clone());
        store.empty_bodies(0, false);
        let row = store.get("a").unwrap();
        assert_eq!(row.request_post_data, None);
        assert_eq!(row.name.known(), Some(&name));
        // The answer comes while the row without its body is read.
        let reads_again = store.live_snapshot();
        store.upsert(response("a", 200, headers([("x", "1")])), 2);
        assert_eq!(store.get("a").unwrap().name.known(), Some(&name));
        assert_eq!((reads[0].status, reads_again[0].status), (None, None));
    }

    #[test]
    fn drops_oldest_first_when_entries_exceed_cap() {
        let mut store = TrafficStore::default();
        for i in 0..MAX_ENTRIES + 3 {
            store.upsert(
                request(&format!("r{i}"), "https://a.test/", "GET"),
                i as u64,
            );
        }
        assert_eq!(store.len(), MAX_ENTRIES);
        assert!(store.get("r2").is_none());
        assert!(store.get("r3").is_some());
    }

    /// Puts in a call or a picture, each with an address of its own.
    fn sent(store: &mut TrafficStore, kind: &str, id: usize) {
        let mut row = request(
            &format!("{kind}{id}"),
            &format!("https://a.test/{id}"),
            "GET",
        );
        row.resource_type = Some(kind.into());
        store.upsert(row, id as u64);
    }

    fn stored(store: &TrafficStore, kind: &str) -> usize {
        let rows = store.live_snapshot();
        rows.iter().filter(|row| row.resource_type == kind).count()
    }

    #[test]
    fn a_scan_gets_more_rows_and_gives_them_back_at_its_end() {
        let mut store = TrafficStore::default();
        store.set_scanning(true, 0);
        for id in 0..SCAN_ENTRIES {
            sent(&mut store, if id % 2 == 0 { "Image" } else { "Fetch" }, id);
        }
        assert_eq!(store.len(), SCAN_ENTRIES);
        store.set_scanning(false, SCAN_ENTRIES as u64);
        let left: Vec<u64> = store.live_snapshot().iter().map(|r| r.started_at).collect();
        let newest = (SCAN_ENTRIES - MAX_ENTRIES) as u64..SCAN_ENTRIES as u64;
        assert_eq!(left, newest.rev().collect::<Vec<_>>());
        sent(&mut store, "Fetch", SCAN_ENTRIES);
        assert_eq!(store.len(), MAX_ENTRIES);
    }

    #[test]
    fn the_oldest_files_of_the_pages_go_before_a_call_or_a_page_of_a_scan() {
        // An inline script has the address of its page and no file ending.
        for file in ["Image", "Stylesheet", "Font", "Script"] {
            let mut store = TrafficStore::default();
            store.set_scanning(true, 0);
            sent(&mut store, "Document", 0);
            for id in 1..SCAN_ENTRIES {
                sent(&mut store, if id % 10 == 0 { file } else { "Fetch" }, id);
            }
            let (files, calls) = (stored(&store, file), stored(&store, "Fetch"));
            for id in 0..40 {
                sent(&mut store, "Fetch", SCAN_ENTRIES + id);
            }
            assert_eq!(store.len(), SCAN_ENTRIES);
            assert_eq!(stored(&store, "Document"), 1, "{file}");
            assert_eq!(stored(&store, "Fetch"), calls + 40, "{file}");
            assert_eq!(stored(&store, file), files - 40);
            let there = |id: usize| store.get(&format!("{file}{id}")).is_some();
            assert!(!there(400) && there(410), "{file}");
        }
    }

    #[test]
    fn a_file_that_was_just_asked_for_stays_until_its_answer_and_the_oldest_call_goes() {
        let mut store = TrafficStore::default();
        store.set_scanning(true, 0);
        for id in 0..SCAN_ENTRIES {
            sent(&mut store, "Fetch", id);
        }
        sent(&mut store, "Image", SCAN_ENTRIES);
        assert_eq!(stored(&store, "Image"), 1);
        assert!(store.get("Fetch0").is_none() && store.get("Fetch1").is_some());
        // It is a file of the pages like the others once it is old.
        for id in 1..=MAX_ENTRIES {
            sent(&mut store, "Fetch", SCAN_ENTRIES + id);
        }
        assert_eq!(stored(&store, "Image"), 0);
        assert_eq!(store.len(), SCAN_ENTRIES);
    }

    #[test]
    fn a_socket_has_its_messages_as_what_it_sent_and_got() {
        let mut store = TrafficStore::default();
        store.upsert(request("live", "ws://a.test/live", "GET"), NOW);
        for (direction, text) in [
            (WsDirection::Sent, "join 7"),
            (WsDirection::Received, "hello"),
            (WsDirection::Received, "Ann is here"),
        ] {
            store.append_ws_frame("live", frame(direction, text, NOW));
        }
        let row = store.with_messages(store.get("live").unwrap());
        assert_eq!(row.request_post_data.as_deref(), Some("join 7"));
        assert_eq!(row.response_body.as_deref(), Some("hello\nAnn is here"));
    }

    #[test]
    fn a_socket_in_use_keeps_its_row_through_a_scan_and_its_end() {
        let mut store = TrafficStore::default();
        store.set_scanning(true, NOW);
        // By its kind this row is no call, so it would go before all the others.
        store.upsert(request("live", "wss://a.test/live", "GET"), NOW);
        store.append_ws_frame("live", frame(WsDirection::Received, "tick", NOW));
        let calls = SCAN_ENTRIES + 40;
        for id in 0..calls {
            sent(&mut store, "Fetch", id);
        }
        assert_eq!(store.len(), SCAN_ENTRIES);
        assert!(store.get("live").is_some());
        assert!(store.get("Fetch40").is_none() && store.get("Fetch41").is_some());
        store.set_scanning(false, NOW);
        assert_eq!(store.len(), MAX_ENTRIES);
        assert_eq!(store.ws_frames("live", None).len(), 1);
        let left = calls + 1 - MAX_ENTRIES;
        assert!(store.get(&format!("Fetch{}", left - 1)).is_none());
        assert!(store.get(&format!("Fetch{left}")).is_some());
    }

    fn body(id: &str, text: String) -> RequestPatch {
        RequestPatch {
            request_id: id.into(),
            response_body: Some(text),
            ..RequestPatch::default()
        }
    }

    // The TypeScript cap is `responseBody.length`, so Hangul (3 bytes, 1 unit)
    // reaches it three times later than a byte count would.
    #[test]
    fn body_cap_counts_utf16_units() {
        let mut store = TrafficStore::default();
        store.upsert(body("under", "가".repeat(MAX_BODY_CHARS / 3 + 10)), 1);
        let under = store.get("under").unwrap();
        assert_eq!(
            under.response_body.as_deref().map(utf16_len),
            Some(MAX_BODY_CHARS / 3 + 10)
        );
        assert_eq!(under.response_body_truncated, None);

        store.upsert(body("over", "가".repeat(MAX_BODY_CHARS + 100)), 1);
        let over = store.get("over").unwrap();
        assert_eq!(
            over.response_body.as_deref().map(utf16_len),
            Some(MAX_BODY_CHARS)
        );
        assert_eq!(over.response_body_truncated, Some(true));
    }

    #[test]
    fn cuts_at_char_boundary_when_cap_falls_inside_surrogate_pair() {
        let mut store = TrafficStore::default();
        // 1 + 2n units: the cap lands inside a pair. JavaScript keeps the lone
        // half (length = cap); here the whole pair goes.
        let text = format!("a{}", "😀".repeat(MAX_BODY_CHARS / 2 + 1));
        store.upsert(body("pair", text), 1);
        let pair = store.get("pair").unwrap();
        assert_eq!(
            pair.response_body.as_deref().map(utf16_len),
            Some(MAX_BODY_CHARS - 1)
        );
        assert_eq!(pair.response_body_truncated, Some(true));
    }

    #[test]
    fn total_body_budget_counts_bytes_held() {
        let mut store = TrafficStore::default();
        store.upsert(body("a", "가나다".into()), 1);
        assert_eq!(store.total_body_bytes, 9);
        store.upsert(body("a", "😀".into()), 1);
        assert_eq!(store.total_body_bytes, 4);
        store.upsert(body("b", "한글 ok".into()), 1);
        assert_eq!(store.total_body_bytes, 13);
    }

    #[test]
    fn request_bodies_count_in_the_budget_and_go_last() {
        let mut store = TrafficStore::default();
        let sent = |id: &str, text: String| RequestPatch {
            request_id: id.to_owned(),
            request_post_data: Some(text),
            ..RequestPatch::default()
        };
        store.upsert(sent("a", "가나다".into()), 1);
        store.upsert(body("a", "ok".into()), 1);
        assert_eq!(store.total_body_bytes, 11);
        store.upsert(sent("a", "x".into()), 1);
        assert_eq!(store.total_body_bytes, 3);
        store.upsert(sent("big", "a".repeat(MAX_BODY_CHARS)), 1);
        // Over the budget by request bodies alone: the oldest go, and say so.
        for n in 0..(MAX_TOTAL_BODY_BYTES / MAX_BODY_CHARS) {
            store.upsert(sent(&format!("fill-{n}"), "a".repeat(MAX_BODY_CHARS)), 1);
        }
        assert!(store.total_body_bytes <= MAX_TOTAL_BODY_BYTES);
        let big = store.get("big").unwrap();
        assert_eq!(big.request_post_data, None);
        assert_eq!(big.request_post_data_truncated, Some(true));
        assert_eq!(store.get("a").unwrap().request_post_data, None);
        store.clear();
        assert_eq!(store.total_body_bytes, 0);
    }

    #[test]
    fn one_large_upload_is_cut_and_leaves_the_other_bodies() {
        let mut store = TrafficStore::default();
        for n in 0..4 {
            let id = format!("row-{n}");
            store.upsert(
                RequestPatch {
                    request_id: id.clone(),
                    request_post_data: Some(format!(r#"{{"n":{n}}}"#)),
                    ..RequestPatch::default()
                },
                1,
            );
            store.upsert(body(&id, "a".repeat(MAX_BODY_CHARS)), 1);
        }
        store.upsert(
            RequestPatch {
                request_id: "upload".to_owned(),
                request_post_data: Some("b".repeat(60 * 1024 * 1024)),
                ..RequestPatch::default()
            },
            1,
        );
        let upload = store.get("upload").unwrap();
        assert_eq!(
            upload.request_post_data.as_ref().map(String::len),
            Some(MAX_BODY_CHARS)
        );
        assert_eq!(upload.request_post_data_truncated, Some(true));
        for n in 0..4 {
            let entry = store.get(&format!("row-{n}")).unwrap();
            assert_eq!(
                entry.response_body.as_ref().map(String::len),
                Some(MAX_BODY_CHARS)
            );
            assert_eq!(
                entry.request_post_data.as_deref(),
                Some(format!(r#"{{"n":{n}}}"#).as_str())
            );
        }
    }

    #[test]
    fn memory_pressure_releases_old_response_bodies_and_keeps_the_rest() {
        let mut store = TrafficStore::default();
        let left = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = left.clone();
        store.observe_evictions(Some(Box::new(move |row, leaving| {
            seen.lock().unwrap().push((row.request_id.clone(), leaving));
        })));
        let chunk = 6 * 1024 * 1024;
        // Oldest first: one the user holds, then five plain ones with a request body.
        store.upsert(
            RequestPatch {
                user_held: Some(true),
                ..body("held", "h".repeat(chunk))
            },
            1,
        );
        for n in 0..5 {
            let id = format!("row-{n}");
            store.upsert(
                RequestPatch {
                    url: Some(format!("https://a.test/{n}")),
                    status: Some(200),
                    request_post_data: Some(format!(r#"{{"n":{n}}}"#)),
                    ..body(&id, "a".repeat(chunk))
                },
                1,
            );
        }
        let released = store.release_bodies();
        // 36MB of response bodies: the oldest go until the rest fit the pressure budget,
        // and the one the user holds stays whatever its age.
        assert_eq!(released, 4);
        assert!(store.total_body_bytes <= PRESSURE_BODY_BYTES);
        assert_eq!(store.len(), 6);
        assert_eq!(
            store
                .get("held")
                .unwrap()
                .response_body
                .as_ref()
                .map(String::len),
            Some(chunk)
        );
        for n in 0..5 {
            let row = store.get(&format!("row-{n}")).unwrap();
            // Nothing but the response body goes: the row, its request body and its
            // metadata stay, and the body says why it is gone.
            assert_eq!(row.url, format!("https://a.test/{n}"));
            assert_eq!(row.status, Some(200));
            assert_eq!(
                row.request_post_data.as_deref(),
                Some(format!(r#"{{"n":{n}}}"#).as_str())
            );
            if n < 4 {
                assert_eq!(row.response_body, None);
                assert_eq!(row.response_body_truncated, Some(true));
                assert_eq!(row.response_body_error.as_deref(), Some(RELEASED_BODY));
            } else {
                assert_eq!(row.response_body.as_ref().map(String::len), Some(chunk));
                assert_eq!(row.response_body_error, None);
            }
        }
        // A scan sees each body before it goes.
        let seen: Vec<_> = left.lock().unwrap().clone();
        assert_eq!(
            seen,
            ["row-0", "row-1", "row-2", "row-3"].map(|id| (id.to_owned(), false))
        );
        // Under the budget there is nothing more to release.
        assert_eq!(store.release_bodies(), 0);
        // A body that arrives after the release is shown, not the release note.
        store.upsert(body("row-0", "late".to_owned()), 2);
        let row = store.get("row-0").unwrap();
        assert_eq!(row.response_body.as_deref(), Some("late"));
        assert_eq!(
            (
                row.response_body_error.as_deref(),
                row.response_body_truncated
            ),
            (None, None)
        );
    }

    #[test]
    fn response_bodies_over_the_budget_never_take_a_request_body() {
        let mut store = TrafficStore::default();
        let rounds = MAX_TOTAL_BODY_BYTES / MAX_BODY_CHARS + 2;
        for n in 0..rounds {
            let id = format!("post-{n}");
            store.upsert(
                RequestPatch {
                    request_id: id.clone(),
                    request_post_data: Some(format!(r#"{{"n":{n}}}"#)),
                    ..RequestPatch::default()
                },
                1,
            );
            store.upsert(body(&id, "a".repeat(MAX_BODY_CHARS)), 1);
        }
        assert!(store.total_body_bytes <= MAX_TOTAL_BODY_BYTES);
        assert_eq!(store.get("post-0").unwrap().response_body, None);
        for n in 0..rounds {
            let entry = store.get(&format!("post-{n}")).unwrap();
            assert_eq!(
                entry.request_post_data.as_deref(),
                Some(format!(r#"{{"n":{n}}}"#).as_str())
            );
            assert_eq!(entry.request_post_data_truncated, None);
        }
    }

    #[test]
    fn a_capped_body_gives_back_the_rest_of_its_memory() {
        let mut text = "a".repeat(MAX_BODY_CHARS + 1_000_000);
        assert!(cap_body(&mut text));
        assert_eq!(text.capacity(), MAX_BODY_CHARS);
    }

    #[test]
    fn pictures_media_and_fonts_are_not_kept() {
        for mime in [
            "image/png",
            "video/mp4",
            "audio/mpeg",
            "font/woff2",
            "application/font-woff",
            "application/x-font-ttf",
        ] {
            assert!(skips_body(mime), "{mime}");
        }
        for mime in [
            "text/css",
            "application/json",
            "application/javascript",
            "application/wasm",
            "application/octet-stream",
        ] {
            assert!(!skips_body(mime), "{mime}");
        }
    }

    #[test]
    fn binary_bodies_are_cut_before_base64() {
        let stored = encode_body(
            vec![0u8; MAX_BINARY_BODY_BYTES + 3_000],
            "application/octet-stream",
        );
        assert!(stored.base64 && stored.cut);
        assert_eq!(stored.text.len(), MAX_BINARY_BODY_BYTES / 3 * 4);
        // A whole one that fills the limit is not cut.
        let whole = encode_body(vec![0u8; MAX_BINARY_BODY_BYTES], "application/wasm");
        assert!(whole.base64 && !whole.cut);
    }

    #[test]
    fn applies_host_method_and_since_filters() {
        let mut store = TrafficStore::default();
        store.upsert(request("a", "https://api.a.test/1", "GET"), 100);
        store.upsert(request("b", "https://api.a.test/2", "POST"), 200);
        store.upsert(request("c", "https://cdn.b.test/3", "GET"), 300);
        let ids = |filter: ListFilter| -> Vec<String> {
            store
                .list(&filter)
                .iter()
                .map(|r| r.request_id.clone())
                .collect()
        };

        assert_eq!(
            ids(ListFilter {
                host: Some("a.test".into()),
                ..Default::default()
            }),
            ["b", "a"]
        );
        assert_eq!(
            ids(ListFilter {
                method_or_type: Some("post".into()),
                ..Default::default()
            }),
            ["b"]
        );
        assert_eq!(
            ids(ListFilter {
                since: Some(200),
                ..Default::default()
            }),
            ["c", "b"]
        );
        assert_eq!(
            ids(ListFilter {
                limit: Some(1),
                ..Default::default()
            }),
            ["c"]
        );
    }

    #[test]
    fn before_cursor_does_not_include_boundary_entry_again() {
        let mut store = TrafficStore::default();
        // 같은 밀리초에 세 건: 경계(b)보다 먼저 들어온 a만 다음 페이지에 나와야 한다.
        for id in ["a", "b", "c"] {
            store.upsert(request(id, "https://a.test/", "GET"), 500);
        }
        let page = store.list(&ListFilter {
            before: Some(500),
            before_id: Some("b".into()),
            ..Default::default()
        });
        assert_eq!(
            page.iter()
                .map(|r| r.request_id.as_str())
                .collect::<Vec<_>>(),
            ["a"]
        );
    }

    #[test]
    fn stores_text_bodies_as_is_and_others_as_base64() {
        assert_eq!(
            encoded(b"{\"n\":1}", "application/json"),
            ("{\"n\":1}".into(), false)
        );
        assert_eq!(encoded(&[0x89, 0x50], "image/png"), ("iVA=".into(), true));
        // 텍스트 mime이어도 UTF-8이 아니면 깨뜨리지 않고 base64로 둔다.
        assert_eq!(encoded(&[0xff, 0xfe], "text/plain"), ("//4=".into(), true));
        let headers = Headers::from([("Content-Type".into(), "Text/HTML; charset=utf-8".into())]);
        assert_eq!(mime_of(&headers), "text/html");
    }

    #[test]
    fn headers_serialize_in_capture_order_and_fields_follow_typescript_order() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                started_at: Some(1),
                request_headers: Some(headers([("b", "1"), ("a", "2"), ("b", "3")])),
                ..request("r", "https://a.test/", "GET")
            },
            NOW,
        );
        assert_eq!(
            serde_json::to_string(store.get("r").unwrap()).unwrap(),
            r#"{"url":"https://a.test/","host":"a.test","method":"GET","resourceType":"Other","startedAt":1,"requestId":"r","requestHeaders":{"b":"3","a":"2"}}"#
        );
    }

    #[test]
    fn maps_servo_request_kinds_to_cdp_resource_types() {
        assert_eq!(resource_type_of("None"), "XHR");
        assert_eq!(resource_type_of("Style"), "Stylesheet");
        assert_eq!(resource_type_of("Document"), "Document");
        assert_eq!(resource_type_of("SomethingNew"), "Other");
    }

    #[test]
    fn extracts_host_from_url() {
        assert_eq!(host_of("https://user:pw@a.test:8443/p?q#f"), "a.test:8443");
        assert_eq!(host_of("data:text/plain,hi"), "");
    }

    // ── Ported from src/main/traffic-store.test.ts, one test per `it` ────────

    const NOW: u64 = 1_700_000_000_000;

    fn patch(id: &str, url: &str, host: &str) -> RequestPatch {
        RequestPatch {
            request_id: id.into(),
            url: Some(url.into()),
            host: Some(host.into()),
            ..RequestPatch::default()
        }
    }

    fn typed(
        id: &str,
        url: &str,
        host: &str,
        method: &str,
        resource_type: &str,
        started_at: u64,
    ) -> RequestPatch {
        RequestPatch {
            method: Some(method.into()),
            resource_type: Some(resource_type.into()),
            started_at: Some(started_at),
            ..patch(id, url, host)
        }
    }

    /// The `listRequests` suite's `beforeEach`.
    fn seeded() -> TrafficStore {
        let mut store = TrafficStore::default();
        store.upsert(
            typed("r1", "https://a.com/1", "a.com", "GET", "XHR", 100),
            NOW,
        );
        store.upsert(
            typed("r2", "https://b.com/2", "b.com", "POST", "Fetch", 200),
            NOW,
        );
        store.upsert(
            typed("r3", "https://a.com/3", "a.com", "GET", "Script", 300),
            NOW,
        );
        store
    }

    fn ids(store: &TrafficStore, filter: ListFilter) -> Vec<String> {
        store
            .list(&filter)
            .iter()
            .map(|r| r.request_id.clone())
            .collect()
    }

    fn headers<const N: usize>(pairs: [(&str, &str); N]) -> Headers {
        pairs
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect()
    }

    /// `{ ...base, ...pending }` as the CDP callers build it.
    fn spread(mut base: Headers, pending: Option<Headers>) -> Headers {
        base.extend(pending.unwrap_or_default());
        base
    }

    fn response(id: &str, status: u16, response_headers: Headers) -> RequestPatch {
        RequestPatch {
            request_id: id.into(),
            status: Some(status),
            response_headers: Some(response_headers),
            ..RequestPatch::default()
        }
    }

    fn response_header<'a>(store: &'a TrafficStore, id: &str, name: &str) -> Option<&'a str> {
        store
            .get(id)?
            .response_headers
            .as_ref()?
            .get(name)
            .map(String::as_str)
    }

    fn frame(direction: WsDirection, payload: &str, timestamp: u64) -> WsFrame {
        WsFrame {
            direction,
            opcode: 1,
            payload_data: payload.into(),
            timestamp,
            mask: None,
        }
    }

    fn console(ts: u64, kind: &str, text: &str) -> ConsoleEntry {
        ConsoleEntry {
            ts,
            kind: kind.into(),
            text: text.into(),
            ..ConsoleEntry::default()
        }
    }

    fn extra() -> Headers {
        headers([
            ("Content-Type", "text/html"),
            ("Set-Cookie", "session=abc; HttpOnly\npref=dark; Secure"),
        ])
    }

    fn imp(id: &str) -> StoredRequest {
        StoredRequest {
            request_id: id.into(),
            url: format!("https://x.io/{id}"),
            host: "x.io".into(),
            method: "GET".into(),
            resource_type: "Fetch".into(),
            started_at: 1,
            ..StoredRequest::default()
        }
    }

    #[test]
    fn creates_new_entry_with_defaults() {
        let mut store = TrafficStore::default();
        store.upsert(patch("r1", "https://a.com/x", "a.com"), NOW);
        let r = store.get("r1").unwrap();
        assert_eq!(r.url, "https://a.com/x");
        assert_eq!(r.resource_type, "Other");
        assert_eq!(r.started_at, NOW);
    }

    #[test]
    fn merges_fields_without_replacing_existing_entry() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                method: Some("GET".into()),
                ..patch("r1", "https://a.com", "a.com")
            },
            NOW,
        );
        store.upsert(
            RequestPatch {
                request_id: "r1".into(),
                status: Some(200),
                mime_type: Some("application/json".into()),
                ..RequestPatch::default()
            },
            NOW,
        );
        let r = store.get("r1").unwrap();
        assert_eq!(r.method, "GET"); // preserved
        assert_eq!(r.status, Some(200)); // added
        assert_eq!(r.mime_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn returns_newest_first() {
        assert_eq!(ids(&seeded(), ListFilter::default()), ["r3", "r2", "r1"]);
    }

    #[test]
    fn respects_limit() {
        let filter = ListFilter {
            limit: Some(2),
            ..Default::default()
        };
        assert_eq!(ids(&seeded(), filter), ["r3", "r2"]);
    }

    #[test]
    fn filters_by_host_substring() {
        let filter = ListFilter {
            host: Some("a.com".into()),
            ..Default::default()
        };
        assert_eq!(ids(&seeded(), filter), ["r3", "r1"]);
    }

    #[test]
    fn filters_by_tab_id() {
        let mut store = seeded();
        store.upsert(
            RequestPatch {
                started_at: Some(400),
                tab_id: Some(7),
                ..patch("r4", "https://c.com/4", "c.com")
            },
            NOW,
        );
        let by_tab = |tab_id| ListFilter {
            tab_id: Some(tab_id),
            ..Default::default()
        };
        assert_eq!(ids(&store, by_tab(7)), ["r4"]);
        assert!(store.list(&by_tab(99)).is_empty());
    }

    #[test]
    fn filters_by_method_case_insensitively() {
        let filter = ListFilter {
            method_or_type: Some("post".into()),
            ..Default::default()
        };
        assert_eq!(ids(&seeded(), filter), ["r2"]);
    }

    #[test]
    fn filters_by_resource_type() {
        let filter = ListFilter {
            method_or_type: Some("script".into()),
            ..Default::default()
        };
        assert_eq!(ids(&seeded(), filter), ["r3"]);
    }

    #[test]
    fn xhr_and_fetch_are_one_kind_to_the_filter() {
        for name in ["XHR", "Fetch", "xhr", "fetch"] {
            let filter = ListFilter {
                method_or_type: Some(name.into()),
                ..Default::default()
            };
            assert_eq!(ids(&seeded(), filter), ["r2", "r1"], "{name}");
        }
    }

    #[test]
    fn filters_by_since_time() {
        let filter = ListFilter {
            since: Some(250),
            ..Default::default()
        };
        assert_eq!(ids(&seeded(), filter), ["r3"]);
    }

    // `before`/`before_id` are the pagination cursor pair: entries strictly
    // older than the boundary entry. `before` alone stays inclusive on the
    // boundary ms — HAR entries carry no requestId, so a caller paging by
    // timestamp alone can't name the boundary and would lose same-ms siblings.
    #[test]
    fn before_alone_includes_entries_at_boundary_ms() {
        let filter = ListFilter {
            before: Some(300),
            ..Default::default()
        };
        assert_eq!(ids(&seeded(), filter), ["r3", "r2", "r1"]);
    }

    fn cursor(before: u64, before_id: &str) -> ListFilter {
        ListFilter {
            before: Some(before),
            before_id: Some(before_id.into()),
            ..Default::default()
        }
    }

    #[test]
    fn before_and_before_id_exclude_boundary_so_page_advances() {
        assert_eq!(ids(&seeded(), cursor(300, "r3")), ["r2", "r1"]);
    }

    #[test]
    fn before_and_before_id_keep_same_ms_entries_older_than_boundary() {
        let mut store = seeded();
        store.upsert(
            typed("r4", "https://c.com/4", "c.com", "GET", "XHR", 300),
            NOW,
        );
        // r3 and r4 share ms 300; r4 was inserted later (newer). Boundary=r4
        // keeps the older sibling r3…
        let mut page = ids(&store, cursor(300, "r4"));
        page.sort();
        assert_eq!(page, ["r1", "r2", "r3"]);
        // …and boundary=r3 excludes the newer same-ms sibling r4.
        assert_eq!(ids(&store, cursor(300, "r3")), ["r2", "r1"]);
    }

    #[test]
    fn oldest_entry_as_boundary_gives_empty_list_ending_paging() {
        assert!(ids(&seeded(), cursor(100, "r1")).is_empty());
    }

    #[test]
    fn before_with_since_selects_a_range() {
        let filter = ListFilter {
            since: Some(150),
            before: Some(299),
            ..Default::default()
        };
        assert_eq!(ids(&seeded(), filter), ["r2"]);
    }

    #[test]
    fn before_earlier_than_all_entries_is_empty_list() {
        let filter = ListFilter {
            before: Some(50),
            ..Default::default()
        };
        assert!(ids(&seeded(), filter).is_empty());
    }

    #[test]
    fn evicted_before_id_excludes_only_that_id() {
        // The boundary entry is gone from the store — same-ms siblings can't be
        // ordered against it, so they're kept and the caller dedupes.
        assert_eq!(ids(&seeded(), cursor(300, "gone")), ["r3", "r2", "r1"]);
    }

    #[test]
    fn truncates_and_marks_body_over_cap() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                response_body: Some("a".repeat(MAX_BODY_CHARS + 100)),
                ..patch("big", "https://x/b.js", "x")
            },
            NOW,
        );
        let r = store.get("big").unwrap();
        assert_eq!(
            r.response_body.as_ref().map(String::len),
            Some(8 * 1024 * 1024)
        );
        assert_eq!(r.response_body_truncated, Some(true));
    }

    #[test]
    fn leaves_normal_body_as_is() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                response_body: Some("hello".into()),
                ..patch("ok", "https://x/s.js", "x")
            },
            NOW,
        );
        let r = store.get("ok").unwrap();
        assert_eq!(r.response_body.as_deref(), Some("hello"));
        assert_eq!(r.response_body_truncated, None);
    }

    #[test]
    fn drops_oldest_when_entries_exceed_500() {
        let mut store = TrafficStore::default();
        for i in 0..510 {
            store.upsert(
                RequestPatch {
                    started_at: Some(i),
                    ..patch(&format!("e{i}"), &format!("https://x/{i}"), "x")
                },
                NOW,
            );
        }
        assert!(store.get("e0").is_none()); // evicted
        assert!(store.get("e9").is_none()); // evicted
        assert!(store.get("e10").is_some()); // first survivor
        assert!(store.get("e509").is_some());
        let all = store.list(&ListFilter {
            limit: Some(1000),
            ..Default::default()
        });
        assert_eq!(all.len(), 500);
    }

    #[test]
    fn stores_frames_per_request_and_filters_by_since() {
        let mut store = TrafficStore::default();
        store.upsert(request("ws1", "wss://a.test/socket", "GET"), 1);
        store.append_ws_frame("ws1", frame(WsDirection::Sent, "a", 10));
        store.append_ws_frame("ws1", frame(WsDirection::Received, "b", 20));
        assert_eq!(store.ws_frames("ws1", None).len(), 2);
        let payloads: Vec<&str> = store
            .ws_frames("ws1", Some(15))
            .iter()
            .map(|f| f.payload_data.as_str())
            .collect();
        assert_eq!(payloads, ["b"]);
        assert!(store.ws_frames("missing", None).is_empty());
    }

    #[test]
    fn frames_of_a_socket_not_in_the_store_are_not_kept() {
        let mut store = TrafficStore::default();
        store.append_ws_frame("gone", frame(WsDirection::Received, "x", 1));
        assert!(store.ws_frames("gone", None).is_empty());
        assert!(store.ws_frames.is_empty());
    }

    #[test]
    fn caps_frames_per_request_so_long_lived_sockets_do_not_grow_unbounded() {
        let mut store = TrafficStore::default();
        store.upsert(request("wsCap", "wss://a.test/socket", "GET"), 1);
        for i in 0..2100 {
            store.append_ws_frame("wsCap", frame(WsDirection::Received, &format!("f{i}"), i));
        }
        let frames = store.ws_frames("wsCap", None);
        assert_eq!(frames.len(), 2000); // MAX_WS_FRAMES_PER_REQUEST
        assert_eq!(frames.first().unwrap().payload_data, "f100"); // oldest 100 dropped
        assert_eq!(frames.last().unwrap().payload_data, "f2099");
    }

    #[test]
    fn drops_frames_when_request_is_evicted_from_ring_buffer() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                resource_type: Some("WebSocket".into()),
                started_at: Some(0),
                ..patch("wsEvict", "wss://x", "x")
            },
            NOW,
        );
        store.append_ws_frame("wsEvict", frame(WsDirection::Sent, "p", 1));
        assert_eq!(store.ws_frames("wsEvict", None).len(), 1);
        // Push the WS request out of the 500-entry window.
        for i in 0..500 {
            store.upsert(
                RequestPatch {
                    started_at: Some(i + 1),
                    ..patch(&format!("pad{i}"), &format!("https://x/{i}"), "x")
                },
                NOW,
            );
        }
        assert!(store.get("wsEvict").is_none()); // evicted
        assert!(store.ws_frames("wsEvict", None).is_empty()); // frames freed, no leak
    }

    #[test]
    fn an_open_socket_keeps_its_row_and_its_frames_in_a_full_ring() {
        let mut store = TrafficStore::default();
        let ids: Vec<String> = (0..LIVE_SOCKETS + 2).map(|n| format!("ws{n}")).collect();
        for id in &ids {
            store.upsert(request(id, "wss://a.test/live", "GET"), NOW);
        }
        // The first is quiet for long. The others got a frame just now, one after another.
        store.append_ws_frame("ws0", frame(WsDirection::Received, "old", NOW));
        let later = NOW + LIVE_SOCKET_MS + 1;
        for (n, id) in ids.iter().enumerate().skip(1) {
            let at = later + n as u64;
            store.append_ws_frame(id, frame(WsDirection::Received, "tick", at));
        }
        for n in 0..2 * MAX_ENTRIES {
            store.upsert(request(&format!("pad{n}"), "https://b.test/", "GET"), later);
        }
        let kept: Vec<&String> = ids.iter().filter(|id| store.get(id).is_some()).collect();
        assert_eq!(kept, ids[2..].iter().collect::<Vec<_>>());
        assert_eq!(store.len(), MAX_ENTRIES);
        // Its next frame is not lost.
        store.append_ws_frame("ws2", frame(WsDirection::Received, "next", later + 99));
        assert_eq!(store.ws_frames("ws2", None).len(), 2);
    }

    #[test]
    fn a_binary_request_body_is_kept_byte_for_byte() {
        let form = b"--b\r\nname=\"photo\"\r\n\r\n\x89PNG\0\xff\r\n--b--";
        let mut store = TrafficStore::default();
        let send = |store: &mut TrafficStore, body: &[u8]| {
            let sent = encode_request_body(body.to_vec());
            let patch = RequestPatch {
                request_post_data: Some(sent.text),
                request_post_data_base64: sent.base64.then_some(true),
                ..request("r", "https://a.test/", "POST")
            };
            store.upsert(patch, NOW);
        };
        send(&mut store, form);
        let row = store.get("r").unwrap();
        assert_eq!(row.request_bytes().as_deref(), Some(&form[..]));
        // It is there once, as base64, which is a third more than the bytes.
        assert_eq!(store.total_body_bytes, form.len().div_ceil(3) * 4);
        // To read it, what is text in it shows.
        let text = row.request_text().unwrap();
        assert!(text.contains("name=\"photo\"") && text.contains('\u{fffd}'));
        let shown = serde_json::to_value(row).unwrap();
        assert_eq!(shown["requestPostDataBase64"], true);
        // Without room for it, its mark goes with it: what comes in its place is text.
        store.empty_bodies(0, false);
        let row = store.get("r").unwrap();
        assert_eq!(
            (&row.request_post_data, row.request_post_data_base64),
            (&None, None)
        );
        assert!(row.check_body_is_whole().is_err());
        // A text body in its place is text again, also one with a NUL.
        send(&mut store, b"a=\0b");
        let row = store.get("r").unwrap();
        assert_eq!(row.request_post_data.as_deref(), Some("a=\0b"));
        assert_eq!(row.request_post_data_base64, None);
        assert_eq!(row.request_bytes().as_deref(), Some(&b"a=\0b"[..]));
        assert!(row.check_body_is_whole().is_ok());
    }

    #[test]
    fn a_cut_copy_of_a_binary_body_still_reads() {
        let whole = BASE64.encode(b"user=kim&\xff\xfe");
        assert_eq!(body_text(&whole, true), "user=kim&\u{fffd}\u{fffd}");
        assert_eq!(body_text(&whole[..10], true), "user=k");
        assert_eq!(body_text(&whole, false), whole);
        assert!(body_bytes("no base64!", true).is_err());
    }

    #[test]
    fn a_request_a_rule_let_go_keeps_its_row_under_the_engines_id() {
        let mut store = TrafficStore::default();
        let url = "https://a.test/api";
        for id in ["servo-1", "servo-2", "servo-3"] {
            let patch = RequestPatch {
                tab_id: Some(7),
                let_go: (id != "servo-1").then_some(LetGo::OnItsWay(NOW)),
                ..request(id, url, "POST")
            };
            store.upsert(patch, NOW);
        }
        let sent = ("POST", url, Some(7));
        // Another request of the same tab, the same one of another tab, one the app
        // answered itself, and a later hop of one that has a row.
        store.find_let_go("40", ("GET", url, Some(7)), NOW);
        store.find_let_go("41", ("POST", url, Some(8)), NOW);
        store.find_let_go("servo-9", sent, NOW);
        store.upsert(request("hop", "https://a.test/login", "POST"), NOW);
        store.find_let_go("hop", sent, NOW);
        for id in ["40", "41", "servo-9", "hop"] {
            assert_eq!(store.row_of(id), id);
        }
        // servo-1 still waits: it is not the one that went out.
        for id in ["42", "43", "44"] {
            store.find_let_go(id, sent, NOW);
        }
        let rows = ["42", "43", "44"].map(|id| store.row_of(id));
        assert_eq!(rows, ["servo-2", "servo-3", "44"]);
        let kept_back = |id: &str| store.get(id).unwrap().kept_back();
        assert!(kept_back("servo-1") && !kept_back("servo-2"));
        // Only what the fence answered reads as held, and what waits has no status yet.
        let read = |id: &str, status| {
            let row = store.get(id).unwrap().clone();
            StoredRequest { status, ..row }.site_status()
        };
        assert_eq!(read("servo-1", Some(204)), Some(HELD));
        assert_eq!(read("servo-1", None), None);
        // A rule of the user gave this one.
        assert_eq!(read("servo-1", Some(200)), Some(200));
        assert_eq!(read("servo-2", Some(204)), Some(204));
        // Nothing is on its way any more, so no request looks for a row.
        assert!(store.on_their_way.is_empty());
        // One that got no answer does not take the next one to its address, long after it.
        let lost = RequestPatch {
            tab_id: Some(7),
            let_go: Some(LetGo::OnItsWay(NOW)),
            ..request("servo-4", url, "POST")
        };
        store.upsert(lost, NOW);
        assert_eq!(store.on_their_way, ["servo-4"]);
        store.find_let_go("late", sent, NOW + LET_GO_MS + 1);
        assert_eq!(store.row_of("late"), "late");
        assert!(store.on_their_way.is_empty());
        for n in 0..MAX_ENTRIES {
            store.upsert(request(&format!("pad{n}"), "https://b.test/", "GET"), NOW);
        }
        assert!(store.rows_of_let_go.is_empty());
    }

    #[test]
    fn a_body_that_only_left_its_type_is_not_whole() {
        let row = |id: &str, method: &str, kind: &str, status| StoredRequest {
            request_id: id.into(),
            method: method.into(),
            status,
            request_headers: Some(headers([(kind, "application/json")])),
            ..StoredRequest::default()
        };
        // A rule answered the first. The others never had a body, or say so themselves.
        for (row, whole) in [
            (row("servo-1", "POST", "Content-Type", Some(200)), false),
            (row("servo-1", "GET", "Content-Type", Some(200)), true),
            (row("servo-1", "POST", "Accept", Some(200)), true),
            (row("servo-1", "DELETE", "Content-Type", Some(204)), true),
            (row("9", "DELETE", "Content-Type", Some(200)), true),
        ] {
            assert_eq!(row.check_body_is_whole().is_ok(), whole, "{row:?}");
        }
        // One that was let go has its body when the engine reports it.
        let mut row = row("servo-1", "POST", "Content-Type", None);
        for (let_go, whole) in [(LetGo::OnItsWay(1), false), (LetGo::Sent, true)] {
            row.let_go = let_go;
            assert_eq!(row.check_body_is_whole().is_ok(), whole, "{let_go:?}");
        }
    }

    #[test]
    fn a_body_shorter_than_its_length_is_only_its_start() {
        let row = |body: Option<&str>, base64: bool, length: Option<&str>| StoredRequest {
            request_id: "7".into(),
            method: "POST".into(),
            request_post_data: body.map(str::to_owned),
            request_post_data_base64: base64.then_some(true),
            request_headers: length.map(|length| headers([("Content-Length", length)])),
            ..StoredRequest::default()
        };
        let bytes = BASE64.encode(b"\x89P\xff");
        for (row, by_length) in [
            (row(Some("a=1"), false, Some("3")), Ordering::Equal),
            (row(Some("a=1"), false, Some("9")), Ordering::Less),
            (row(Some("a=1"), false, Some("2")), Ordering::Greater),
            (row(None, false, Some("9")), Ordering::Less),
            (row(None, false, Some("0")), Ordering::Equal),
            // Three bytes a letter, and base64 for what is no text: the bytes count.
            (row(Some("한글"), false, Some("6")), Ordering::Equal),
            (row(Some(&bytes), true, Some("3")), Ordering::Equal),
            (row(Some(&bytes), true, Some("4")), Ordering::Less),
            // Nothing says how long it was.
            (row(Some("a=1"), false, None), Ordering::Equal),
            (row(None, false, None), Ordering::Equal),
        ] {
            assert_eq!(row.body_by_its_length(), by_length, "{row:?}");
            let whole = row.check_body_is_whole();
            assert_eq!(whole.is_err(), by_length.is_lt(), "{row:?}");
        }
        let why = |body| {
            row(body, false, Some("9"))
                .check_body_is_whole()
                .unwrap_err()
        };
        assert!(
            why(Some("a=1"))
                .starts_with("the capture has only the start of the body of request 7, ")
        );
        assert!(why(None).starts_with("the capture has nothing of the body of request 7, "));
        // An older export wrote three bytes for one that is no text.
        let lost = row(Some("\u{fffd}PNG"), false, Some("4"));
        let why = lost.check_body_is_whole().unwrap_err();
        assert!(why.starts_with("the capture has lost bytes of the body of request 7, "));
        assert_eq!(lost.whole_request_text(), None);
        let whole = row(Some("\u{fffd}PNG"), false, Some("6"));
        assert_eq!(whole.whole_request_text().as_deref(), Some("\u{fffd}PNG"));
        // A rule let it go with other headers, and the engine reported what went out.
        let changed = StoredRequest {
            request_id: "servo-1".into(),
            let_go: LetGo::Sent,
            ..row(Some("b=22"), false, Some("4"))
        };
        assert_eq!(changed.check_body_is_whole(), Ok(()));
    }

    #[test]
    fn clearing_traffic_also_clears_all_frames() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                resource_type: Some("WebSocket".into()),
                ..patch("wsClear", "wss://x", "x")
            },
            NOW,
        );
        store.append_ws_frame("wsClear", frame(WsDirection::Sent, "p", 1));
        store.clear();
        assert!(store.ws_frames("wsClear", None).is_empty());
    }

    /// A store with these sockets, each with an entry of its own.
    fn sockets(ids: &[&str]) -> TrafficStore {
        let mut store = TrafficStore::default();
        for id in ids {
            store.upsert(request(id, "wss://a.test/socket", "GET"), 1);
        }
        store
    }

    /// Append a frame of `bytes` bytes that starts with its number.
    fn append_sized(store: &mut TrafficStore, id: &str, n: u64, bytes: usize) {
        let mut payload = n.to_string();
        payload.push_str(&"-".repeat(bytes - payload.len()));
        store.append_ws_frame(id, frame(WsDirection::Received, &payload, n));
    }

    /// The number and the size of each frame a socket has.
    fn sizes(store: &TrafficStore, id: &str) -> Vec<(u64, usize)> {
        let frames = store.ws_frames(id, None).into_iter();
        frames
            .map(|f| (f.timestamp, f.payload_data.len()))
            .collect()
    }

    /// The bytes of all frame payloads, as the store counts them.
    fn frame_bytes(store: &TrafficStore) -> usize {
        store.ws_frames.values().map(|socket| socket.bytes).sum()
    }

    const MB: usize = 1024 * 1024;

    #[test]
    fn frames_over_the_byte_budget_drop_the_oldest_of_the_largest_socket() {
        let mut store = sockets(&["small", "large"]);
        for n in 0..3 {
            append_sized(&mut store, "small", n, MB);
        }
        for n in 0..40 {
            append_sized(&mut store, "large", n, MB);
        }
        // The small socket is older and keeps every frame.
        assert_eq!(sizes(&store, "small"), [(0, MB), (1, MB), (2, MB)]);
        let kept: Vec<_> = (10..40).map(|n| (n, MB)).collect();
        assert_eq!(sizes(&store, "large"), kept);
        // The budget and the frame that just came.
        assert_eq!(frame_bytes(&store), MAX_TOTAL_WS_FRAME_BYTES + MB);
        // A frame of the small socket makes the large one give way too.
        append_sized(&mut store, "small", 3, MB);
        assert_eq!(sizes(&store, "small").len(), 4);
        assert_eq!(sizes(&store, "large"), kept[1..]);
        // Each socket knows how many of its own went.
        let dropped = ["small", "large", "none"].map(|id| store.ws_frames_dropped(id));
        assert_eq!(dropped, [0, 11, 0]);
    }

    #[test]
    fn one_huge_frame_is_kept_whole() {
        let huge = MAX_TOTAL_WS_FRAME_BYTES + 1;
        let mut store = sockets(&["chat", "files"]);
        append_sized(&mut store, "chat", 0, MB);
        append_sized(&mut store, "files", 1, huge);
        assert_eq!(sizes(&store, "files"), [(1, huge)]);
        // The other socket keeps its frames, and with its next one the huge frame goes.
        assert_eq!(sizes(&store, "chat"), [(0, MB)]);
        append_sized(&mut store, "chat", 2, 10);
        assert!(sizes(&store, "files").is_empty());
        assert_eq!(sizes(&store, "chat"), [(0, MB), (2, 10)]);
    }

    #[test]
    fn a_huge_frame_does_not_make_its_socket_the_largest() {
        let mut store = sockets(&["chat", "files"]);
        for n in 0..33 {
            append_sized(&mut store, "files", n, MB);
        }
        append_sized(&mut store, "chat", 0, 10);
        append_sized(&mut store, "chat", 1, 40 * MB);
        assert_eq!(sizes(&store, "chat"), [(0, 10), (1, 40 * MB)]);
        assert_eq!(sizes(&store, "files").len(), 31);
    }

    #[test]
    fn frame_bytes_are_zero_after_clear() {
        let mut store = sockets(&["a", "b"]);
        append_sized(&mut store, "a", 0, MB);
        append_sized(&mut store, "b", 1, MB);
        assert_eq!(frame_bytes(&store), 2 * MB);
        store.clear();
        assert_eq!(frame_bytes(&store), 0);
    }

    #[test]
    fn memory_pressure_frees_frames_but_not_of_held_requests() {
        let mut store = sockets(&["held", "plain"]);
        store.upsert(
            RequestPatch {
                request_id: "held".into(),
                user_held: Some(true),
                ..RequestPatch::default()
            },
            1,
        );
        for n in 0..3 {
            append_sized(&mut store, "held", n, MB);
        }
        for n in 0..10 {
            append_sized(&mut store, "plain", n, MB / 2);
        }
        // Frames are no bodies: the answer counts only those.
        assert_eq!(store.release_bodies(), 0);
        assert_eq!(sizes(&store, "held"), [(0, MB), (1, MB), (2, MB)]);
        let kept: Vec<_> = (2..10).map(|n| (n, MB / 2)).collect();
        assert_eq!(sizes(&store, "plain"), kept);
        // The rows themselves stay.
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn a_socket_does_not_pay_for_the_frames_of_a_held_one() {
        let mut store = sockets(&["held", "plain"]);
        let mut hold = request("held", "wss://a.test/socket", "GET");
        hold.user_held = Some(true);
        store.upsert(hold, 1);
        for n in 0..5 {
            append_sized(&mut store, "held", n, MB);
        }
        append_sized(&mut store, "plain", 0, MB);
        store.release_bodies();
        // The held frames alone are over the limit, the other socket is far below it.
        assert_eq!(sizes(&store, "held").len(), 5);
        assert_eq!(sizes(&store, "plain"), [(0, MB)]);
    }

    #[test]
    fn frame_bytes_match_the_frames_after_random_changes() {
        let mut store = TrafficStore::default();
        // A fixed sequence (xorshift), so a failure comes again.
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let (mut pads, mut most) = (0, 0);
        for step in 0..4000 {
            // Some more than the sockets a full ring spares.
            let id = format!("ws-{}", next(12));
            match next(400) {
                0 => store.clear(),
                1..=3 => {
                    store.release_bodies();
                    let held = |id: &String| store.get(id).is_some_and(|row| row.user_held);
                    let free: usize = store
                        .ws_frames
                        .iter()
                        .filter(|(id, _)| !held(id))
                        .map(|(_, socket)| socket.bytes)
                        .sum();
                    assert!(free <= PRESSURE_WS_FRAME_BYTES, "step {step}");
                }
                // Other rows push the sockets out of the ring.
                4..=23 => {
                    for _ in 0..60 {
                        pads += 1;
                        store.upsert(request(&format!("pad-{pads}"), "https://a.test/", "GET"), 1);
                    }
                }
                24..=83 => {
                    let mut patch = request(&id, "wss://a.test/socket", "GET");
                    patch.user_held = (next(16) == 0).then_some(true);
                    store.upsert(patch, 1);
                }
                _ => {
                    let bytes = 20 + next(900_000) as usize;
                    append_sized(&mut store, &id, step, bytes);
                }
            }
            for (id, socket) in &store.ws_frames {
                let sizes = socket.frames.iter().map(|frame| frame.payload_data.len());
                assert_eq!(socket.bytes, sizes.sum::<usize>(), "{id} at step {step}");
            }
            // The budget and one frame.
            assert!(frame_bytes(&store) <= MAX_TOTAL_WS_FRAME_BYTES + 900_020);
            most = most.max(frame_bytes(&store));
        }
        // The run did reach the budget.
        assert!(most > MAX_TOTAL_WS_FRAME_BYTES, "{most}");
    }

    #[test]
    fn a_long_console_line_is_cut_on_a_character_border() {
        let mut store = TrafficStore::default();
        // A Korean syllable has three bytes, so the limit falls inside one.
        let whole = "\u{d55c}".repeat(MAX_CONSOLE_TEXT_BYTES);
        store.append_console(console(1, "log", &whole));
        let fits = "a".repeat(MAX_CONSOLE_TEXT_BYTES);
        store.append_console(console(2, "log", &fits));
        let lines = store.console_since(None);
        let text = &lines[0].text;
        let kept = "\u{d55c}".repeat(MAX_CONSOLE_TEXT_BYTES / 3);
        assert_eq!(
            text.strip_prefix(&kept),
            Some(format!("… [cut, the whole line had {} bytes]", whole.len()).as_str())
        );
        // The rest of its memory is given back.
        assert!(text.capacity() < MAX_CONSOLE_TEXT_BYTES + 100);
        assert_eq!(lines[1].text, fits);
    }

    #[test]
    fn a_cut_console_line_hides_the_secrets_the_whole_line_hid() {
        // Each secret is one the masking finds only in a text it can read as a whole.
        let filler = "x".repeat(MAX_CONSOLE_TEXT_BYTES);
        let form = "x%20".repeat(MAX_CONSOLE_TEXT_BYTES / 4);
        for line in [
            format!(r#"{{"a":[{{"name":"password","value":"hunter2"}}],"b":"{filler}"}}"#),
            format!(")]}}'\n{{\"session\":{{\"id\":\"hunter2\"}},\"b\":\"{filler}\"}}"),
            format!(r#"cb({{"session":{{"id":"hunter2"}},"b":"{filler}"}});"#),
            format!(r#"{{"session":{{"id":"hunter2"}},"b":["\\\"]",{{"c":"{filler}"}}]}}"#),
            format!("{{\"session\":{{\"id\":\"hunter2\"}}}}\n{{\"b\":\"{filler}\"}}"),
            format!("user=kim&password=hunter2&note={form}"),
        ] {
            let start = &line[..60];
            let whole = mask_body_secrets(&line);
            assert!(!whole.contains("hunter2"), "the whole line: {start}");
            let mut store = TrafficStore::default();
            store.append_console(console(1, "log", &line));
            let mut entry = store.console_since(None)[0].clone();
            assert!(entry.text.contains("hunter2"));
            entry.mask_cut_text();
            assert!(!entry.text.contains("hunter2"), "{start}");
            assert!(entry.text.contains("****"), "{start}");
            let note = format!("{CONSOLE_CUT}{} bytes]", line.len());
            assert!(entry.text.ends_with(&note), "{start}");
        }
        // A text with other brackets keeps all of what the cut left.
        for line in [
            format!("[vite] a, b{filler}"),
            format!("[42] a, \"{filler}"),
            format!("a[0]=x&b={filler}"),
        ] {
            let mut store = TrafficStore::default();
            store.append_console(console(1, "log", &line));
            let mut entry = store.console_since(None)[0].clone();
            entry.mask_cut_text();
            assert_eq!(entry, *store.console_since(None)[0]);
        }
    }

    #[test]
    fn stores_console_logs_and_filters_by_since() {
        let mut store = TrafficStore::default();
        store.append_console(console(10, "log", "one"));
        store.append_console(console(20, "warn", "two"));
        let texts = |since| -> Vec<String> {
            store
                .console_since(since)
                .iter()
                .map(|e| e.text.clone())
                .collect()
        };
        assert_eq!(texts(None), ["one", "two"]);
        assert_eq!(texts(Some(15)), ["two"]);
    }

    #[test]
    fn console_lines_and_exceptions_added_during_a_hold_are_marked() {
        let mut store = TrafficStore::default();
        store.append_console(console(10, "log", "before"));
        store.set_console_held(true);
        store.append_console(console(20, "log", "during"));
        store.append_exception(RuntimeException::default());
        store.set_console_held(false);
        store.append_console(console(30, "log", "after"));
        let held: Vec<bool> = store
            .console_since(None)
            .iter()
            .map(|entry| entry.user_held)
            .collect();
        assert_eq!(held, [false, true, false]);
        assert!(store.exceptions()[0].user_held);
    }

    #[test]
    fn console_ring_buffer_is_capped_at_1000() {
        let mut store = TrafficStore::default();
        for i in 0..1050 {
            store.append_console(console(i, "log", &format!("m{i}")));
        }
        let all = store.console_since(None);
        assert_eq!(all.len(), 1000);
        assert_eq!(all.first().unwrap().text, "m50"); // oldest 50 dropped
    }

    #[test]
    fn stores_exceptions_capped_at_200() {
        let mut store = TrafficStore::default();
        for i in 0..250 {
            store.append_exception(RuntimeException {
                ts: i,
                text: format!("boom{i}"),
                ..RuntimeException::default()
            });
        }
        let all = store.exceptions();
        assert_eq!(all.len(), 200);
        assert_eq!(all.last().unwrap().text, "boom249");
    }

    // CDP Network.responseReceived.response.headers omits Set-Cookie; the raw
    // header block arrives in responseReceivedExtraInfo in either order.

    #[test]
    fn merges_extra_info_arriving_before_response_received() {
        let mut store = TrafficStore::default();
        store.upsert(patch("r1", "https://a.com/", "a.com"), NOW);
        store.merge_extra_response_headers("r1", extra(), 200);
        // responseReceived lands: caller merges pending extra headers over the
        // event's own header map (same shape as chrome-cdp.ts / external-cdp.ts).
        let pending = store.take_pending_extra_response_headers("r1", 200);
        let event = headers([("Content-Type", "text/html"), ("Server", "x")]);
        store.upsert(response("r1", 200, spread(event, pending)), NOW);
        assert_eq!(
            response_header(&store, "r1", "Set-Cookie"),
            Some("session=abc; HttpOnly\npref=dark; Secure")
        );
        assert_eq!(response_header(&store, "r1", "Server"), Some("x"));
    }

    #[test]
    fn merges_extra_info_arriving_after_response_received() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                status: Some(200),
                response_headers: Some(headers([("Content-Type", "text/html")])),
                ..patch("r2", "https://a.com/", "a.com")
            },
            NOW,
        );
        store.merge_extra_response_headers("r2", extra(), 200);
        assert_eq!(
            response_header(&store, "r2", "Set-Cookie"),
            Some("session=abc; HttpOnly\npref=dark; Secure")
        );
        assert_eq!(
            response_header(&store, "r2", "Content-Type"),
            Some("text/html")
        );
        assert_eq!(store.take_pending_extra_response_headers("r2", 200), None);
    }

    #[test]
    fn returns_none_for_request_without_buffered_extra_info() {
        let mut store = TrafficStore::default();
        assert_eq!(store.take_pending_extra_response_headers("nope", 200), None);
    }

    #[test]
    fn raw_extra_info_block_wins_over_event_header_map() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                status: Some(200),
                response_headers: Some(headers([("X-Shared", "event-value")])),
                ..patch("r2b", "https://a.com/", "a.com")
            },
            NOW,
        );
        store.merge_extra_response_headers("r2b", headers([("X-Shared", "raw-value")]), 200);
        assert_eq!(
            response_header(&store, "r2b", "X-Shared"),
            Some("raw-value")
        );
    }

    #[test]
    fn discards_redirect_hop_extra_info_instead_of_leaking_into_final_response() {
        // Redirect hops share the requestId: /login 302 (Set-Cookie: hop=REDIRECT)
        // followed by /home 200 (Set-Cookie: hop=FINAL). The 302's raw block must
        // never land on the 200's stored headers.
        let mut store = TrafficStore::default();
        store.upsert(patch("r3", "https://a.com/login", "a.com"), NOW);
        store.merge_extra_response_headers("r3", headers([("Set-Cookie", "hop=REDIRECT")]), 302);
        // requestWillBeSent for the next hop carries redirectResponse → discard.
        store.discard_pending_extra_response_headers("r3");
        let pending = store.take_pending_extra_response_headers("r3", 200);
        let event = headers([("Content-Type", "text/html")]);
        store.upsert(response("r3", 200, spread(event, pending)), NOW);
        // The final hop's own ExtraInfo arrives after and wins.
        store.merge_extra_response_headers("r3", headers([("Set-Cookie", "hop=FINAL")]), 200);
        assert_eq!(
            response_header(&store, "r3", "Set-Cookie"),
            Some("hop=FINAL")
        );
    }

    #[test]
    fn discards_buffered_redirect_block_with_mismatched_status() {
        // A 302's ExtraInfo buffered after the redirect requestWillBeSent (or
        // without one being observed) is still rejected by the status check.
        let mut store = TrafficStore::default();
        store.upsert(patch("r4", "https://a.com/login", "a.com"), NOW);
        store.merge_extra_response_headers("r4", headers([("Set-Cookie", "hop=REDIRECT")]), 302);
        assert_eq!(store.take_pending_extra_response_headers("r4", 200), None);
        // Consumed — a later take must not resurrect it.
        assert_eq!(store.take_pending_extra_response_headers("r4", 302), None);
    }

    #[test]
    fn discards_redirect_hop_extra_info_arriving_after_final_response() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                status: Some(200),
                response_headers: Some(headers([("Set-Cookie", "hop=FINAL")])),
                ..patch("r5", "https://a.com/home", "a.com")
            },
            NOW,
        );
        store.merge_extra_response_headers("r5", headers([("Set-Cookie", "hop=REDIRECT")]), 302);
        assert_eq!(
            response_header(&store, "r5", "Set-Cookie"),
            Some("hop=FINAL")
        );
    }

    #[test]
    fn keeps_final_response_headers_on_auth_retry_with_same_request_id() {
        // HTTP auth challenges reuse the requestId without redirectResponse:
        // 401 → 200. The 200's ExtraInfo can land while the stored status is
        // still 401 — it must not be dropped as a stale redirect hop.
        let mut store = TrafficStore::default();
        store.upsert(patch("r6", "https://a.com/", "a.com"), NOW);
        store.merge_extra_response_headers("r6", headers([("Set-Cookie", "challenge=1")]), 401);
        let pending = store.take_pending_extra_response_headers("r6", 401);
        let challenge = headers([("WWW-Authenticate", "Basic")]);
        store.upsert(response("r6", 401, spread(challenge, pending)), NOW);
        store.merge_extra_response_headers("r6", headers([("Set-Cookie", "hop=FINAL")]), 200);
        let pending = store.take_pending_extra_response_headers("r6", 200);
        let event = headers([("Content-Type", "text/html")]);
        store.upsert(response("r6", 200, spread(event, pending)), NOW);
        assert_eq!(
            response_header(&store, "r6", "Set-Cookie"),
            Some("hop=FINAL")
        );
    }

    #[test]
    fn imported_entries_can_be_found_with_get() {
        let mut store = TrafficStore::default();
        store.import_requests(vec![imp("har:a:0")]);
        assert_eq!(
            store.get("har:a:0").map(|r| r.url.as_str()),
            Some("https://x.io/har:a:0")
        );
    }

    #[test]
    fn list_defaults_to_live_capture_and_source_selects_imported_or_all() {
        let mut store = TrafficStore::default();
        store.upsert(
            typed("live-1", "https://x.io/live", "x.io", "GET", "Fetch", 5),
            NOW,
        );
        store.import_requests(vec![imp("har:a:0")]);
        let from = |source| ListFilter {
            source,
            ..Default::default()
        };
        assert!(!ids(&store, ListFilter::default()).contains(&"har:a:0".to_owned()));
        assert_eq!(ids(&store, from(Source::Import)), ["har:a:0"]);
        let mut all = ids(&store, from(Source::All));
        all.sort();
        assert_eq!(all, ["har:a:0", "live-1"]);
    }

    #[test]
    fn imported_entries_over_5000_drop_oldest_first() {
        let mut store = TrafficStore::default();
        store.import_requests((0..5_001).map(|i| imp(&format!("har:b:{i}"))).collect());
        assert!(store.get("har:b:0").is_none());
        assert!(store.get("har:b:5000").is_some());
    }

    #[test]
    fn an_import_over_the_budget_keeps_every_row_and_marks_the_cut_bodies() {
        let mut store = TrafficStore::default();
        let row = |id: &str| StoredRequest {
            request_post_data: Some("a=1".into()),
            response_body: Some("x".repeat(MAX_BODY_CHARS)),
            ..imp(id)
        };
        let left_out = store.import_requests((0..18).map(|n| row(&format!("har:a:{n}"))).collect());
        assert_eq!((store.import_count(), left_out), (18, 3));
        // What each row has: (request body, its mark, response body, its mark).
        let kept = |store: &TrafficStore, id: &str| {
            let row = store.get(id).unwrap();
            (
                row.request_post_data.is_some(),
                row.request_post_data_truncated,
                row.response_body.is_some(),
                row.response_body_truncated,
            )
        };
        let whole = (true, None, true, None);
        let cut = (true, None, false, Some(true));
        // The request bodies take a few bytes, so one response less than 16 fits.
        for n in 0..18 {
            let expected = if n < 15 { whole } else { cut };
            assert_eq!(kept(&store, &format!("har:a:{n}")), expected, "row {n}");
        }
        // The next import has its bodies, and an old one makes room for it.
        assert_eq!(store.import_requests(vec![row("har:b:0")]), 1);
        assert_eq!(kept(&store, "har:b:0"), whole);
        assert_eq!(kept(&store, "har:a:0"), cut);
        assert_eq!(kept(&store, "har:a:1"), whole);
        // So has one that puts new rows in the place of old ones.
        assert_eq!(store.import_requests(vec![row("har:a:0")]), 1);
        assert_eq!(kept(&store, "har:a:0"), whole);
        assert_eq!(kept(&store, "har:a:1"), cut);
        assert_eq!(kept(&store, "har:b:0"), whole);
        let held: usize = store
            .imported
            .values()
            .flat_map(|row| [&row.request_post_data, &row.response_body])
            .flatten()
            .map(String::len)
            .sum();
        assert!(held <= MAX_IMPORTED_BODY_BYTES, "{held}");
    }

    #[test]
    fn an_imported_request_body_over_the_budget_is_marked_too() {
        let mut store = TrafficStore::default();
        store.import_requests(vec![
            StoredRequest {
                request_post_data: Some("x".repeat(MAX_IMPORTED_BODY_BYTES + 1)),
                response_body: Some("{}".into()),
                ..imp("har:a:0")
            },
            imp("har:a:1"),
        ]);
        let row = store.get("har:a:0").unwrap();
        assert_eq!(row.request_post_data, None);
        assert_eq!(row.request_post_data_truncated, Some(true));
        assert_eq!(row.response_body.as_deref(), Some("{}"));
        // A row that never had a body is not marked.
        let row = store.get("har:a:1").unwrap();
        assert_eq!(row.request_post_data_truncated, None);
        assert_eq!(row.response_body_truncated, None);
    }

    #[test]
    fn clear_imports_removes_only_imported_entries() {
        let mut store = TrafficStore::default();
        store.upsert(typed("live-2", "u", "x.io", "GET", "Fetch", 1), NOW);
        store.import_requests(vec![imp("har:c:0")]);
        store.clear_imports();
        assert!(store.get("har:c:0").is_none());
        assert!(store.get("live-2").is_some());
    }
}
