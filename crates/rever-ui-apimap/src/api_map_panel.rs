//! The API map: the captured XHR/Fetch endpoints of one site, drawn as a tree or as a flow.
//!
//! The endpoints come from the capture store through `rever_analysis`; where everything
//! sits is worked out by [`crate::tree_layout`] and [`crate::flow_layout`]. Clicking an
//! endpoint emits [`ApiMapEvent::OpenRequest`], and switching the view emits
//! [`ApiMapEvent::ViewChanged`] so the host can remember it.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gpui::{
    AnyElement, AnyView, App, Background, BorderStyle, Bounds, BoxShadow, ClickEvent, Context,
    Corners, Div, Entity, EventEmitter, FontWeight, MouseButton, MouseDownEvent, PaintQuad, Path,
    PathBuilder, Pixels, Point, Rgba, ScrollHandle, SharedString, Stateful, Window, canvas,
    deferred, div, linear_color_stop, linear_gradient, point, prelude::*, px, quad, relative, rgb,
    rgba, size,
};
use rever_analysis::endpoints::{endpoint_parts, fold_endpoints, site_of};
use rever_analysis::operation::{name_operations, named};
use rever_cli_spec::calls::is_listed_call;
use rever_cli_spec::cli_spec::answer_shape;
use rever_core::call_kind::{CallKind, call_kind};
use rever_core::traffic::{
    HELD, ListFilter, MAX_ENTRIES, StoredRequest, TrafficStore, status_text,
};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::theme::{Theme, ThemeMode};

use crate::flow_layout::{self, FlowLayout, Hover, Stage};
use crate::tree_layout::{self, NodeKind, RowKind, TreeLayout};

/// GPUI resolves no generic families, and Menlo is the monospace font every macOS has.
const MONO: &str = "Menlo";
/// Every label on the map.
const TEXT: f32 = 12.0;
/// Menlo's advance at 12px, which both layouts size their boxes by.
const CHAR_W: f32 = 7.22;
const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/// Tree: a pulse runs from the site to its row, then the row flashes.
const PULSE_RUN: Duration = Duration::from_millis(650);
const PULSE_FLASH: Duration = Duration::from_millis(700);
const MAX_PULSES: usize = 8;
/// Flow: a particle rides host to row to status, and the row's count lights up as it passes.
const PARTICLE_RUN: Duration = Duration::from_millis(1200);
const COUNT_BUMP: Duration = Duration::from_millis(500);
const MAX_PARTICLES: usize = 32;

// Tree leaf row slots, left to right; the path takes what is left.
const METHOD_W: f32 = 56.0;
const BAR_W: f32 = 48.0;
const CALLS_W: f32 = 36.0;
const CODES_W: f32 = 92.0;
const SLOT_GAP: f32 = 8.0;

// ── Colors ──────────────────────────────────────────────────────────────────

/// The kit's theme plus the styles.css tokens it lacks.
#[derive(Clone, Copy)]
pub struct Tokens {
    pub theme: Theme,
    /// `--surface`
    pub surface: Rgba,
    /// `--accent-text`
    pub accent_text: Rgba,
    /// `--chip-warn-text`
    pub chip_warn_text: Rgba,
    /// The menu's drop shadow (`--shadow`).
    pub shadow: Rgba,
}

impl Tokens {
    pub fn resolve(mode: ThemeMode, window: &Window) -> Self {
        let theme = Theme::resolve(mode, window.appearance());
        // The kit decides light or dark; this only asks which one it picked.
        if theme.bg == Theme::dark().bg {
            Self::dark()
        } else {
            Self::light()
        }
    }

    pub fn dark() -> Self {
        Self {
            theme: Theme::dark(),
            surface: rgb(0x1a1a1a),
            accent_text: rgb(0x4a8fff),
            chip_warn_text: rgb(0xeeccaa),
            shadow: rgba(0x00000066),
        }
    }

    pub fn light() -> Self {
        Self {
            theme: Theme::light(),
            surface: rgb(0xffffff),
            accent_text: rgb(0x1c56bd),
            chip_warn_text: rgb(0x8a6a1f),
            shadow: rgba(0x00000029),
        }
    }
}

/// The component reads `--act-*` variables the stylesheet never defines, so its
/// fallback colors are what every theme shows. An unknown method is `--text-dim`.
pub fn method_color(method: &str, t: &Tokens) -> Rgba {
    match method {
        "GET" => rgb(0x1f9d55),
        "POST" => rgb(0xc2691a),
        "PUT" => rgb(0x2f6fed),
        "PATCH" => rgb(0x8b5cf6),
        "DELETE" => rgb(0xe5484d),
        _ => t.theme.text_dim,
    }
}

fn fade(color: Rgba, opacity: f32) -> Rgba {
    Rgba {
        a: color.a * opacity,
        ..color
    }
}

/// `from` at 0, `to` at 1.
fn mix(from: Rgba, to: Rgba, k: f32) -> Rgba {
    let k = k.clamp(0.0, 1.0);
    let lerp = |a: f32, b: f32| a + (b - a) * k;
    Rgba {
        r: lerp(from.r, to.r),
        g: lerp(from.g, to.g),
        b: lerp(from.b, to.b),
        a: lerp(from.a, to.a),
    }
}

// ── Endpoints ───────────────────────────────────────────────────────────────

// The TypeScript pattern is /(oauth|token|login|signin|auth|session|refresh)/i.
const AUTH_HINTS: [&str; 7] = [
    "oauth", "token", "login", "signin", "auth", "session", "refresh",
];

/// Endpoints the map keeps (`MAX_ENDPOINTS` of the renderer's traffic store).
pub const MAX_ENDPOINTS: usize = 300;

/// Operations the map keeps of one endpoint. The calls of any further one count as calls
/// without a name.
const MAX_OPERATIONS: usize = 200;

/// The calls to one address that did one thing there. A batch counts once for each of its
/// operations.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OperationCalls {
    /// Empty for the calls that no protocol names: those with a word of a usual field
    /// (`by_field`), and those with nothing.
    pub name: String,
    /// Only a usual field says it ([`name_operations`] judges it).
    pub by_field: bool,
    pub count: usize,
    pub last_request_id: String,
    pub last_seen: u64,
    pub status_counts: Vec<(u16, usize)>,
}

impl OperationCalls {
    fn is(&self, name: &str, by_field: bool) -> bool {
        self.name == name && self.by_field == by_field
    }

    fn absorb(&mut self, other: Self) {
        self.count += other.count;
        if other.last_seen >= self.last_seen {
            self.last_seen = other.last_seen;
            self.last_request_id = other.last_request_id;
        }
        for (status, calls) in other.status_counts {
            add_calls(&mut self.status_counts, status, calls);
        }
    }
}

fn add_calls(counts: &mut Vec<(u16, usize)>, status: u16, calls: usize) {
    match counts.iter_mut().find(|entry| entry.0 == status) {
        Some(entry) => entry.1 += calls,
        None => counts.push((status, calls)),
    }
}

/// A request that reports another status moves its one call there.
fn move_call(counts: &mut Vec<(u16, usize)>, from: Option<u16>, to: Option<u16>) {
    if let Some(from) = from {
        for entry in counts.iter_mut().filter(|entry| entry.0 == from) {
            entry.1 = entry.1.saturating_sub(1);
        }
        counts.retain(|entry| entry.1 > 0);
    }
    if let Some(to) = to {
        add_calls(counts, to, 1);
    }
}

/// What `request` counts for at its address, each with [`OperationCalls::by_field`].
fn operations_of(request: &StoredRequest) -> Vec<(String, bool)> {
    let Some(name) = named(request) else {
        return vec![(String::new(), false)];
    };
    let nameless = name.by_field.then(String::new);
    let names = name.names.iter().cloned().chain(nameless);
    names.map(|one| (one, name.by_field)).collect()
}

/// One method + origin + templated path, with how often it was called.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ApiEndpoint {
    /// `METHOD origin/templated-path`
    pub key: String,
    pub origin: String,
    /// Empty when unknown: [`host_of`] then reads the host out of `origin`.
    pub host: String,
    pub path: String,
    pub method: String,
    pub kind: CallKind,
    pub count: usize,
    pub last_request_id: String,
    /// Epoch milliseconds of the last request.
    pub last_seen: u64,
    pub statuses: Vec<u16>,
    /// Calls per status code, in first-seen order. A call with no status yet is in none.
    pub status_counts: Vec<(u16, usize)>,
    /// The path looks like part of a sign-in flow.
    pub auth: bool,
    /// What its calls did, in first-seen order. Only the panel's map keeps it
    /// ([`EndpointMap::folding`]).
    pub operations: Vec<OperationCalls>,
    /// The words of a usual field are names here ([`name_operations`]). Once they are,
    /// they stay names: else the lines would go with a new word and come back with the next.
    pub words_are_names: bool,
}

impl ApiEndpoint {
    /// Count `request` for what it does here, and say what it was counted for.
    fn count_operations(&mut self, request: &StoredRequest) -> Vec<(String, bool)> {
        let mut names = operations_of(request);
        if self.operations.len() >= MAX_OPERATIONS {
            let known = |name: &str, by_field| self.operations.iter().any(|o| o.is(name, by_field));
            names.retain(|(name, by_field)| known(name, *by_field));
            if names.iter().all(|(name, _)| name.is_empty()) {
                names = vec![(String::new(), false)];
            }
        }
        for (name, by_field) in &names {
            self.absorb_operation(OperationCalls {
                name: name.clone(),
                by_field: *by_field,
                count: 1,
                last_request_id: request.request_id.clone(),
                last_seen: request.started_at,
                status_counts: Vec::new(),
            });
        }
        names
    }

    fn absorb_operation(&mut self, one: OperationCalls) {
        let mut known = self.operations.iter_mut();
        match known.find(|known| known.is(&one.name, one.by_field)) {
            Some(known) => known.absorb(one),
            None => self.operations.push(one),
        }
    }

    /// The lines the map draws for it, each with its operation: one for each operation of
    /// an address that takes many, and one for the calls that name none. Any other
    /// endpoint is one line.
    pub fn lines(&self) -> Vec<(Option<String>, Self)> {
        let judged = self.words_are_names;
        let line = |one: &OperationCalls| Self {
            key: self.key.clone(),
            origin: self.origin.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
            method: self.method.clone(),
            kind: self.kind,
            count: one.count,
            last_request_id: one.last_request_id.clone(),
            last_seen: one.last_seen,
            statuses: one.status_counts.iter().map(|entry| entry.0).collect(),
            status_counts: one.status_counts.clone(),
            auth: self.auth,
            operations: Vec::new(),
            words_are_names: false,
        };
        let shown = self.operations.iter().filter(|one| !one.name.is_empty());
        let mut lines: Vec<(Option<String>, Self)> = Vec::new();
        for one in shown.filter(|one| judged || !one.by_field) {
            // A protocol and a usual field can say the same name.
            let mut same = lines.iter_mut();
            match same.find(|(name, _)| name.as_ref() == Some(&one.name)) {
                Some((_, known)) => known.absorb(line(one)),
                None => lines.push((Some(one.name.clone()), line(one))),
            }
        }
        if lines.is_empty() {
            return vec![(None, self.clone())];
        }
        let rest = self.operations.iter().filter(|one| one.name.is_empty());
        let rest = rest.filter(|one| !(judged && one.by_field)).map(line);
        let rest = rest.reduce(|mut all, one| {
            all.absorb(one);
            all
        });
        lines.extend(rest.map(|rest| (None, rest)));
        lines
    }

    /// Count the calls of `other` too, an endpoint that turned out to be this one.
    pub fn absorb(&mut self, other: Self) {
        self.count += other.count;
        self.kind = self.kind.max(other.kind);
        self.auth |= other.auth;
        self.words_are_names |= other.words_are_names;
        if other.last_seen >= self.last_seen {
            self.last_seen = other.last_seen;
            self.last_request_id = other.last_request_id;
        }
        for status in other.statuses {
            if !self.statuses.contains(&status) {
                self.statuses.push(status);
            }
        }
        for (status, calls) in other.status_counts {
            add_calls(&mut self.status_counts, status, calls);
        }
        for one in other.operations {
            self.absorb_operation(one);
        }
    }
}

/// A request [`EndpointMap::apply`] counted for the first time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arrival {
    pub request_id: String,
    /// The request may leave the traffic store before the live feed reads it.
    pub tab_id: Option<u64>,
    /// The endpoint's [`ApiEndpoint::key`].
    pub key: String,
    pub kind: CallKind,
    pub status: Option<u16>,
}

/// A request already counted: its bucket (`endpointKey` on the store's entry) and the
/// status last reported for it.
#[derive(Debug)]
struct Counted {
    key: String,
    status: Option<u16>,
    /// What it was counted for ([`ApiEndpoint::operations`]).
    operations: Vec<(String, bool)>,
}

/// The most answers one [`EndpointMap::read_shapes`] parses, and the most bytes of
/// them: the first draw after a long closed session reads its backlog over a few
/// frames, not in one under the capture lock.
const READ_ANSWERS: usize = 32;
const READ_BYTES: usize = 2 * 1024 * 1024;

/// The endpoints with value siblings folded ([`EndpointMap::folded`]).
#[derive(Debug, Default)]
pub struct Folded {
    /// Most-called first, as [`EndpointMap::sorted`].
    pub endpoints: Vec<ApiEndpoint>,
    /// The key of each endpoint that folded, to the key of its row.
    keys: HashMap<String, String>,
    /// Whether a row with a folded endpoint is static or data noise: when all of its
    /// endpoints are, as their own paths say (`/locales/:id` of `en-us.json` files).
    noise: HashMap<String, bool>,
}

impl Folded {
    /// The row an endpoint key shows in: a folded sibling's row, else the key itself.
    pub fn key_of<'a>(&'a self, key: &'a str) -> &'a str {
        self.keys.get(key).map_or(key, String::as_str)
    }

    /// Whether "hide static" hides the row ([`rever_core::traffic::hidden_map_endpoint`]):
    /// that, or an address that is not there.
    pub fn is_noise(&self, row: &ApiEndpoint) -> bool {
        rever_core::traffic::only_missing(&row.statuses)
            || self.noise.get(&row.key).copied().unwrap_or_else(|| {
                rever_core::traffic::hidden_map_endpoint(row.kind, &row.method, &row.path)
            })
    }
}

/// The endpoint buckets of the renderer's traffic store (`aggregate` there), kept up
/// from the capture store instead of from network events.
///
/// Endpoints are counted once per request, never by rescanning what the capture holds.
/// They outlive the entry ring buffer on purpose: the map should not forget an
/// endpoint just because its request scrolled out.
#[derive(Debug, Default)]
pub struct EndpointMap {
    /// In insertion order, as the keys of the store's object. shortcut: lookups are
    /// linear; switch to an indexed map if a scan's map holds thousands.
    buckets: Vec<ApiEndpoint>,
    /// Keep every endpoint: a scan's map, which its report and export are built from.
    uncapped: bool,
    /// By request id, for the requests still in the capture.
    counted: HashMap<String, Counted>,
    /// Id of the newest request the last `apply` saw.
    newest: Option<String>,
    /// Keep a shape per endpoint so [`EndpointMap::folded`] can fold value siblings.
    folding: bool,
    /// By endpoint key, the shape hash of its newest answer that has one (never the
    /// shape itself, never a field name). In memory only.
    shapes: HashMap<String, String>,
    /// Ids of counted GET requests whose answer [`EndpointMap::read_shapes`] has not
    /// read yet.
    pending: Vec<String>,
    /// By endpoint key, the path of the row it folded into. A fold stays while the map
    /// lives, so a row does not split when a sibling is dropped or answers otherwise.
    folds: HashMap<String, String>,
    /// The last [`EndpointMap::read_shapes`] stopped at its budget with answers left.
    more: bool,
}

impl EndpointMap {
    /// A map without [`MAX_ENDPOINTS`]: it keeps every endpoint it saw.
    pub fn uncapped() -> Self {
        Self {
            uncapped: true,
            ..Self::default()
        }
    }

    /// A map that also keeps each endpoint's answer shape, for [`EndpointMap::folded`]:
    /// the panel's map. A scan's map keeps none and so never folds.
    pub fn folding() -> Self {
        Self {
            folding: true,
            ..Self::default()
        }
    }

    /// Whether the map keeps every endpoint ([`EndpointMap::uncapped`]).
    pub fn is_uncapped(&self) -> bool {
        self.uncapped
    }

    /// Take in what the capture store gained since the last call: new API
    /// requests are counted, and new statuses added to their endpoints. Returns the
    /// requests counted this time, oldest first.
    pub fn apply(&mut self, store: &TrafficStore) -> Vec<Arrival> {
        // A ring that is not full has dropped nothing, so when the newest request of
        // last time is missing from it the capture was cleared, and clearing it
        // clears the map. shortcut: a clear followed by a full ring of new requests
        // before the next call goes unnoticed; have the store count its clears if
        // the host ever refreshes that rarely.
        let gone = |id: &String| store.get(id).is_none();
        if store.len() < MAX_ENTRIES && self.newest.as_ref().is_some_and(gone) {
            self.buckets.clear();
            self.shapes.clear();
            self.pending.clear();
            self.folds.clear();
            self.more = false;
        }
        self.counted.retain(|id, _| !gone(id));
        // An answer that left the capture can no longer be read.
        self.pending.retain(|id| !gone(id));
        let live = store.list(&ListFilter {
            limit: Some(MAX_ENTRIES),
            ..ListFilter::default()
        });
        self.newest = live.first().map(|request| request.request_id.clone());
        let mut arrivals = Vec::new();
        // Oldest first: the order the requests arrived in.
        for request in live.into_iter().rev() {
            // Counted at the moment the Client shelf takes it in.
            if is_listed_call(request) || self.counted.contains_key(&request.request_id) {
                self.observe(request, &mut arrivals);
            }
        }
        arrivals
    }

    /// The caller selects API requests. A scan can also record a
    /// request at eviction when it was never visible during a UI update.
    pub fn observe(&mut self, request: &StoredRequest, arrivals: &mut Vec<Arrival>) {
        if !self.counted.contains_key(&request.request_id) {
            let Some((origin, path)) = endpoint_parts(request) else {
                return;
            };
            let key = self.count(request, origin, path);
            arrivals.push(Arrival {
                request_id: request.request_id.clone(),
                tab_id: request.tab_id,
                key: key.clone(),
                kind: call_kind(request).unwrap_or_default(),
                status: request.site_status(),
            });
            if self.folding && request.method.eq_ignore_ascii_case("GET") {
                self.pending.push(request.request_id.clone());
            }
            let bucket = self.buckets.iter_mut().find(|ep| ep.key == key);
            let bucket = bucket.filter(|_| self.folding);
            let counted = Counted {
                operations: bucket
                    .map(|bucket| bucket.count_operations(request))
                    .unwrap_or_default(),
                key,
                status: None,
            };
            self.counted.insert(request.request_id.clone(), counted);
        }
        let Some(counted) = self.counted.get_mut(&request.request_id) else {
            return;
        };
        // The store's `response` event: seen once per status the request reports.
        let status = request.site_status();
        if counted.status == status {
            return;
        }
        let before = std::mem::replace(&mut counted.status, status);
        let kind = call_kind(request).unwrap_or_default();
        // The bucket may have been dropped since the request was counted.
        let Some(bucket) = self.buckets.iter_mut().find(|ep| ep.key == counted.key) else {
            return;
        };
        // Only its answer tells a stream a script posted for.
        bucket.kind = bucket.kind.max(kind);
        move_call(&mut bucket.status_counts, before, status);
        for (name, by_field) in &counted.operations {
            let mut operations = bucket.operations.iter_mut();
            if let Some(one) = operations.find(|one| one.is(name, *by_field)) {
                move_call(&mut one.status_counts, before, status);
            }
        }
        if let Some(status) = status
            && !bucket.statuses.contains(&status)
        {
            bucket.statuses.push(status);
        }
    }

    /// The first operation of a request that is still in the capture.
    fn operation(&self, id: &str) -> Option<&str> {
        let (name, _) = self.counted.get(id)?.operations.first()?;
        (!name.is_empty()).then_some(name)
    }

    /// The key of the endpoint that a request still in the capture counts for.
    pub fn key_of(&self, id: &str) -> Option<&str> {
        self.counted.get(id).map(|counted| counted.key.as_str())
    }

    pub fn forget_request(&mut self, id: &str) {
        self.counted.remove(id);
    }

    /// Start counting from now: the requests the capture holds already are never
    /// counted, nor the statuses they report later.
    pub fn skip_present(&mut self, store: &TrafficStore) {
        let live = store.list(&ListFilter {
            limit: Some(MAX_ENTRIES),
            ..ListFilter::default()
        });
        self.newest = live.first().map(|request| request.request_id.clone());
        for request in live {
            // A key no bucket has: a status the request reports later finds no bucket.
            let skipped = Counted {
                key: String::new(),
                status: request.site_status(),
                operations: Vec::new(),
            };
            self.counted.insert(request.request_id.clone(), skipped);
        }
    }

    /// Count `request` into its bucket and return the bucket's key.
    fn count(&mut self, request: &StoredRequest, origin: String, path: String) -> String {
        let key = format!("{} {origin}{path}", request.method);
        let kind = call_kind(request).unwrap_or_default();
        match self.buckets.iter_mut().find(|ep| ep.key == key) {
            Some(hit) => {
                hit.count += 1;
                hit.kind = hit.kind.max(kind);
                // A slow call is counted after a later one.
                if request.started_at >= hit.last_seen {
                    hit.last_request_id = request.request_id.clone();
                    hit.last_seen = request.started_at;
                }
            }
            None => {
                let lower = path.to_ascii_lowercase();
                self.buckets.push(ApiEndpoint {
                    key: key.clone(),
                    // The summaries carry no host; `host_of` derives it from the origin,
                    // as the component does for endpoints captured before `host` existed.
                    host: String::new(),
                    auth: AUTH_HINTS.iter().any(|hint| lower.contains(hint)),
                    origin,
                    path,
                    method: request.method.clone(),
                    kind,
                    count: 1,
                    last_request_id: request.request_id.clone(),
                    last_seen: request.started_at,
                    statuses: Vec::new(),
                    status_counts: Vec::new(),
                    operations: Vec::new(),
                    words_are_names: false,
                });
            }
        }
        // drop the least-recently-seen endpoints; of two seen in the same millisecond
        // the one known longer goes first, as the store's stable sort has it
        while !self.uncapped && self.buckets.len() > MAX_ENDPOINTS {
            let oldest = self
                .buckets
                .iter()
                .enumerate()
                .min_by_key(|(_, ep)| ep.last_seen)
                .map(|(index, _)| index);
            let Some(oldest) = oldest else { break };
            let gone = self.buckets.remove(oldest);
            self.shapes.remove(&gone.key);
            self.folds.remove(&gone.key);
        }
        key
    }

    /// Borrow the map in insertion order for counts that need no sorting.
    pub fn entries(&self) -> &[ApiEndpoint] {
        &self.buckets
    }

    /// The endpoints, most-called first.
    pub fn sorted(&self) -> Vec<ApiEndpoint> {
        let mut endpoints = self.buckets.clone();
        // The component sorts by count alone and its sort is stable, so equally busy
        // endpoints stay in first-seen order and a node does not jump as traffic arrives.
        endpoints.sort_by_key(|endpoint| std::cmp::Reverse(endpoint.count));
        endpoints
    }
}

impl EndpointMap {
    /// Read the answers of the GET requests counted since the last call, one time each,
    /// for their shape ([`answer_shape`], which skips a large body), up to
    /// [`READ_ANSWERS`] answers or [`READ_BYTES`] bytes a call
    /// ([`EndpointMap::more_to_read`]). A request without its answer yet waits. Whether
    /// a shape changed. Only a map made with [`EndpointMap::folding`] has any to read.
    pub fn read_shapes(&mut self, store: &TrafficStore) -> bool {
        let (counted, buckets, shapes) = (&self.counted, &self.buckets, &mut self.shapes);
        let (mut answers, mut bytes, mut changed) = (0, 0, false);
        self.pending.retain(|id| {
            let (Some(request), Some(counted)) = (store.get(id), counted.get(id)) else {
                return false;
            };
            let (Some(status), Some(body)) = (request.status, request.response_body.as_deref())
            else {
                return true;
            };
            if !buckets.iter().any(|ep| ep.key == counted.key) {
                return false;
            }
            if answers >= READ_ANSWERS || bytes >= READ_BYTES {
                return true;
            }
            answers += 1;
            bytes += body.len();
            if let Some(shape) = answer_shape(&request.method, Some(status), Some(body))
                && shapes.get(&counted.key) != Some(&shape)
            {
                shapes.insert(counted.key.clone(), shape);
                changed = true;
            }
            false
        });
        self.more = answers >= READ_ANSWERS || bytes >= READ_BYTES;
        changed
    }

    /// The last [`EndpointMap::read_shapes`] stopped at its budget: call it again.
    pub fn more_to_read(&self) -> bool {
        self.more
    }

    /// The endpoints with value siblings of one shape folded into one row, by the rule
    /// the Client shelf and the scan report use ([`fold_endpoints`]). The row writes its
    /// slot `:id`, as an id row does, and sums its siblings' calls and statuses. The
    /// counted keys ([`EndpointMap::apply`], [`EndpointMap::sorted`]) do not change.
    /// It reads no answer: shapes come from [`EndpointMap::read_shapes`].
    pub fn folded(&mut self) -> Folded {
        let groups: Vec<String> = self
            .buckets
            .iter()
            .map(|ep| format!("{} {}", ep.method, ep.origin))
            .collect();
        let rows: Vec<(&str, &str, Option<&str>)> = self
            .buckets
            .iter()
            .zip(&groups)
            .map(|(ep, group)| {
                let shape = self.shapes.get(&ep.key).map(String::as_str);
                (group.as_str(), ep.path.as_str(), shape)
            })
            .collect();
        for (ep, fold) in self.buckets.iter().zip(fold_endpoints(&rows)) {
            let slots = |path: &str| path.matches("/:id").count();
            // One that folded less than now gives way.
            if let Some(path) = fold
                && self
                    .folds
                    .get(&ep.key)
                    .is_none_or(|known| slots(known) < slots(&path))
            {
                self.folds.insert(ep.key.clone(), path);
            }
        }
        let mut folded = Folded::default();
        let mut at: HashMap<String, usize> = HashMap::new();
        for ep in &self.buckets {
            let (key, path) = match self.folds.get(&ep.key) {
                Some(path) => {
                    let key = format!("{} {}{path}", ep.method, ep.origin);
                    folded.keys.insert(ep.key.clone(), key.clone());
                    (key, path.clone())
                }
                None => (ep.key.clone(), ep.path.clone()),
            };
            // A folded row and an id row of one template are one row.
            let Some(&index) = at.get(&key) else {
                at.insert(key.clone(), folded.endpoints.len());
                folded.endpoints.push(ApiEndpoint {
                    key,
                    path,
                    ..ep.clone()
                });
                continue;
            };
            folded.endpoints[index].absorb(ep.clone());
        }
        for row in &mut folded.endpoints {
            let words = row.operations.iter();
            let words = words.filter(|one| one.by_field && !one.name.is_empty());
            row.words_are_names |= name_operations(&row.key, words.map(|one| one.count));
        }
        for ep in &mut self.buckets {
            let row = folded.keys.get(&ep.key).unwrap_or(&ep.key);
            ep.words_are_names = folded.endpoints[at[row]].words_are_names;
        }
        // A row with a folded endpoint is noise when all of its endpoints are: a folded
        // path need not end as its files do.
        let rows_folded: HashSet<&String> = folded.keys.values().collect();
        for ep in &self.buckets {
            let row = folded.keys.get(&ep.key).unwrap_or(&ep.key);
            if rows_folded.contains(row) {
                let noise = rever_core::traffic::hidden_map_endpoint(ep.kind, &ep.method, &ep.path);
                *folded.noise.entry(row.clone()).or_insert(true) &= noise;
            }
        }
        // Rows are in first-seen order; sort as `sorted` does.
        folded
            .endpoints
            .sort_by_key(|endpoint| std::cmp::Reverse(endpoint.count));
        folded
    }
}

/// The store's API requests as endpoints, most-called first: what the map shows
/// when it has seen nothing but what the store holds now.
pub fn endpoints_of(store: &TrafficStore) -> Vec<ApiEndpoint> {
    let mut map = EndpointMap::default();
    map.apply(store);
    map.sorted()
}

/// `host:port` of the endpoint: two ports on one machine are two services.
pub fn host_of(endpoint: &ApiEndpoint) -> String {
    if !endpoint.host.is_empty() {
        return endpoint.host.clone();
    }
    let origin = endpoint.origin.as_str();
    origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin)
        .to_owned()
}

/// The site an endpoint belongs to: its registrable domain, with every loopback
/// spelling folded onto localhost and IP addresses kept whole.
fn domain_of(endpoint: &ApiEndpoint) -> String {
    site_of(&endpoint.origin).unwrap_or_else(|| host_of(endpoint))
}

/// The last `n - 1` characters behind an ellipsis when `text` is longer than `n`.
pub fn clip(text: &str, n: usize) -> String {
    let len = text.chars().count();
    if len <= n {
        return text.to_owned();
    }
    let tail: String = text.chars().skip(len + 1 - n.max(1)).collect();
    format!("…{tail}")
}

/// 1234567 as "1,234,567".
/// The dictionary key for `n` of something: English counts one apart from the rest.
fn plural(n: usize, one: &'static str, many: &'static str) -> &'static str {
    if n == 1 { one } else { many }
}

fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Sites with how many endpoints each has, most first.
pub fn domains(endpoints: &[ApiEndpoint]) -> Vec<(String, usize)> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for endpoint in endpoints {
        let domain = domain_of(endpoint);
        match counts.iter_mut().find(|(known, _)| *known == domain) {
            Some((_, count)) => *count += 1,
            None => counts.push((domain, 1)),
        }
    }
    // Stable, as Array#sort is: ties keep first-seen order.
    counts.sort_by_key(|count| std::cmp::Reverse(count.1));
    counts
}

/// The picked domain while it still has endpoints, else the busiest one.
pub fn pick_domain<'a>(picked: Option<&'a str>, domains: &'a [(String, usize)]) -> Option<&'a str> {
    picked
        // `picked && …`: an empty string counts as nothing picked.
        .filter(|picked| !picked.is_empty() && domains.iter().any(|(domain, _)| domain == picked))
        .or_else(|| domains.first().map(|(domain, _)| domain.as_str()))
}

#[derive(Debug, PartialEq)]
pub struct HostGroup<'a> {
    pub host: String,
    pub eps: Vec<&'a ApiEndpoint>,
    /// Requests over all of the host's endpoints.
    pub hits: usize,
}

/// How many endpoints of `domain` "hide static" keeps out of the map.
pub fn hidden_count(
    all: &[ApiEndpoint],
    domain: &str,
    noise: impl Fn(&ApiEndpoint) -> bool,
) -> usize {
    all.iter()
        .filter(|endpoint| domain_of(endpoint) == domain && noise(endpoint))
        .count()
}

/// hosts under the selected domain, busiest first
pub fn hosts<'a>(endpoints: &'a [ApiEndpoint], domain: &str) -> Vec<HostGroup<'a>> {
    let mut groups: Vec<HostGroup<'a>> = Vec::new();
    // `if (!domain) return []`: an empty name is no domain.
    if domain.is_empty() {
        return groups;
    }
    for endpoint in endpoints {
        if domain_of(endpoint) != domain {
            continue;
        }
        let host = host_of(endpoint);
        match groups.iter_mut().find(|group| group.host == host) {
            Some(group) => group.eps.push(endpoint),
            None => groups.push(HostGroup {
                host,
                eps: vec![endpoint],
                hits: 0,
            }),
        }
    }
    for group in &mut groups {
        group.hits = group.eps.iter().map(|endpoint| endpoint.count).sum();
    }
    groups.sort_by_key(|group| std::cmp::Reverse(group.eps.len()));
    groups
}

// ── Drawing ─────────────────────────────────────────────────────────────────

enum Op {
    Path(Path, Background),
    Quad(PaintQuad),
    /// A round blur around the bounds.
    Glow(Bounds<Pixels>, BoxShadow),
}

/// An SVG `<circle>` of radius `outer` (stroke included) around `centre`.
fn disc(
    centre: Point<Pixels>,
    outer: f32,
    fill: Rgba,
    stroke: f32,
    stroke_color: Rgba,
) -> PaintQuad {
    quad(
        Bounds::centered_at(centre, size(px(outer * 2.0), px(outer * 2.0))),
        px(outer),
        fill,
        px(stroke),
        stroke_color,
        BorderStyle::Solid,
    )
}

/// A canvas over its whole parent that paints what `build` makes for the canvas's
/// origin: the shapes under the overlay's text boxes.
fn layer(build: impl FnOnce(Point<Pixels>) -> Vec<Op> + 'static) -> impl IntoElement {
    canvas(
        move |bounds, _, _| build(bounds.origin),
        |_, ops, window, _| {
            for op in ops {
                match op {
                    Op::Path(path, fill) => window.paint_path(path, fill),
                    Op::Quad(quad) => window.paint_quad(quad),
                    Op::Glow(bounds, shadow) => {
                        let round = Corners::all(bounds.size.width / 2.0);
                        window.paint_drop_shadows(bounds, round, &[shadow]);
                    }
                }
            }
        },
    )
    .absolute()
    .top_0()
    .left_0()
    .size_full()
}

type Cubic = [(f32, f32); 4];

fn bezier(c: &Cubic, t: f32) -> (f32, f32) {
    let u = 1.0 - t;
    let w = [u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t];
    let x = (0..4).map(|i| w[i] * c[i].0).sum();
    let y = (0..4).map(|i| w[i] * c[i].1).sum();
    (x, y)
}

/// The point a share `k` of the way along the chain, measured by length so a pulse
/// keeps its speed through short and long links alike.
fn along(chain: &[Cubic], k: f32) -> Option<(f32, f32)> {
    const STEPS: usize = 12;
    let mut points: Vec<(f32, f32)> = chain
        .iter()
        .flat_map(|c| (0..STEPS).map(move |i| bezier(c, i as f32 / STEPS as f32)))
        .collect();
    points.extend(chain.last().map(|c| c[3]));
    let steps: Vec<f32> = points
        .windows(2)
        .map(|w| (w[1].0 - w[0].0).hypot(w[1].1 - w[0].1))
        .collect();
    let mut left = k.clamp(0.0, 1.0) * steps.iter().sum::<f32>();
    for (w, step) in points.windows(2).zip(&steps) {
        if left <= *step && *step > 0.0 {
            let f = left / step;
            return Some((
                w[0].0 + (w[1].0 - w[0].0) * f,
                w[0].1 + (w[1].1 - w[0].1) * f,
            ));
        }
        left -= step;
    }
    points.last().copied()
}

fn ease_out(k: f32) -> f32 {
    1.0 - (1.0 - k.clamp(0.0, 1.0)).powi(3)
}

/// A glowing head at `trail[0]` with the rest of `trail` as its fading tail.
fn comet(
    trail: &[(f32, f32)],
    radius: f32,
    color: Rgba,
    at: impl Fn((f32, f32)) -> Point<Pixels>,
    ops: &mut Vec<Op>,
) {
    for (index, spot) in trail.iter().enumerate().skip(1).rev() {
        let opacity = [0.0, 0.5, 0.3, 0.15][index.min(3)];
        let r = radius * (1.0 - 0.18 * index as f32);
        ops.push(Op::Quad(disc(
            at(*spot),
            r,
            fade(color, opacity),
            0.0,
            color,
        )));
    }
    let Some(head) = trail.first().map(|spot| at(*spot)) else {
        return;
    };
    let glow = BoxShadow {
        color: fade(color, 0.75).into(),
        offset: point(px(0.0), px(0.0)),
        blur_radius: px(10.0),
        spread_radius: px(3.0),
        inset: false,
    };
    let box_ = Bounds::centered_at(head, size(px(radius * 2.0), px(radius * 2.0)));
    ops.push(Op::Glow(box_, glow));
    ops.push(Op::Quad(disc(head, radius, color, 0.0, color)));
    ops.push(Op::Quad(disc(
        head,
        radius * 0.35,
        rgb(0xffffff),
        0.0,
        color,
    )));
}

struct Tooltip {
    text: SharedString,
    tokens: Tokens,
}

impl Render for Tooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let t = &self.tokens;
        div()
            .max_w(px(520.0))
            .px(px(6.0))
            .py(px(3.0))
            .rounded(px(4.0))
            .bg(t.theme.surface_3)
            .border_1()
            .border_color(t.theme.border_2)
            .text_size(px(11.0))
            .text_color(t.theme.text)
            .child(self.text.clone())
    }
}

/// The full `METHOD URL` of an endpoint whose path may be clipped in its row.
fn tooltip(text: &str, t: &Tokens) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let (text, tokens) = (SharedString::from(text.to_owned()), *t);
    move |_, cx| {
        let text = text.clone();
        cx.new(|_| Tooltip { text, tokens }).into()
    }
}

fn method_pill(ep: &ApiEndpoint, width: f32, t: &Tokens) -> Div {
    let color = method_color(&ep.method, t);
    let method = ep.kind.verb(&ep.method);
    div()
        .flex_none()
        .w(px(width))
        .h(px(16.0))
        .flex()
        .items_center()
        .justify_center()
        .overflow_hidden()
        .rounded(px(3.0))
        .bg(fade(color, 0.17))
        .text_color(color)
        .font_weight(FontWeight::BOLD)
        // OPTIONS and CONNECT do not fit the badge.
        .child(
            if method.len() > 6 {
                method.get(..3).unwrap_or(method)
            } else {
                method
            }
            .to_owned(),
        )
}

/// The method squares of a folded group, in a dashed box where a method pill would be.
fn method_squares(colors: Vec<Rgba>, width: f32, t: &Tokens) -> Div {
    div()
        .flex_none()
        .w(px(width))
        .h(px(16.0))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(3.0))
        .rounded(px(3.0))
        .border_1()
        .border_dashed()
        .border_color(t.theme.text_dim)
        .children(
            colors
                .into_iter()
                .take(4)
                .map(|color| div().size(px(7.0)).rounded(px(1.5)).bg(color)),
        )
}

/// A path in a slot of `budget` characters: the part a parent pill already shows is
/// dim, and a path too long loses its front.
fn path_text(path: &str, prefix: usize, budget: usize, t: &Tokens) -> Div {
    let len = path.chars().count();
    let (shown, dim) = if len > budget {
        let cut = len + 1 - budget.max(1);
        (clip(path, budget), 1 + prefix.saturating_sub(cut))
    } else {
        (path.to_owned(), prefix)
    };
    let at = shown
        .char_indices()
        .nth(dim)
        .map_or(shown.len(), |(i, _)| i);
    div()
        .flex()
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .child(
            div()
                .text_color(t.theme.text_dim)
                .child(shown[..at].to_owned()),
        )
        .child(div().text_color(t.theme.text).child(shown[at..].to_owned()))
}

/// A bar of `sqrt(calls / max)` of its width, split by the calls of each part.
fn call_bar(parts: Vec<(usize, Rgba)>, max: usize, t: &Tokens) -> Div {
    let total: usize = parts.iter().map(|part| part.0).sum();
    let filled = BAR_W * (total as f32 / max.max(1) as f32).sqrt().min(1.0);
    div()
        .flex_none()
        .flex()
        .w(px(BAR_W))
        .h(px(4.0))
        .rounded(px(2.0))
        .overflow_hidden()
        .bg(t.theme.border)
        .children(parts.into_iter().map(|(calls, color)| {
            div()
                .h_full()
                .w(px(filled * calls as f32 / total.max(1) as f32))
                .bg(color)
        }))
}

/// Up to three codes in their status colors; more than that shows two and a count.
fn status_codes(codes: &[u16], t: &Tokens, lang: Lang) -> Div {
    let shown = if codes.len() > 3 { 2 } else { codes.len() };
    div()
        .flex_none()
        .flex()
        .gap(px(6.0))
        .w(px(CODES_W))
        .overflow_hidden()
        .children(codes[..shown].iter().map(|&code| {
            div()
                .text_color(t.theme.http_status(Some(code)))
                .child(status_text(code, lang.t("status.held")))
        }))
        .when(codes.len() > shown, |codes_box| {
            codes_box.child(
                div()
                    .text_color(t.theme.text_dim)
                    .child(format!("+{}", codes.len() - shown)),
            )
        })
}

fn calls_text(calls: usize, width: f32, color: Rgba) -> Div {
    div()
        .flex_none()
        .w(px(width))
        .flex()
        .justify_end()
        .text_color(color)
        .child(grouped(calls))
}

fn on_open(el: Stateful<Div>, id: &str, panel: &Entity<ApiMapPanel>) -> Stateful<Div> {
    let (id, panel) = (id.to_owned(), panel.clone());
    el.cursor_pointer().on_click(move |_, _, cx| {
        panel.update(cx, |this, cx| this.open_request(&id, cx));
    })
}

fn on_toggle(
    el: Stateful<Div>,
    key: &str,
    open: bool,
    panel: &Entity<ApiMapPanel>,
) -> Stateful<Div> {
    let (key, panel) = (key.to_owned(), panel.clone());
    el.cursor_pointer().on_click(move |_, _, cx| {
        panel.update(cx, |this, cx| this.toggle_node(&key, open, cx));
    })
}

fn on_hover_key(el: Stateful<Div>, key: &str, panel: &Entity<ApiMapPanel>) -> Stateful<Div> {
    let (key, panel) = (key.to_owned(), panel.clone());
    el.on_hover(move |hovered, _, cx| {
        panel.update(cx, |this, cx| this.set_hover(&key, *hovered, cx));
    })
}

/// Everything the map body draws: the picked site's endpoints and the calls in flight.
struct Scene {
    view: MapView,
    domain: String,
    /// The site's endpoints.
    eps: Vec<ApiEndpoint>,
    /// What is drawn of them; a layout leaf's id is its index here.
    lines: Vec<Line>,
    overrides: HashMap<String, bool>,
    /// The one host Flow shows in full, opened from its "N+" row.
    flow_host: Option<String>,
    hover: Option<String>,
    pulses: Vec<Pulse>,
    now: Instant,
    scroll: ScrollHandle,
    tokens: Tokens,
    lang: Lang,
}

/// One line of the map ([`ApiEndpoint::lines`]).
struct Line {
    /// Index in [`Scene::eps`] of the endpoint it belongs to.
    of: usize,
    operation: Option<String>,
    /// A batch was sent there: the lines of the address add up to more than its requests.
    batch: bool,
    /// The endpoint with the calls of this line alone.
    ep: ApiEndpoint,
}

impl Line {
    /// The address with the operation behind it, and how many of the letters are dim: the
    /// address says nothing new where the operation has a name.
    fn text(&self) -> (String, usize) {
        match &self.operation {
            Some(name) => (
                format!("{} {name}", self.ep.path),
                self.ep.path.chars().count() + 1,
            ),
            None => (self.ep.path.clone(), 0),
        }
    }
}

fn lines_of(eps: &[ApiEndpoint]) -> Vec<Line> {
    let lines = eps.iter().enumerate().flat_map(|(of, ep)| {
        let lines = ep.lines();
        let batch = lines.iter().map(|(_, line)| line.count).sum::<usize>() > ep.count;
        lines.into_iter().map(move |(operation, ep)| Line {
            of,
            operation,
            batch,
            ep,
        })
    });
    lines.collect()
}

impl Scene {
    fn ep(&self, leaf: usize) -> &ApiEndpoint {
        &self.lines[leaf].ep
    }

    fn leaf_of(&self, pulse: &Pulse) -> Option<usize> {
        let find = |operation: Option<&str>| {
            self.lines
                .iter()
                .position(|line| line.ep.key == pulse.key && line.operation.as_deref() == operation)
        };
        find(pulse.operation.as_deref()).or_else(|| find(None))
    }

    /// The endpoints of `leaves`, each once.
    fn endpoints(&self, leaves: impl IntoIterator<Item = usize>) -> Vec<&ApiEndpoint> {
        let of: BTreeSet<usize> = leaves.into_iter().map(|leaf| self.lines[leaf].of).collect();
        of.into_iter().map(|at| &self.eps[at]).collect()
    }

    /// How many of `leaves` are operations: the calls that name none have a line too.
    fn operations(&self, leaves: &[usize]) -> usize {
        let named = |&&leaf: &&usize| self.lines[leaf].operation.is_some();
        leaves.iter().filter(named).count()
    }

    /// The tooltip of a line: its whole address, and how a batch is counted.
    fn title(&self, leaf: usize) -> String {
        let (line, ep) = (&self.lines[leaf], self.ep(leaf));
        let mut title = format!("{} {}{}", ep.method, ep.origin, ep.path);
        if let Some(name) = &line.operation {
            title += &format!(" {name}");
            if line.batch {
                title += &format!("\n{}", self.lang.t("apimap.batch"));
            }
        }
        if ep.statuses.contains(&HELD) {
            let [held, note] = ["status.held", "status.heldNote"].map(|key| self.lang.t(key));
            title += &format!("\n{held}: {note}");
        }
        title
    }

    fn elapsed(&self, pulse: &Pulse) -> Duration {
        self.now.saturating_duration_since(pulse.start)
    }
}

/// The map body: lays the view out for the box it gets, then paints the overlay of
/// shapes and text boxes in it.
fn map(scene: Scene, panel: Entity<ApiMapPanel>) -> impl IntoElement {
    canvas(
        move |bounds, window, cx| {
            let (w, h) = (f32::from(bounds.size.width), f32::from(bounds.size.height));
            let body = match scene.view {
                MapView::Tree => tree_view(&scene, w, h, &panel),
                MapView::Flow => flow_view(&scene, w, h, &panel),
            };
            let mut overlay = div()
                .relative()
                .w(bounds.size.width)
                .h(bounds.size.height)
                .text_size(px(TEXT))
                .line_height(px(16.0))
                .child(body)
                .into_any_element();
            overlay.prepaint_as_root(bounds.origin, bounds.size.into(), window, cx);
            overlay
        },
        |_, mut overlay, window, cx| overlay.paint(window, cx),
    )
    .size_full()
}

/// `10 operations`, for the lines of addresses that take many.
fn operations_text(n: usize, lang: Lang) -> String {
    lang.t(plural(n, "apimap.operation", "apimap.operations"))
        .replace("{n}", &grouped(n))
}

fn tree_view(s: &Scene, w: f32, h: f32, panel: &Entity<ApiMapPanel>) -> AnyElement {
    let t = &s.tokens;
    let leaves: Vec<tree_layout::Leaf> = s
        .lines
        .iter()
        .enumerate()
        .map(|(id, line)| tree_layout::Leaf {
            id,
            host: host_of(&line.ep),
            method: line.ep.method.clone(),
            path: line.ep.path.clone(),
            operation: line.operation.clone().unwrap_or_default(),
            endpoint: line.of,
            count: line.ep.count,
            statuses: line.ep.statuses.clone(),
        })
        .collect();
    let lay = tree_layout::layout(&leaves, &s.domain, &s.overrides, w, h);

    let links: Vec<(tree_layout::Link, Rgba)> = lay
        .links
        .iter()
        .map(|link| {
            let leaf = link.to_row.and_then(|row| match lay.rows[row].kind {
                RowKind::Leaf { leaf, .. } => Some(leaf),
                RowKind::Summary { .. } => None,
            });
            let color = match leaf {
                // opaque: links that share a trunk must not darken where they overlap
                Some(leaf) => mix(t.surface, method_color(&s.ep(leaf).method, t), 0.5),
                None => mix(t.surface, t.theme.text_dim, 0.55),
            };
            (link.clone(), color)
        })
        .collect();

    let mut heads = Vec::new();
    let mut flashes: HashMap<usize, (Rgba, f32)> = HashMap::new();
    for pulse in &s.pulses {
        let Some(leaf) = s.leaf_of(pulse) else {
            continue;
        };
        let Some(row) = tree_layout::row_of_leaf(&lay, leaf) else {
            continue;
        };
        let elapsed = s.elapsed(pulse);
        if elapsed < PULSE_RUN {
            let k = ease_out(elapsed.as_secs_f32() / PULSE_RUN.as_secs_f32());
            let chain = tree_layout::chain(&lay, row);
            let trail: Vec<(f32, f32)> = [0.0, 0.04, 0.08, 0.12]
                .iter()
                .filter_map(|back| along(&chain, k - back))
                .collect();
            heads.push((trail, method_color(&s.ep(leaf).method, t)));
        } else if let Some(left) = (PULSE_RUN + PULSE_FLASH).checked_sub(elapsed) {
            let k = left.as_secs_f32() / PULSE_FLASH.as_secs_f32();
            flashes.insert(row, (t.theme.http_status(pulse.status), k));
        }
    }

    let shapes = layer(move |origin| {
        let at = |(x, y): (f32, f32)| point(origin.x + px(x), origin.y + px(y));
        let mut ops = Vec::new();
        for (link, color) in &links {
            let segs = tree_layout::link_path(link.from, link.to);
            let mut builder = PathBuilder::stroke(px(link.width));
            if link.dashed {
                builder = builder.dash_array(&[px(4.0), px(3.0)]);
            }
            builder.move_to(at(segs[0][0]));
            for c in &segs {
                builder.cubic_bezier_to(at(c[3]), at(c[1]), at(c[2]));
            }
            if let Ok(path) = builder.build() {
                ops.push(Op::Path(path, (*color).into()));
            }
        }
        for (trail, color) in &heads {
            comet(trail, 4.0, *color, at, &mut ops);
        }
        ops
    });

    let max = s.lines.iter().map(|line| line.ep.count).max().unwrap_or(1);
    let pills = lay.nodes.iter().map(|node| tree_pill(node, t, panel));
    let rows = lay.rows.iter().enumerate().map(|(index, row)| {
        tree_row(
            index,
            row,
            &lay,
            s,
            max,
            flashes.get(&index).copied(),
            panel,
        )
    });
    div()
        .id("apimap-tree")
        .size_full()
        .overflow_y_scroll()
        .track_scroll(&s.scroll)
        .child(
            div()
                .relative()
                .w(px(w))
                .h(px(lay.content_height))
                .child(shapes)
                .children(pills)
                .children(rows),
        )
        .into_any_element()
}

fn tree_pill(node: &tree_layout::Node, t: &Tokens, panel: &Entity<ApiMapPanel>) -> Stateful<Div> {
    let root = node.kind == NodeKind::Root;
    let pill = div()
        .id(SharedString::from(format!("apimap-node:{}", node.key)))
        .debug_selector(|| format!("apimap-node-{}", node.key))
        .absolute()
        .left(px(node.x))
        .top(px(node.y - 9.0))
        .w(px(node.w))
        .h(px(18.0))
        .flex()
        .items_center()
        // the layout sizes pills with 7px each side, and the 1px border is part of that
        .px(px(6.0))
        .overflow_hidden()
        .whitespace_nowrap()
        .rounded(px(9.0))
        .border_1()
        .bg(t.surface)
        .font_family(MONO);
    if root {
        return pill
            .justify_center()
            .border_color(t.accent_text)
            .text_color(t.accent_text)
            .font_weight(FontWeight::SEMIBOLD)
            .child(node.label.clone());
    }
    let marker = if node.folded { "▸" } else { "▾" };
    let pill = pill
        .border_color(t.theme.border_2)
        .child(
            div()
                .flex_none()
                .w(px(8.0))
                .text_size(px(8.0))
                .text_color(t.theme.text_dim)
                .child(marker),
        )
        .child(div().min_w_0().overflow_hidden().child(node.label.clone()))
        .child(
            div()
                .flex_none()
                .ml(px(CHAR_W))
                .text_color(t.theme.text_dim)
                .child(node.endpoints.to_string()),
        );
    on_toggle(pill, &node.key, node.folded, panel)
}

fn tree_row(
    index: usize,
    row: &tree_layout::Row,
    lay: &TreeLayout,
    s: &Scene,
    max: usize,
    flash: Option<(Rgba, f32)>,
    panel: &Entity<ApiMapPanel>,
) -> Stateful<Div> {
    let t = &s.tokens;
    let fixed = METHOD_W + BAR_W + CALLS_W + CODES_W + 4.0 * SLOT_GAP;
    let budget = ((lay.leaf_w - fixed).max(0.0) / CHAR_W).floor() as usize;
    let key = match &row.kind {
        RowKind::Leaf { leaf, .. } => {
            let operation = s.lines[*leaf].operation.as_deref().unwrap_or_default();
            format!("{} {operation}", s.ep(*leaf).key)
        }
        RowKind::Summary { node, .. } => node.clone(),
    };
    let hover_bg = t.theme.chrome_hover;
    let el = div()
        .id(SharedString::from(format!("apimap-row:{key}")))
        .debug_selector(|| format!("apimap-row-{index}"))
        .absolute()
        .left(px(lay.leaf_x))
        .top(px(row.y - lay.row_height / 2.0))
        .w(px(lay.leaf_w))
        .h(px(lay.row_height))
        .flex()
        .items_center()
        .gap(px(SLOT_GAP))
        .overflow_hidden()
        .whitespace_nowrap()
        .rounded(px(3.0))
        .font_family(MONO)
        .hover(move |style| style.bg(hover_bg))
        .when_some(flash, |el, (color, k)| {
            el.bg(linear_gradient(
                90.,
                linear_color_stop(fade(color, 0.34 * k), 0.),
                linear_color_stop(fade(color, 0.), 0.75),
            ))
        });
    let mut calls = row.calls;
    let el = match &row.kind {
        RowKind::Leaf { leaf, prefix_chars } => {
            let ep = s.ep(*leaf);
            let color = method_color(&ep.method, t);
            let (text, dim) = s.lines[*leaf].text();
            on_open(el, &ep.last_request_id, panel)
                .tooltip(tooltip(&s.title(*leaf), t))
                .child(method_pill(ep, METHOD_W, t))
                .child(path_text(&text, dim.max(*prefix_chars), budget, t))
                .child(call_bar(vec![(ep.count, color)], max, t))
        }
        RowKind::Summary {
            node,
            leaves,
            methods,
        } => {
            let host = leaves
                .first()
                .map(|&leaf| host_of(s.ep(leaf)))
                .unwrap_or_default();
            // a branch key is "b:" + host + its path; a folded host has no path of its own
            let path = node
                .strip_prefix("b:")
                .and_then(|rest| rest.strip_prefix(host.as_str()));
            let path = path.unwrap_or("");
            let prefix = path
                .chars()
                .count()
                .saturating_sub(lay.nodes[row.owner].label.chars().count());
            let endpoints = s.endpoints(leaves.iter().copied());
            calls = endpoints.iter().map(|ep| ep.count).sum();
            let count = match endpoints.len() {
                // The branch of one address that takes many operations.
                1 if leaves.len() > 1 => operations_text(s.operations(leaves), s.lang),
                n => s
                    .lang
                    .t(plural(n, "apimap.endpoint", "apimap.endpoints"))
                    .replace("{n}", &grouped(n)),
            };
            let room = budget.saturating_sub(count.chars().count() + 1);
            let squares = methods.iter().map(|m| method_color(m, t)).collect();
            let parts = leaves
                .iter()
                .map(|&leaf| (s.ep(leaf).count, method_color(&s.ep(leaf).method, t)))
                .collect();
            on_toggle(el, node, true, panel)
                .child(method_squares(squares, METHOD_W, t))
                .child(
                    div()
                        .flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(CHAR_W))
                        .overflow_hidden()
                        .when(!path.is_empty(), |line| {
                            line.child(path_text(path, prefix, room, t))
                        })
                        .child(div().flex_none().text_color(t.theme.text_dim).child(count)),
                )
                .child(call_bar(parts, max, t))
        }
    };
    el.child(calls_text(calls, CALLS_W, t.theme.text_2))
        .child(status_codes(&row.statuses, t, s.lang))
}

/// Which node `key` names in this layout.
fn hover_of(lay: &FlowLayout, key: &str) -> Option<Hover> {
    let host = lay.hosts.iter().position(|n| n.key == key).map(Hover::Host);
    host.or_else(|| lay.rows.iter().position(|n| n.key == key).map(Hover::Row))
        .or_else(|| {
            lay.statuses
                .iter()
                .position(|n| n.key == key)
                .map(Hover::Status)
        })
}

/// A closed band: top edge across, down the far end, bottom edge back.
fn ribbon(r: &flow_layout::Ribbon, at: impl Fn((f32, f32)) -> Point<Pixels>) -> Option<Path> {
    // a band thinner than a pixel would vanish, so it is drawn a pixel thick
    let band = |(x, top, bottom): (f32, f32, f32)| {
        let grow = (1.0 - (bottom - top)).max(0.0) / 2.0;
        (x, top - grow, bottom + grow)
    };
    let ((x0, a0, b0), (x1, a1, b1)) = (band(r.from), band(r.to));
    let mid = (x0 + x1) / 2.0;
    let mut builder = PathBuilder::fill();
    builder.move_to(at((x0, a0)));
    builder.cubic_bezier_to(at((x1, a1)), at((mid, a0)), at((mid, a1)));
    builder.line_to(at((x1, b1)));
    builder.cubic_bezier_to(at((x0, b0)), at((mid, b1)), at((mid, b0)));
    builder.close();
    builder.build().ok()
}

fn flow_view(s: &Scene, w: f32, h: f32, panel: &Entity<ApiMapPanel>) -> AnyElement {
    let t = &s.tokens;
    let leaves: Vec<flow_layout::Leaf> = s
        .lines
        .iter()
        .enumerate()
        .map(|(id, line)| flow_layout::Leaf {
            id,
            host: host_of(&line.ep),
            method: line.ep.method.clone(),
            path: line.ep.path.clone(),
            operation: line.operation.clone().unwrap_or_default(),
            count: line.ep.count,
            status_counts: line.ep.status_counts.clone(),
        })
        .collect();
    // A host opened from its "N+" row gets a row per endpoint: the body grows and scrolls.
    let (leaves, h) = match &s.flow_host {
        Some(host) => {
            let leaves: Vec<_> = leaves
                .into_iter()
                .filter(|leaf| &leaf.host == host)
                .collect();
            let tall = leaves.len() as f32 * 16.0 / 0.85 + 40.0;
            (leaves, h.max(tall))
        }
        None => (leaves, h),
    };
    let lay = flow_layout::layout(&leaves, w, h);
    let hover = s.hover.as_deref().and_then(|key| hover_of(&lay, key));
    let (lit, keys) = hover
        .map(|h| flow_layout::related(&lay, &h))
        .unwrap_or_default();
    let opacity = |key: &str| match hover {
        Some(_) if !keys.iter().any(|k| k == key) => 0.35,
        _ => 1.0,
    };
    let row_color = |row: &flow_layout::Row| {
        if row.more {
            t.theme.text_dim
        } else {
            method_color(&s.ep(row.leaves[0]).method, t)
        }
    };

    let bands: Vec<(flow_layout::Ribbon, Rgba, Rgba, f32)> = lay
        .ribbons
        .iter()
        .enumerate()
        .map(|(index, r)| {
            let row = row_color(&lay.rows[r.row]);
            let (from, to) = match (r.stage, r.status) {
                (Stage::RowToStatus, Some(status)) => {
                    (row, t.theme.http_status(Some(lay.statuses[status].code)))
                }
                _ => (t.theme.text_dim, row),
            };
            let alpha = match hover {
                None => 0.35,
                Some(_) if lit.contains(&index) => 0.8,
                Some(_) => 0.07,
            };
            (r.clone(), from, to, alpha)
        })
        .collect();

    let mut dots = Vec::new();
    let mut bumps: HashMap<usize, f32> = HashMap::new();
    for pulse in &s.pulses {
        let Some(leaf) = s.leaf_of(pulse) else {
            continue;
        };
        let path = flow_layout::particle_path(&lay, leaf, pulse.status);
        let Some(row) = lay.rows.iter().position(|r| r.leaves.contains(&leaf)) else {
            continue;
        };
        if path.is_empty() {
            continue;
        }
        let elapsed = s.elapsed(pulse).as_secs_f32();
        // each ribbon takes the same time, so the row is reached when the first one ends
        let leg = PARTICLE_RUN.as_secs_f32() / path.len() as f32;
        let since_row = elapsed - leg;
        if (0.0..COUNT_BUMP.as_secs_f32()).contains(&since_row) {
            bumps.insert(row, 1.0 - since_row / COUNT_BUMP.as_secs_f32());
        }
        if elapsed >= PARTICLE_RUN.as_secs_f32() {
            continue;
        }
        let ride = |time: f32| {
            let time = time.max(0.0);
            let i = ((time / leg) as usize).min(path.len() - 1);
            bezier(&path[i], ((time - i as f32 * leg) / leg).min(1.0))
        };
        let trail =
            [0.0, 0.03, 0.06, 0.09].map(|back| ride(elapsed - back * PARTICLE_RUN.as_secs_f32()));
        let color = match ((elapsed / leg) as usize, pulse.status) {
            (1, status @ Some(_)) => t.theme.http_status(status),
            _ => method_color(&s.ep(leaf).method, t),
        };
        dots.push((trail.to_vec(), color));
    }

    let shapes = layer(move |origin| {
        let at = |(x, y): (f32, f32)| point(origin.x + px(x), origin.y + px(y));
        let mut ops = Vec::new();
        for (r, from, to, alpha) in &bands {
            if let Some(path) = ribbon(r, at) {
                let fill = linear_gradient(
                    90.,
                    linear_color_stop(fade(*from, *alpha), 0.),
                    linear_color_stop(fade(*to, *alpha), 1.),
                );
                ops.push(Op::Path(path, fill));
            }
        }
        for (trail, color) in &dots {
            comet(trail, 3.0, *color, at, &mut ops);
        }
        ops
    });

    let mut boxes: Vec<AnyElement> = Vec::new();
    if let (true, Some(host), Some(row), Some(status)) = (
        lay.header,
        lay.hosts.first(),
        lay.rows.first(),
        lay.statuses.first(),
    ) {
        let head = |x: f32, width: f32, key: &'static str| {
            div()
                .absolute()
                .left(px(x))
                .top(px(2.0))
                .w(px(width))
                .text_color(t.theme.text_dim)
                .child(s.lang.t(key))
        };
        boxes.push(head(host.x, host.w, "apimap.col.host").into_any_element());
        boxes.push(head(row.x + 4.0, 200.0, "apimap.col.endpoint").into_any_element());
        let calls = head(row.x + row.w - 124.0, 120.0, "apimap.col.calls")
            .flex()
            .justify_end();
        boxes.push(calls.into_any_element());
        boxes.push(head(status.x, status.w, "apimap.col.status").into_any_element());
    }

    for (index, host) in lay.hosts.iter().enumerate() {
        let label = match host.folded {
            0 => host.label.clone(),
            n => s.lang.t("apimap.moreHosts").replace("{n}", &n.to_string()),
        };
        let rows = lay.rows.iter().filter(|row| row.host == index);
        let sent = s.endpoints(rows.flat_map(|row| row.leaves.iter().copied()));
        let calls: usize = sent.iter().map(|ep| ep.count).sum();
        let endpoints = s
            .lang
            .t(plural(sent.len(), "apimap.endpoint", "apimap.endpoints"))
            .replace("{n}", &grouped(sent.len()));
        let slab = div()
            .id(SharedString::from(format!("apimap-host:{}", host.key)))
            .debug_selector(|| format!("apimap-host-{index}"))
            .absolute()
            .left(px(host.x))
            .top(px(host.y))
            .w(px(host.w))
            .h(px(host.h))
            .flex()
            .flex_col()
            .justify_center()
            .px(px(8.0))
            .overflow_hidden()
            .rounded(px(4.0))
            .border_1()
            .border_color(t.theme.border_2)
            .bg(t.surface)
            .opacity(opacity(&host.key))
            .child(
                div()
                    .flex()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(label),
                    )
                    .child(
                        div()
                            .flex_none()
                            .font_family(MONO)
                            .text_color(t.theme.text_2)
                            .child(grouped(calls)),
                    ),
            )
            .when(host.h >= 36.0, |slab| {
                slab.child(
                    div()
                        .truncate()
                        .text_color(t.theme.text_dim)
                        .child(endpoints),
                )
            });
        boxes.push(on_hover_key(slab, &host.key, panel).into_any_element());
    }

    for (index, row) in lay.rows.iter().enumerate() {
        let count = mix(
            t.theme.text_2,
            t.theme.text,
            bumps.get(&index).copied().unwrap_or(0.0),
        );
        let budget = ((row.w - 114.0).max(0.0) / CHAR_W).floor() as usize;
        let el = div()
            .id(SharedString::from(format!("apimap-flow-row:{}", row.key)))
            .debug_selector(|| format!("apimap-flow-row-{index}"))
            .absolute()
            .left(px(row.x))
            .top(px(row.y))
            .w(px(row.w))
            .h(px(row.h))
            .flex()
            .items_center()
            .gap(px(SLOT_GAP))
            .px(px(4.0))
            .overflow_hidden()
            .whitespace_nowrap()
            .font_family(MONO)
            .opacity(opacity(&row.key));
        let el = on_hover_key(el, &row.key, panel);
        let el = if row.more {
            let squares = METHODS
                .iter()
                .filter(|m| row.leaves.iter().any(|&leaf| s.ep(leaf).method == **m))
                .map(|m| method_color(m, t))
                .collect();
            let more = s
                .lang
                .t("apimap.more")
                .replace("{n}", &grouped(row.leaves.len()));
            let mut list: Vec<String> = row
                .leaves
                .iter()
                .take(12)
                .map(|&leaf| format!("{} {}", s.ep(leaf).method, s.lines[leaf].text().0))
                .collect();
            if row.leaves.len() > 12 {
                list.push("…".into());
            }
            if row.leaves.iter().any(|&leaf| s.lines[leaf].batch) {
                list.push(s.lang.t("apimap.batch").into());
            }
            let hover_bg = t.theme.chrome_hover;
            let el = el
                .tooltip(tooltip(&list.join("\n"), t))
                .hover(move |style| style.bg(hover_bg));
            // Folded hosts have no host of their own to open.
            let host = lay
                .hosts
                .get(row.host)
                .filter(|host| host.folded == 0)
                .and_then(|host| host.key.strip_prefix("h:"))
                .map(str::to_owned);
            let el = match host {
                Some(host) => {
                    let panel = panel.clone();
                    el.cursor_pointer().on_click(move |_, _, cx| {
                        let host = host.clone();
                        panel.update(cx, |this, cx| this.focus_host(Some(host), cx));
                    })
                }
                None => el,
            };
            el.child(method_squares(squares, 50.0, t)).child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_color(t.theme.text_dim)
                    .child(more),
            )
        } else {
            let leaf = row.leaves[0];
            let ep = s.ep(leaf);
            let (text, dim) = s.lines[leaf].text();
            let hover_bg = t.theme.chrome_hover;
            on_open(el, &ep.last_request_id, panel)
                .hover(move |style| style.bg(hover_bg))
                .tooltip(tooltip(&s.title(leaf), t))
                .child(method_pill(ep, 50.0, t))
                .child(path_text(&text, dim, budget, t))
        };
        boxes.push(
            el.child(calls_text(row.calls, 40.0, count))
                .into_any_element(),
        );
    }

    let sent = s.endpoints(lay.rows.iter().flat_map(|row| row.leaves.iter().copied()));
    for (index, status) in lay.statuses.iter().enumerate() {
        let same = |code: u16| match status.class_only {
            true => flow_layout::class_of(code) == status.code,
            false => code == status.code,
        };
        let answers = sent.iter().flat_map(|ep| ep.status_counts.iter());
        let answers = answers.filter(|entry| same(entry.0));
        let calls: usize = answers.map(|entry| entry.1).sum();
        let color = t.theme.http_status(Some(status.code));
        let label = match status.code {
            100.. if status.class_only => format!("{}xx", status.code / 100),
            code => status_text(code, s.lang.t("status.held")),
        };
        let slab = div()
            .id(SharedString::from(format!("apimap-status:{}", status.key)))
            .debug_selector(|| format!("apimap-status-{index}"))
            .absolute()
            .left(px(status.x))
            .top(px(status.y))
            .w(px(status.w))
            .h(px(status.h))
            .flex()
            .items_center()
            .justify_between()
            .px(px(6.0))
            .overflow_hidden()
            .rounded(px(4.0))
            .bg(fade(color, 0.14))
            .border_1()
            .border_color(fade(color, 0.5))
            .font_family(MONO)
            .opacity(opacity(&status.key))
            .child(
                div()
                    .font_weight(FontWeight::BOLD)
                    .text_color(color)
                    .child(label),
            )
            .child(div().text_color(t.theme.text_2).child(grouped(calls)));
        boxes.push(on_hover_key(slab, &status.key, panel).into_any_element());
    }

    div()
        .id("apimap-flow")
        .size_full()
        .overflow_y_scroll()
        .track_scroll(&s.scroll)
        .child(
            div()
                .relative()
                .w(px(w))
                .h(px(h))
                .child(shapes)
                .children(boxes),
        )
        .into_any_element()
}

// ── View ────────────────────────────────────────────────────────────────────

/// How the map draws the site.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MapView {
    /// Site, host and path branches down to one row per endpoint.
    Tree,
    /// Ribbons from host to endpoint to status code, as thick as the calls.
    #[default]
    Flow,
}

impl MapView {
    /// The value the host stores.
    pub fn as_str(self) -> &'static str {
        match self {
            MapView::Tree => "tree",
            MapView::Flow => "flow",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "tree" => Some(MapView::Tree),
            "flow" => Some(MapView::Flow),
            _ => None,
        }
    }
}

/// What the panel asks of the rest of the app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiMapEvent {
    /// Open this request's detail (`openDetail` in the component).
    OpenRequest(String),
    /// The user switched the view; the host keeps it for next time.
    ViewChanged(MapView),
    /// The user toggled "hide static"; the host keeps it for next time.
    HideStaticChanged(bool),
}

/// One call on its way across the map.
#[derive(Clone, Debug)]
struct Pulse {
    key: String,
    /// What the call does, where that has a line of its own.
    operation: Option<String>,
    status: Option<u16>,
    start: Instant,
}

pub struct ApiMapPanel {
    store: Arc<Mutex<TrafficStore>>,
    /// Every endpoint seen so far, also those whose requests left the capture.
    map: EndpointMap,
    /// The map with value siblings folded, every endpoint; rebuilt by [`Self::refresh`].
    folded: Folded,
    /// Most-called first; rebuilt by [`Self::refresh`].
    endpoints: Vec<ApiEndpoint>,
    /// The domain chosen in the select.
    picked: Option<String>,
    view: MapView,
    /// Tree nodes the user opened (true) or folded (false), by node key.
    overrides: HashMap<String, bool>,
    /// Hide static-asset and data-json endpoints (`_next/data/*.json` and the
    /// like), so only real API endpoints show. On unless the user turned it off.
    hide_static: bool,
    /// The host a Flow "N+" row opened: only its endpoints show, every one of them.
    flow_host: Option<String>,
    /// Key of the Flow node under the pointer.
    hover: Option<String>,
    /// Calls being animated, oldest first.
    pulses: Vec<Pulse>,
    /// The first refresh takes in what was captured before the panel existed, unanimated.
    primed: bool,
    /// Traffic came in since the answers were last read for their shapes. They are read
    /// when the panel draws, so a closed panel parses no body.
    unread: bool,
    tree_scroll: ScrollHandle,
    menu_open: bool,
    lang: Lang,
    theme_mode: ThemeMode,
}

impl EventEmitter<ApiMapEvent> for ApiMapPanel {}

impl ApiMapPanel {
    pub fn new(
        store: Arc<Mutex<TrafficStore>>,
        view: MapView,
        hide_static: bool,
        lang: Lang,
        theme_mode: ThemeMode,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut panel = Self {
            store,
            map: EndpointMap::folding(),
            folded: Folded::default(),
            endpoints: Vec::new(),
            picked: None,
            view,
            hide_static,
            overrides: HashMap::new(),
            flow_host: None,
            hover: None,
            pulses: Vec::new(),
            primed: false,
            unread: false,
            tree_scroll: ScrollHandle::new(),
            menu_open: false,
            lang,
            theme_mode,
        };
        panel.refresh(cx);
        panel
    }

    /// Every endpoint the map holds, over all domains: the panel chip's number.
    pub fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }

    /// Read the capture store again. The host calls this when traffic arrives.
    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        // A poisoned lock means a capture thread died mid-write: keep what is shown.
        let Ok(store) = self.store.lock() else {
            return;
        };
        let mut arrivals = self.map.apply(&store);
        drop(store);
        self.unread = true;
        self.rebuild();
        for arrival in &mut arrivals {
            arrival.key = self.folded.key_of(&arrival.key).to_owned();
        }
        if std::mem::replace(&mut self.primed, true) {
            self.launch(arrivals);
        }
        cx.notify();
    }

    /// Fold the map again. A row that folded while shown keeps its pulses and the
    /// pointer on it.
    fn rebuild(&mut self) {
        self.folded = self.map.folded();
        self.endpoints = self.sorted_endpoints();
        let folded = &self.folded;
        let moved = |key: &mut String| *key = folded.key_of(key).to_owned();
        self.pulses
            .iter_mut()
            .for_each(|pulse| moved(&mut pulse.key));
        self.hover.iter_mut().for_each(moved);
    }

    /// Read the new answers for their shapes ([`EndpointMap::read_shapes`]) and fold
    /// again when one changed. Called when the panel draws.
    /// Whether answers are left for the next frame ([`EndpointMap::more_to_read`]).
    fn read_shapes(&mut self) -> bool {
        if !std::mem::take(&mut self.unread) {
            return false;
        }
        let Ok(store) = self.store.lock() else {
            return false;
        };
        let changed = self.map.read_shapes(&store);
        drop(store);
        if changed {
            self.rebuild();
        }
        self.unread = self.map.more_to_read();
        self.unread
    }

    /// The map's endpoints, most-called first, with the static/data-asset ones
    /// dropped while "hide static" is on so only real API endpoints show.
    fn sorted_endpoints(&self) -> Vec<ApiEndpoint> {
        let mut endpoints = self.folded.endpoints.clone();
        if self.hide_static {
            endpoints.retain(|endpoint| !self.folded.is_noise(endpoint));
        }
        endpoints
    }

    /// Flip "hide static", tell the host to remember it, and rebuild the map.
    pub fn toggle_hide_static(&mut self, cx: &mut Context<Self>) {
        self.set_hide_static(!self.hide_static, cx);
    }

    /// Set "hide static" to `on`, remembering and rebuilding only on a change.
    pub fn set_hide_static(&mut self, on: bool, cx: &mut Context<Self>) {
        if self.hide_static == on {
            return;
        }
        self.hide_static = on;
        cx.emit(ApiMapEvent::HideStaticChanged(on));
        self.refresh(cx);
    }

    /// Start a pulse or particle for each new call on the site shown.
    fn launch(&mut self, arrivals: Vec<Arrival>) {
        let (run, cap) = match self.view {
            MapView::Tree => (PULSE_RUN, MAX_PULSES),
            MapView::Flow => (PARTICLE_RUN, MAX_PARTICLES),
        };
        let domain = self.current_domain();
        let now = Instant::now();
        // refreshes come in while the panel is hidden too, and only a render prunes otherwise
        self.prune(now);
        for arrival in arrivals {
            let shown = self.endpoints.iter().any(|ep| {
                ep.key == arrival.key && domain.as_deref() == Some(domain_of(ep).as_str())
            });
            let operation = self.map.operation(&arrival.request_id);
            let age = |pulse: &Pulse| now.saturating_duration_since(pulse.start);
            let flying = self.pulses.iter().filter(|p| age(p) < run).count();
            // a call made while the last one is still in its first half rides with it
            let same = |p: &Pulse| p.key == arrival.key && p.operation.as_deref() == operation;
            let merged = self.pulses.iter().any(|p| same(p) && age(p) < run / 2);
            if shown && !merged && flying < cap {
                self.pulses.push(Pulse {
                    operation: operation.map(str::to_owned),
                    key: arrival.key,
                    status: arrival.status,
                    start: now,
                });
            }
        }
    }

    /// Drop the pulses that are done moving.
    fn prune(&mut self, now: Instant) {
        let life = match self.view {
            MapView::Tree => PULSE_RUN + PULSE_FLASH,
            MapView::Flow => PARTICLE_RUN + COUNT_BUMP,
        };
        self.pulses
            .retain(|pulse| now.saturating_duration_since(pulse.start) < life);
    }

    fn current_domain(&self) -> Option<String> {
        pick_domain(self.picked.as_deref(), &domains(&self.endpoints)).map(str::to_owned)
    }

    /// The select's `onChange`: it fires only when the value changes, so choosing the
    /// domain already shown keeps its folds.
    pub fn select_domain(&mut self, domain: &str, cx: &mut Context<Self>) {
        self.menu_open = false;
        if self.current_domain().as_deref() != Some(domain) {
            self.picked = Some(domain.to_owned());
            self.overrides.clear();
            self.flow_host = None;
            self.pulses.clear();
            self.hover = None;
        }
        cx.notify();
    }

    pub fn set_view(&mut self, view: MapView, cx: &mut Context<Self>) {
        if self.view == view {
            return;
        }
        self.view = view;
        self.hover = None;
        cx.emit(ApiMapEvent::ViewChanged(view));
        cx.notify();
    }

    /// Show only `host` in Flow, all its endpoints (a "N+" row was clicked), or every
    /// host again with `None`.
    fn focus_host(&mut self, host: Option<String>, cx: &mut Context<Self>) {
        self.flow_host = host;
        self.hover = None;
        cx.notify();
    }

    /// Open (`true`) or fold a tree node, and keep it so until the domain changes.
    fn toggle_node(&mut self, key: &str, open: bool, cx: &mut Context<Self>) {
        self.overrides.insert(key.to_owned(), open);
        cx.notify();
    }

    fn set_hover(&mut self, key: &str, hovered: bool, cx: &mut Context<Self>) {
        if hovered {
            self.hover = Some(key.to_owned());
        } else if self.hover.as_deref() == Some(key) {
            // Only the node being left clears it: GPUI may report the node entered
            // before the one left.
            self.hover = None;
        } else {
            return;
        }
        cx.notify();
    }

    fn open_request(&mut self, id: &str, cx: &mut Context<Self>) {
        // the entry may have scrolled out of the 500-row ring buffer
        let known = self.store.lock().is_ok_and(|store| store.get(id).is_some());
        if known {
            cx.emit(ApiMapEvent::OpenRequest(id.to_owned()));
        }
    }

    /// Open or close the domain list.
    pub fn toggle_menu(&mut self, cx: &mut Context<Self>) {
        self.menu_open = !self.menu_open;
        cx.notify();
    }

    /// Stands in for the native `<select>`: the current domain, and the list under it
    /// while open.
    fn domain_select(
        &self,
        domains: &[(String, usize)],
        domain: &str,
        t: &Tokens,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let option_label = |(name, count): &(String, usize)| format!("{name} ({count})");
        let current = domains
            .iter()
            .find(|(name, _)| name == domain)
            .map(option_label)
            .unwrap_or_default();
        let select = div()
            .id("apimap-domain")
            .debug_selector(|| "apimap-domain".into())
            .relative()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(4.0))
            .max_w(px(260.0))
            .h(px(19.0))
            .px(px(4.0))
            .bg(t.surface)
            .text_color(t.theme.text)
            .border_1()
            .border_color(t.theme.border_2)
            .rounded(px(4.0))
            .cursor_pointer()
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.toggle_menu(cx)))
            .child(
                // A select clips an over-long value at its edge, with no ellipsis.
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .child(current),
            )
            .child(div().flex_none().text_color(t.theme.text_dim).child("▾"));
        if !self.menu_open {
            return select;
        }

        let hover = t.theme.chrome_hover;
        let options = domains.iter().enumerate().map(|(index, option)| {
            let name = option.0.clone();
            div()
                .id(("apimap-domain-option", index))
                .debug_selector(|| format!("apimap-domain-option-{index}"))
                .flex()
                .gap(px(4.0))
                .px(px(8.0))
                .py(px(3.0))
                .whitespace_nowrap()
                .cursor_pointer()
                .hover(move |style| style.bg(hover))
                .on_click(
                    cx.listener(move |this, _: &ClickEvent, _, cx| this.select_domain(&name, cx)),
                )
                .child(
                    div()
                        .w(px(10.0))
                        .flex_none()
                        .text_color(t.accent_text)
                        .when(option.0 == domain, |mark| mark.child("✓")),
                )
                .child(option_label(option))
        });
        let menu = div()
            .id("apimap-domain-menu")
            .absolute()
            .top(relative(1.0))
            .mt(px(2.0))
            .left_0()
            .min_w(relative(1.0))
            .max_h(px(240.0))
            .overflow_y_scroll()
            .py(px(4.0))
            .rounded(px(6.0))
            .bg(t.surface)
            .border_1()
            .border_color(t.theme.border)
            .shadow(vec![BoxShadow {
                color: t.shadow.into(),
                offset: point(px(0.0), px(4.0)),
                blur_radius: px(16.0),
                spread_radius: px(0.0),
                inset: false,
            }])
            .text_color(t.theme.text)
            // The map under the list must not take its clicks.
            .occlude()
            // A click outside closes the list and goes no further, as with a native popup.
            .on_mouse_down_out(cx.listener(|this, event: &MouseDownEvent, _, cx| {
                if event.button == MouseButton::Left {
                    this.menu_open = false;
                    cx.notify();
                }
                cx.stop_propagation();
            }))
            .children(options);
        select.child(deferred(menu).with_priority(1))
    }

    /// The "정적 숨기기" toggle: hides static/data-asset endpoints when on.
    fn hide_static_toggle(&self, t: &Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let on = self.hide_static;
        let (hover, text) = (t.theme.chrome_hover, t.theme.text);
        div()
            .id("apimap-hide-static")
            .debug_selector(|| "apimap-hide-static".into())
            .flex()
            .flex_none()
            .items_center()
            .h(px(19.0))
            .px(px(8.0))
            .rounded(px(4.0))
            .border_1()
            .border_color(t.theme.border_2)
            .cursor_pointer()
            .when(on, |button| button.bg(t.theme.surface_3).text_color(text))
            .when(!on, |button| {
                button
                    .text_color(t.theme.text_dim)
                    .hover(move |style| style.bg(hover).text_color(text))
            })
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.toggle_hide_static(cx)))
            .child(self.lang.t("apimap.hideStatic"))
    }

    /// The Tree and Flow buttons at the toolbar's right.
    fn view_toggle(&self, t: &Tokens, cx: &mut Context<Self>) -> Div {
        let button = |view: MapView, label: &'static str| {
            let on = self.view == view;
            let (hover, text) = (t.theme.chrome_hover, t.theme.text);
            div()
                .id(SharedString::from(format!("apimap-view-{}", view.as_str())))
                .debug_selector(|| format!("apimap-view-{}", view.as_str()))
                .px(px(8.0))
                .h_full()
                .flex()
                .items_center()
                .cursor_pointer()
                .when(on, |button| button.bg(t.theme.surface_3).text_color(text))
                .when(!on, |button| {
                    button
                        .text_color(t.theme.text_dim)
                        .hover(move |style| style.bg(hover).text_color(text))
                })
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.set_view(view, cx)))
                .child(self.lang.t(label))
        };
        div()
            .flex()
            .flex_none()
            .h(px(19.0))
            .overflow_hidden()
            .rounded(px(4.0))
            .border_1()
            .border_color(t.theme.border_2)
            .child(button(MapView::Flow, "apimap.view.flow"))
            .child(button(MapView::Tree, "apimap.view.tree"))
    }
}

impl Render for ApiMapPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = Tokens::resolve(self.theme_mode, window);
        if self.read_shapes() {
            window.request_animation_frame();
        }
        let now = Instant::now();
        self.prune(now);
        // frames only while something moves: an idle map draws none
        if !self.pulses.is_empty() {
            window.request_animation_frame();
        }
        let domains = domains(&self.endpoints);
        // What "hide static" keeps out, said in one line so nothing goes silently.
        let all: &[ApiEndpoint] = if self.hide_static {
            &self.folded.endpoints
        } else {
            &[]
        };
        let noise = |endpoint: &ApiEndpoint| self.folded.is_noise(endpoint);
        let hidden_text = |n: usize| {
            self.lang
                .t("apimap.hiddenStatic")
                .replace("{n}", &grouped(n))
        };
        let Some(domain) = pick_domain(self.picked.as_deref(), &domains) else {
            let hidden = all.iter().filter(|endpoint| noise(endpoint)).count();
            // `.panel-empty`
            return div()
                .debug_selector(|| "apimap-empty".into())
                .px(px(12.0))
                .py(px(24.0))
                .text_center()
                .text_size(px(11.0))
                // `line-height: normal` of the system font at 11px.
                .line_height(px(13.0))
                .text_color(t.theme.text_dim)
                .child(self.lang.t("apimap.empty"))
                .when(hidden > 0, |empty| {
                    empty.child(
                        div()
                            .debug_selector(|| "apimap-hidden".into())
                            .child(hidden_text(hidden)),
                    )
                });
        };
        let hidden = hidden_count(all, domain, noise);
        let groups = hosts(&self.endpoints, domain);
        let calls: usize = groups.iter().map(|group| group.hits).sum();
        let eps = groups.iter().flat_map(|group| group.eps.iter());
        let eps: Vec<ApiEndpoint> = eps.map(|ep| (*ep).clone()).collect();
        let lines = lines_of(&eps);
        let operations = lines.iter().filter(|line| line.operation.is_some());
        let operations = operations.count();
        let chip = |text: String| {
            div()
                .flex_none()
                .px(px(6.0))
                .rounded(px(4.0))
                .bg(t.theme.surface_2)
                .text_color(t.theme.text_2)
                .child(text)
        };
        let hosts_text = self
            .lang
            .t(plural(groups.len(), "apimap.host", "apimap.hosts"))
            .replace("{n}", &grouped(groups.len()));
        let calls_text = self
            .lang
            .t(plural(calls, "apimap.call", "apimap.calls"))
            .replace("{n}", &grouped(calls));
        let legend = METHODS.into_iter().map(|method| {
            div()
                .flex()
                .items_center()
                .gap(px(4.0))
                .child(
                    div()
                        .size(px(8.0))
                        .rounded(px(2.0))
                        .bg(method_color(method, &t)),
                )
                .child(method)
        });
        // `.panel-toolbar`
        let toolbar =
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(px(8.0))
                .px(px(10.0))
                .py(px(6.0))
                .border_b_1()
                .border_color(t.theme.border)
                .text_size(px(11.0))
                .line_height(px(13.0))
                .child(self.domain_select(&domains, domain, &t, cx))
                .child(chip(hosts_text))
                .when(operations > 0, |bar| {
                    let text = operations_text(operations, self.lang);
                    bar.child(chip(text).debug_selector(|| "apimap-operations".into()))
                })
                .child(chip(calls_text))
                .when(hidden > 0, |bar| {
                    bar.child(chip(hidden_text(hidden)).debug_selector(|| "apimap-hidden".into()))
                })
                .when_some(
                    self.flow_host
                        .clone()
                        .filter(|_| self.view == MapView::Flow),
                    |bar, host| {
                        let hover_bg = t.theme.chrome_hover;
                        bar.child(
                            div()
                                .id("apimap-focus")
                                .debug_selector(|| "apimap-focus".into())
                                .flex()
                                .flex_none()
                                .items_center()
                                .gap(px(6.0))
                                .px(px(6.0))
                                .rounded(px(4.0))
                                .border_1()
                                .border_color(t.theme.border_2)
                                .cursor_pointer()
                                .hover(move |style| style.bg(hover_bg))
                                .child(host)
                                .child("✕")
                                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.focus_host(None, cx)
                                })),
                        )
                    },
                )
                // `margin-left: auto` on the legend. Taffy drops the row's gaps once an
                // item has an auto margin, so a spacer pushes the legend right instead.
                .child(div().flex_1())
                .child(
                    div()
                        .debug_selector(|| "apimap-legend".into())
                        .flex()
                        .flex_none()
                        .gap(px(10.0))
                        .opacity(0.6)
                        .children(legend),
                )
                .child(self.hide_static_toggle(&t, cx))
                .child(self.view_toggle(&t, cx));

        let scene = Scene {
            view: self.view,
            domain: domain.to_owned(),
            eps,
            lines,
            overrides: self.overrides.clone(),
            flow_host: self.flow_host.clone(),
            hover: self.hover.clone(),
            pulses: self.pulses.clone(),
            now,
            scroll: self.tree_scroll.clone(),
            tokens: t,
            lang: self.lang,
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .text_color(t.theme.text)
            .child(toolbar)
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .overflow_hidden()
                    .child(map(scene, cx.entity())),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rever_core::traffic::RequestPatch;

    fn endpoint(method: &str, origin: &str, path: &str, count: usize) -> ApiEndpoint {
        ApiEndpoint {
            key: format!("{method} {origin}{path}"),
            origin: origin.into(),
            path: path.into(),
            method: method.into(),
            count,
            last_request_id: format!("last:{method} {path}"),
            ..ApiEndpoint::default()
        }
    }

    /// Requests in arrival order: (id, method, URL, resource type, status).
    fn store_of(requests: &[(&str, &str, &str, &str, Option<u16>)]) -> TrafficStore {
        let mut store = TrafficStore::default();
        for (index, (id, method, url, kind, status)) in requests.iter().enumerate() {
            let patch = RequestPatch {
                request_id: (*id).into(),
                url: Some((*url).into()),
                method: Some((*method).into()),
                resource_type: Some((*kind).into()),
                status: *status,
                ..RequestPatch::default()
            };
            store.upsert(patch, 1_000 + index as u64);
        }
        store
    }

    fn keys(endpoints: &[ApiEndpoint]) -> Vec<&str> {
        endpoints.iter().map(|ep| ep.key.as_str()).collect()
    }

    // ── colors and text ─────────────────────────────────────────────────────

    #[test]
    fn each_method_has_fixed_color_and_unknown_method_uses_dim_text() {
        let t = Tokens::light();
        assert_eq!(method_color("GET", &t), rgb(0x1f9d55));
        assert_eq!(method_color("POST", &t), rgb(0xc2691a));
        assert_eq!(method_color("PUT", &t), rgb(0x2f6fed));
        assert_eq!(method_color("PATCH", &t), rgb(0x8b5cf6));
        assert_eq!(method_color("DELETE", &t), rgb(0xe5484d));
        assert_eq!(method_color("OPTIONS", &t), t.theme.text_dim);
        // The table is keyed by the exact method string.
        assert_eq!(method_color("get", &t), t.theme.text_dim);
        assert_eq!(method_color("", &Tokens::dark()), Theme::dark().text_dim);
    }

    #[test]
    fn long_text_keeps_only_its_tail_after_ellipsis() {
        assert_eq!(clip("/v1/users", 26), "/v1/users");
        let exact = "a".repeat(26);
        assert_eq!(clip(&exact, 26), exact);
        let clipped = clip("/v1/recommendations/personalized/for-you/today", 26);
        assert_eq!(clipped, "…ersonalized/for-you/today");
        assert_eq!(clipped.chars().count(), 26);
        assert_eq!(clip("abcdef", 3), "…ef");
        assert_eq!(clip("😀😀😀😀", 3), "…😀😀");
        assert_eq!(clip("abc", 0), "…");
        assert_eq!(clip("", 24), "");
    }

    #[test]
    fn large_counts_get_thousands_separators() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_000), "1,000");
        assert_eq!(grouped(1_234_567), "1,234,567");
    }

    #[test]
    fn view_names_round_trip_and_unknown_names_are_none() {
        for view in [MapView::Tree, MapView::Flow] {
            assert_eq!(MapView::parse(view.as_str()), Some(view));
        }
        assert_eq!(MapView::parse("ring"), None);
        assert_eq!(MapView::default(), MapView::Flow);
    }

    #[test]
    fn along_measures_the_chain_by_length() {
        let straight = |from: (f32, f32), to: (f32, f32)| -> Cubic {
            let at = |k: f32| (from.0 + (to.0 - from.0) * k, from.1 + (to.1 - from.1) * k);
            [from, at(1.0 / 3.0), at(2.0 / 3.0), to]
        };
        // ten long, then thirty long: a quarter of the way is still on the first
        let chain = [
            straight((0.0, 0.0), (10.0, 0.0)),
            straight((10.0, 0.0), (40.0, 0.0)),
        ];
        let near = |a: Option<(f32, f32)>, b: (f32, f32)| {
            a.is_some_and(|a| (a.0 - b.0).abs() < 1e-3 && (a.1 - b.1).abs() < 1e-3)
        };
        assert!(near(along(&chain, 0.0), (0.0, 0.0)));
        assert!(near(along(&chain, 0.25), (10.0, 0.0)));
        assert!(near(along(&chain, 0.5), (20.0, 0.0)));
        assert!(near(along(&chain, 1.0), (40.0, 0.0)));
        assert!(near(along(&chain, 7.0), (40.0, 0.0)));
        assert_eq!(along(&[], 0.5), None);
    }

    // ── host and domain ─────────────────────────────────────────────────────

    #[test]
    fn uses_host_as_is_when_present() {
        let ep = ApiEndpoint {
            host: "api.example.com".into(),
            origin: "https://other.test:8443".into(),
            ..ApiEndpoint::default()
        };
        assert_eq!(host_of(&ep), "api.example.com");
    }

    #[test]
    fn without_host_strips_scheme_and_keeps_port() {
        let from = |origin: &str| host_of(&endpoint("GET", origin, "/", 1));
        assert_eq!(from("https://api.example.com"), "api.example.com");
        assert_eq!(from("http://127.0.0.1:8777"), "127.0.0.1:8777");
        assert_eq!(from("https://shop.co.kr:8443"), "shop.co.kr:8443");
        assert_eq!(from("http://[::1]:3000"), "[::1]:3000");
        // Only http and https are stripped.
        assert_eq!(from("ws://a.test:9"), "ws://a.test:9");
        assert_eq!(from("null"), "null");
        assert_eq!(from(""), "");
    }

    #[test]
    fn ports_of_one_machine_are_separate_hosts_of_localhost() {
        let endpoints = vec![
            endpoint("GET", "http://127.0.0.1:8777", "/a", 1),
            endpoint("GET", "http://127.0.0.1:8779", "/b", 1),
            endpoint("GET", "http://localhost:3000", "/c", 1),
            endpoint("GET", "http://10.0.0.5:80", "/d", 1),
        ];
        assert_eq!(
            domains(&endpoints),
            [("localhost".to_owned(), 3), ("10.0.0.5".to_owned(), 1)]
        );
        let hosts: Vec<String> = hosts(&endpoints, "localhost")
            .into_iter()
            .map(|group| group.host)
            .collect();
        assert_eq!(
            hosts,
            ["127.0.0.1:8777", "127.0.0.1:8779", "localhost:3000"]
        );
    }

    // ── endpoints from the store ────────────────────────────────────────────

    #[test]
    fn groups_requests_by_method_origin_and_path_template() {
        let store = store_of(&[
            (
                "r1",
                "GET",
                "https://api.example.com/users/12",
                "Fetch",
                Some(200),
            ),
            (
                "r2",
                "GET",
                "https://api.example.com/users/34?full=1",
                "XHR",
                Some(404),
            ),
            (
                "r3",
                "POST",
                "https://api.example.com/users/12",
                "Fetch",
                Some(201),
            ),
        ]);
        let endpoints = endpoints_of(&store);
        assert_eq!(
            endpoints,
            vec![
                ApiEndpoint {
                    key: "GET https://api.example.com/users/:id".into(),
                    origin: "https://api.example.com".into(),
                    host: String::new(),
                    path: "/users/:id".into(),
                    method: "GET".into(),
                    kind: CallKind::Call,
                    count: 2,
                    last_request_id: "r2".into(),
                    last_seen: 1_001,
                    statuses: vec![200, 404],
                    status_counts: vec![(200, 1), (404, 1)],
                    auth: false,
                    operations: Vec::new(),
                    words_are_names: false,
                },
                ApiEndpoint {
                    key: "POST https://api.example.com/users/:id".into(),
                    origin: "https://api.example.com".into(),
                    host: String::new(),
                    path: "/users/:id".into(),
                    method: "POST".into(),
                    kind: CallKind::Call,
                    count: 1,
                    last_request_id: "r3".into(),
                    last_seen: 1_002,
                    statuses: vec![201],
                    status_counts: vec![(201, 1)],
                    auth: false,
                    operations: Vec::new(),
                    words_are_names: false,
                },
            ]
        );
    }

    #[test]
    fn map_hidden_rows_include_framework_paths_preflights_and_api_json() {
        let folded = Folded::default();
        for (method, path) in [
            ("GET", "/_next"),
            ("GET", "/_next/image"),
            ("options", "/api/cart"),
            ("GET", "/api/cart.JSON?q=1"),
            ("GET", "/bundle.JS#part"),
        ] {
            assert!(
                folded.is_noise(&endpoint(method, "https://a.test", path, 1)),
                "{path}"
            );
        }
        assert!(!folded.is_noise(&endpoint("GET", "https://a.test", "/api/cart?file=a.js", 1)));
        // A guess that only ever answered 404 is no endpoint. One other answer makes it one.
        let answered = |statuses: &[u16]| ApiEndpoint {
            statuses: statuses.to_vec(),
            ..endpoint("GET", "https://a.test", "/api/admin", 1)
        };
        assert!(folded.is_noise(&answered(&[404])));
        for statuses in [&[404, 200][..], &[401], &[405], &[500], &[]] {
            assert!(!folded.is_noise(&answered(statuses)), "{statuses:?}");
        }
    }

    #[test]
    fn excludes_non_xhr_fetch_requests_and_unparsable_urls() {
        let store = store_of(&[
            ("r1", "GET", "https://a.test/", "Document", Some(200)),
            ("r2", "GET", "https://a.test/app.js", "Script", Some(200)),
            ("r3", "GET", "not a url", "Fetch", Some(200)),
            ("r4", "GET", "https://a.test/api", "Fetch", Some(200)),
            ("r5", "GET", "https://a.test/pending", "Fetch", None),
        ]);
        assert_eq!(keys(&endpoints_of(&store)), ["GET https://a.test/api"]);
        assert!(endpoints_of(&TrafficStore::default()).is_empty());
    }

    #[test]
    fn ordered_by_call_count_with_first_seen_first_on_tie() {
        let store = store_of(&[
            ("r1", "GET", "https://a.test/first", "Fetch", Some(200)),
            ("r2", "GET", "https://a.test/second", "Fetch", Some(200)),
            ("r3", "GET", "https://a.test/busy", "Fetch", Some(200)),
            ("r4", "GET", "https://a.test/busy", "Fetch", Some(200)),
            // Seen again last, and still behind `first`: the order must not follow
            // whichever endpoint was called most recently.
            ("r5", "GET", "https://a.test/third", "Fetch", Some(200)),
        ]);
        assert_eq!(
            keys(&endpoints_of(&store)),
            [
                "GET https://a.test/busy",
                "GET https://a.test/first",
                "GET https://a.test/second",
                "GET https://a.test/third",
            ]
        );
    }

    #[test]
    fn status_codes_are_kept_once_each_in_first_seen_order() {
        let store = store_of(&[
            ("r1", "GET", "https://a.test/x", "Fetch", Some(500)),
            ("r2", "GET", "https://a.test/x", "Fetch", Some(200)),
            ("r3", "GET", "https://a.test/x", "Fetch", Some(500)),
        ]);
        let endpoints = endpoints_of(&store);
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].statuses, [500, 200]);
        assert_eq!(endpoints[0].status_counts, [(500, 2), (200, 1)]);
        assert_eq!(endpoints[0].count, 3);
        assert_eq!(endpoints[0].last_request_id, "r3");
    }

    #[test]
    fn an_uncapped_map_keeps_every_endpoint() {
        let urls: Vec<String> = (0..=MAX_ENDPOINTS)
            .map(|n| format!("https://a.test/item-{n}"))
            .collect();
        let requests: Vec<(&str, &str, &str, &str, Option<u16>)> = urls
            .iter()
            .map(|url| (url.as_str(), "GET", url.as_str(), "Fetch", Some(200)))
            .collect();
        let mut map = EndpointMap::uncapped();
        map.apply(&store_of(&requests));
        assert_eq!(map.sorted().len(), MAX_ENDPOINTS + 1);
    }

    #[test]
    fn keeps_at_most_300_endpoints_dropping_least_recently_seen_first() {
        let urls: Vec<String> = (0..=MAX_ENDPOINTS)
            .map(|n| format!("https://a.test/item-{n}"))
            .collect();
        let requests: Vec<(&str, &str, &str, &str, Option<u16>)> = urls
            .iter()
            .map(|url| (url.as_str(), "GET", url.as_str(), "Fetch", Some(200)))
            .collect();
        let mut store = store_of(&requests);
        // The oldest endpoint went when the 301st arrived. Called again, it is a new
        // endpoint, and now the second oldest goes.
        let again = RequestPatch {
            request_id: "again".into(),
            url: Some("https://a.test/item-0".into()),
            method: Some("GET".into()),
            resource_type: Some("Fetch".into()),
            status: Some(200),
            ..RequestPatch::default()
        };
        store.upsert(again, 9_000);
        let endpoints = endpoints_of(&store);
        assert_eq!(endpoints.len(), MAX_ENDPOINTS);
        let all = keys(&endpoints);
        // What the renderer's store holds after the same events (run under bun): the
        // returning endpoint starts over at one call, behind the others.
        assert_eq!(all.first(), Some(&"GET https://a.test/item-2"));
        assert_eq!(all.last(), Some(&"GET https://a.test/item-0"));
        assert_eq!(endpoints.last().map(|ep| ep.count), Some(1));
        assert_eq!(
            endpoints.last().map(|ep| ep.last_request_id.as_str()),
            Some("again")
        );
        assert!(!all.contains(&"GET https://a.test/item-1"));
        assert!(all.contains(&"GET https://a.test/item-300"));

        // Exactly the limit: nothing is dropped.
        let store = store_of(&requests[..MAX_ENDPOINTS]);
        assert_eq!(endpoints_of(&store).len(), MAX_ENDPOINTS);
    }

    #[test]
    fn marks_auth_on_paths_that_look_like_login_flow() {
        let store = store_of(&[
            (
                "r1",
                "POST",
                "https://a.test/oauth/token",
                "Fetch",
                Some(200),
            ),
            ("r2", "POST", "https://a.test/api/Login", "Fetch", Some(200)),
            (
                "r3",
                "GET",
                "https://a.test/v1/SESSION/refresh",
                "Fetch",
                Some(200),
            ),
            ("r4", "GET", "https://a.test/authors", "Fetch", Some(200)),
            ("r5", "GET", "https://a.test/products", "Fetch", Some(200)),
            // The hint is looked for in the path, not in the query or the host.
            (
                "r6",
                "GET",
                "https://auth.test/items?token=1",
                "Fetch",
                Some(200),
            ),
        ]);
        let auth: Vec<(String, bool)> = endpoints_of(&store)
            .into_iter()
            .map(|ep| (ep.path, ep.auth))
            .collect();
        assert_eq!(
            auth,
            [
                ("/oauth/token".to_owned(), true),
                ("/api/Login".to_owned(), true),
                ("/v1/SESSION/refresh".to_owned(), true),
                // "authors" contains "auth": the component's pattern is a substring match.
                ("/authors".to_owned(), true),
                ("/products".to_owned(), false),
                ("/items".to_owned(), false),
            ]
        );
    }

    #[test]
    fn endpoints_seen_in_same_millisecond_drop_earliest_inserted_first() {
        let mut store = TrafficStore::default();
        for n in 0..MAX_ENDPOINTS + 2 {
            store.upsert(
                fetch(&format!("r{n}"), &format!("https://a.test/item-{n}")),
                5,
            );
        }
        let endpoints = endpoints_of(&store);
        // bun: 300 left, from the third to the last.
        assert_eq!(endpoints.len(), MAX_ENDPOINTS);
        let all = keys(&endpoints);
        assert_eq!(all.first(), Some(&"GET https://a.test/item-2"));
        assert_eq!(all.last(), Some(&"GET https://a.test/item-301"));
    }

    /// A call that has no answer yet.
    fn asked(id: &str, url: &str) -> RequestPatch {
        RequestPatch {
            request_id: id.into(),
            url: Some(url.into()),
            method: Some("GET".into()),
            resource_type: Some("Fetch".into()),
            ..RequestPatch::default()
        }
    }

    fn fetch(id: &str, url: &str) -> RequestPatch {
        RequestPatch {
            status: Some(200),
            ..asked(id, url)
        }
    }

    fn status(id: &str, status: u16) -> RequestPatch {
        RequestPatch {
            request_id: id.into(),
            status: Some(status),
            ..RequestPatch::default()
        }
    }

    fn posted(id: &str, url: &str, body: &str) -> RequestPatch {
        RequestPatch {
            method: Some("POST".into()),
            request_post_data: Some(body.into()),
            ..fetch(id, url)
        }
    }

    const GQL: &str = "https://gql.a.test/gql";

    /// A call, a batch of two, a call that failed and one without a name.
    fn four_calls() -> TrafficStore {
        let mut store = TrafficStore::default();
        let batch = r#"[{"operationName":"Shell"},{"operationName":"Live"}]"#;
        store.upsert(posted("1", GQL, r#"{"operationName":"Shell"}"#), 1);
        store.upsert(posted("2", GQL, batch), 2);
        let failed = RequestPatch {
            status: Some(500),
            ..posted("3", GQL, r#"{"operationName":"Live"}"#)
        };
        store.upsert(failed, 3);
        store.upsert(posted("4", GQL, r#"{"id":"41f0"}"#), 4);
        store
    }

    type Shown<'a> = (Option<&'a str>, usize, &'a str, &'a [(u16, usize)]);

    fn shown(lines: &[(Option<String>, ApiEndpoint)]) -> Vec<Shown<'_>> {
        let line = lines.iter().map(|(name, ep)| {
            let counts = ep.status_counts.as_slice();
            (
                name.as_deref(),
                ep.count,
                ep.last_request_id.as_str(),
                counts,
            )
        });
        line.collect()
    }

    #[test]
    fn an_address_that_takes_many_has_a_line_for_each_operation() {
        let mut store = four_calls();
        let mut map = EndpointMap::folding();
        map.apply(&store);
        let eps = map.folded().endpoints;
        assert_eq!(keys(&eps), ["POST https://gql.a.test/gql"]);
        assert_eq!(eps[0].count, 4);
        let lines = eps[0].lines();
        assert_eq!(
            shown(&lines),
            [
                (Some("Shell"), 2, "2", &[(200, 2)][..]),
                (Some("Live"), 2, "3", &[(200, 1), (500, 1)]),
                (None, 1, "4", &[(200, 1)]),
            ]
        );
        // Another status moves the call on its line too.
        store.upsert(status("2", 404), 5);
        map.apply(&store);
        let mut ep = map.folded().endpoints.remove(0);
        let lines = ep.lines();
        assert_eq!(shown(&lines)[0].3, [(200, 1), (404, 1)]);
        assert_eq!(shown(&lines)[1].3, [(500, 1), (404, 1)]);
        // Two endpoints that turn out to be one add up line by line.
        ep.absorb(ep.clone());
        let lines = ep.lines();
        let counts: Vec<usize> = shown(&lines).iter().map(|line| line.1).collect();
        assert_eq!(counts, [4, 4, 2]);
        // The map of a scan keeps none.
        let mut scan = EndpointMap::uncapped();
        scan.apply(&store);
        assert!(scan.sorted()[0].operations.is_empty());
    }

    #[test]
    fn a_word_of_an_action_gets_a_line_once_it_comes_again() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::folding();
        let mut send = |id: &str, word: &str| {
            let body = format!(r#"{{"action":"{word}"}}"#);
            store.upsert(posted(id, "https://a.test/v1/looks", &body), 1);
            map.apply(&store);
            let lines = map.folded().endpoints[0].lines();
            let shown = shown(&lines).into_iter();
            shown
                .map(|(name, count, ..)| (name.map(str::to_owned), count))
                .collect::<Vec<_>>()
        };
        assert_eq!(send("1", "red-hat"), [(None, 1)]);
        assert_eq!(send("2", "old-hat"), [(None, 2)]);
        assert_eq!(send("3", "big-hat"), [(None, 3)]);
        assert_eq!(
            send("4", "red-hat"),
            [
                (Some("red-hat".into()), 2),
                (Some("old-hat".into()), 1),
                (Some("big-hat".into()), 1)
            ]
        );
    }

    #[test]
    fn the_lines_of_a_word_stay_until_the_traffic_is_cleared() {
        fn send(map: &mut EndpointMap, store: &mut TrafficStore, words: &[&str]) -> usize {
            for (at, word) in words.iter().enumerate() {
                let body = format!(r#"{{"action":"{word}"}}"#);
                let id = format!("{at} of {}", words.len());
                store.upsert(posted(&id, "https://a.test/v1/looks", &body), 1);
                map.apply(store);
                map.folded();
            }
            map.folded().endpoints[0].lines().len()
        }
        let (mut map, mut store) = (EndpointMap::folding(), TrafficStore::default());
        let words = ["red-hat", "red-hat", "old-hat", "big-hat", "wool-hat"];
        assert_eq!(send(&mut map, &mut store, &words), 4);
        store.clear();
        assert_eq!(send(&mut map, &mut store, &words[1..3]), 1);
    }

    #[test]
    fn operations_past_the_limit_count_as_calls_without_a_name() {
        let mut store = TrafficStore::default();
        for n in 0..MAX_OPERATIONS + 5 {
            let body = format!(r#"{{"operationName":"Op{n}"}}"#);
            store.upsert(posted(&n.to_string(), GQL, &body), n as u64);
        }
        let mut map = EndpointMap::folding();
        map.apply(&store);
        let lines = map.folded().endpoints[0].lines();
        assert_eq!(lines.len(), MAX_OPERATIONS + 1);
        let rest = lines.last().unwrap();
        assert_eq!((&rest.0, rest.1.count), (&None, 5));
        // The same for the words of a usual field: no call is missing in the lines.
        let mut store = TrafficStore::default();
        for n in 0..MAX_OPERATIONS + 5 {
            let word = format!("w{}", "x".repeat(n % 26)) + &"y".repeat(n / 26);
            let sent = posted(
                &n.to_string(),
                "https://a.test/ajax",
                &format!("action={word}z"),
            );
            store.upsert(sent, n as u64);
        }
        let mut map = EndpointMap::folding();
        map.apply(&store);
        let lines = map.folded().endpoints[0].lines();
        let drawn: usize = lines.iter().map(|line| line.1.count).sum();
        assert_eq!(drawn, MAX_OPERATIONS + 5);
    }

    #[test]
    fn a_name_that_a_protocol_and_a_field_say_is_one_line() {
        let mut store = TrafficStore::default();
        let by_field = "https://a.test/graphql?op=HomeFeed";
        store.upsert(posted("1", by_field, r#"{"id":"41f0"}"#), 1);
        let named = r#"{"operationName":"HomeFeed"}"#;
        store.upsert(posted("2", "https://a.test/graphql", named), 2);
        let mut map = EndpointMap::folding();
        map.apply(&store);
        let lines = map.folded().endpoints[0].lines();
        assert_eq!(shown(&lines), [(Some("HomeFeed"), 2, "2", &[(200, 2)][..])]);
    }

    /// The fence answers 204 itself, so that is no status of the site.
    #[test]
    fn a_call_that_was_held_shows_as_held_and_not_as_the_204_of_the_fence() {
        let url = "https://a.test/api/cart";
        let mut store = TrafficStore::default();
        store.upsert(fetch("1", url), 1);
        let held = format!("{}2", rever_core::traffic::HOOK_ID);
        store.upsert(asked(&held, url), 2);
        store.upsert(status(&held, 204), 2);
        let mut map = EndpointMap::folding();
        map.apply(&store);
        let eps = map.folded().endpoints;
        assert_eq!(eps[0].statuses, [200, HELD]);
        assert_eq!(eps[0].status_counts, [(200, 1), (HELD, 1)]);
        let mut scene = scene_of(eps);
        let tip = "GET https://a.test/api/cart\nheld: Rever held it and did not send it.";
        assert_eq!(scene.title(0), tip);
        scene.lang = Lang::Ko;
        assert!(
            scene
                .title(0)
                .ends_with("막음: Rever가 막아서 보내지 않았습니다.")
        );
    }

    fn scene_of(eps: Vec<ApiEndpoint>) -> Scene {
        Scene {
            view: MapView::Flow,
            domain: "a.test".into(),
            lines: lines_of(&eps),
            eps,
            overrides: HashMap::new(),
            flow_host: None,
            hover: None,
            pulses: Vec::new(),
            now: Instant::now(),
            scroll: ScrollHandle::new(),
            tokens: Tokens::light(),
            lang: Lang::En,
        }
    }

    /// A batch has two lines, and is one of the requests that were sent.
    #[test]
    fn a_batch_counts_once_beside_the_lines_of_its_operations() {
        let mut map = EndpointMap::folding();
        map.apply(&four_calls());
        let scene = scene_of(map.folded().endpoints);
        let drawn: usize = scene.lines.iter().map(|line| line.ep.count).sum();
        assert_eq!(drawn, 5);
        let sent = scene.endpoints(0..scene.lines.len());
        assert_eq!((sent.len(), sent[0].count), (1, 4));
        assert_eq!((scene.lines.len(), scene.operations(&[0, 1, 2])), (3, 2));
        assert_eq!(scene.lines[0].text(), ("/gql Shell".into(), 5));
        assert_eq!(
            scene.title(0),
            "POST https://gql.a.test/gql Shell\nA batch counts once for each of its operations."
        );
        assert_eq!(scene.title(2), "POST https://gql.a.test/gql");
        let pulse = |operation: Option<&str>| Pulse {
            key: "POST https://gql.a.test/gql".into(),
            operation: operation.map(str::to_owned),
            status: None,
            start: Instant::now(),
        };
        assert_eq!(scene.leaf_of(&pulse(Some("Live"))), Some(1));
        // A word that has no line of its own yet.
        assert_eq!(scene.leaf_of(&pulse(Some("red-hat"))), Some(2));
        // Without a batch there is nothing to say about one.
        let mut store = TrafficStore::default();
        store.upsert(posted("1", GQL, r#"{"operationName":"Shell"}"#), 1);
        let mut map = EndpointMap::folding();
        map.apply(&store);
        let lines = lines_of(&map.folded().endpoints);
        let alone = Scene { lines, ..scene };
        assert_eq!(alone.title(0), "POST https://gql.a.test/gql Shell");
    }

    #[test]
    fn endpoint_remains_after_request_leaves_buffer() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::default();
        store.upsert(fetch("api", "https://a.test/api"), 1);
        map.apply(&store);
        for n in 0..MAX_ENTRIES as u64 + 100 {
            let document = RequestPatch {
                resource_type: Some("Document".into()),
                ..fetch(&format!("d{n}"), &format!("https://a.test/doc{n}"))
            };
            store.upsert(document, 2 + n);
            map.apply(&store);
        }
        assert_eq!(store.len(), MAX_ENTRIES);
        assert!(store.get("api").is_none());
        assert_eq!(keys(&map.sorted()), ["GET https://a.test/api"]);
    }

    #[test]
    fn requests_captured_before_skip_present_are_never_counted() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::default();
        store.upsert(fetch("before", "https://a.test/x"), 1);
        store.upsert(asked("pending", "https://a.test/y"), 2);
        map.skip_present(&store);
        // The request in flight answers after the scan started: it is still not counted.
        store.upsert(status("pending", 200), 3);
        store.upsert(fetch("after", "https://a.test/x"), 4);
        map.apply(&store);
        let endpoints = map.sorted();
        assert_eq!(keys(&endpoints), ["GET https://a.test/x"]);
        assert_eq!(endpoints[0].count, 1);
        assert_eq!(endpoints[0].last_request_id, "after");
    }

    #[test]
    fn rereading_does_not_count_same_request_twice() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::default();
        store.upsert(fetch("a", "https://a.test/x"), 1);
        map.apply(&store);
        map.apply(&store);
        store.upsert(fetch("b", "https://a.test/x"), 2);
        map.apply(&store);
        map.apply(&store);
        let endpoints = map.sorted();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].count, 2);
        assert_eq!(endpoints[0].last_request_id, "b");
        assert_eq!(endpoints[0].last_seen, 2);
    }

    #[test]
    fn apply_returns_only_requests_counted_for_the_first_time() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::default();
        let mut request = fetch("a", "https://a.test/x");
        request.tab_id = Some(73);
        store.upsert(request, 1);
        store.upsert(asked("b", "https://a.test/y"), 2);
        let arrived = |id: &str, key: &str, status: Option<u16>, tab_id| Arrival {
            request_id: id.into(),
            key: key.into(),
            kind: CallKind::Call,
            status,
            tab_id,
        };
        assert_eq!(
            map.apply(&store),
            [arrived("a", "GET https://a.test/x", Some(200), Some(73))]
        );
        // The Client shelf counts a call once it has an answer, and so does the map.
        store.upsert(status("b", 404), 3);
        assert_eq!(
            map.apply(&store),
            [arrived("b", "GET https://a.test/y", Some(404), None)]
        );
        // Another status is no new call.
        store.upsert(status("b", 200), 4);
        assert!(map.apply(&store).is_empty());
        store.upsert(fetch("c", "https://a.test/x"), 5);
        assert_eq!(
            map.apply(&store),
            [arrived("c", "GET https://a.test/x", Some(200), None)]
        );
    }

    #[test]
    fn status_codes_are_kept_in_response_arrival_order() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::default();
        store.upsert(asked("a", "https://a.test/x"), 1);
        store.upsert(asked("b", "https://a.test/x"), 2);
        map.apply(&store);
        // The later request is answered first (bun: statuses [404, 200]).
        for (id, code) in [("b", 404), ("a", 200), ("a", 200)] {
            store.upsert(status(id, code), 3);
            map.apply(&store);
        }
        assert_eq!(map.sorted()[0].statuses, [404, 200]);
        assert_eq!(map.sorted()[0].status_counts, [(404, 1), (200, 1)]);
        assert_eq!(map.sorted()[0].count, 2);
        // A request that reports a second status moves its call there.
        store.upsert(status("b", 500), 4);
        map.apply(&store);
        assert_eq!(map.sorted()[0].statuses, [404, 200, 500]);
        assert_eq!(map.sorted()[0].status_counts, [(200, 1), (500, 1)]);
    }

    #[test]
    fn clearing_capture_clears_endpoints() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::default();
        store.upsert(fetch("a", "https://a.test/x"), 1);
        map.apply(&store);
        store.clear();
        map.apply(&store);
        assert!(map.sorted().is_empty());

        // Also when the counted requests had scrolled out before the clear, and when
        // new traffic arrived before the map looked again.
        store.upsert(fetch("b", "https://a.test/y"), 2);
        map.apply(&store);
        for n in 0..MAX_ENTRIES as u64 {
            let document = RequestPatch {
                resource_type: Some("Document".into()),
                ..fetch(&format!("d{n}"), "https://a.test/")
            };
            store.upsert(document, 3 + n);
        }
        map.apply(&store);
        assert_eq!(keys(&map.sorted()), ["GET https://a.test/y"]);
        store.clear();
        store.upsert(fetch("c", "https://a.test/z"), 9_000);
        map.apply(&store);
        assert_eq!(keys(&map.sorted()), ["GET https://a.test/z"]);
    }

    #[test]
    fn request_later_found_to_be_xhr_is_counted_once() {
        // The capture store names a request `Other` until its type is known.
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::default();
        let untyped = RequestPatch {
            resource_type: None,
            ..fetch("a", "https://a.test/x")
        };
        store.upsert(untyped, 1);
        map.apply(&store);
        assert!(map.sorted().is_empty());
        store.upsert(fetch("a", "https://a.test/x"), 2);
        map.apply(&store);
        map.apply(&store);
        assert_eq!(map.sorted().len(), 1);
        assert_eq!(map.sorted()[0].count, 1);
    }

    // ── value siblings ──────────────────────────────────────────────────────

    const RUN: &str = r#"{"tool":"a","result":{"ok":true}}"#;

    /// A finished call: its request, status and answer, all at `at`.
    fn answered(
        store: &mut TrafficStore,
        id: &str,
        method: &str,
        url: &str,
        code: u16,
        body: &str,
        at: u64,
    ) {
        let patch = RequestPatch {
            method: Some(method.into()),
            status: Some(code),
            mime_type: Some("application/json".into()),
            response_body: Some(body.into()),
            ..fetch(id, url)
        };
        store.upsert(patch, at);
    }

    fn folded_keys(map: &mut EndpointMap) -> Vec<String> {
        map.folded()
            .endpoints
            .into_iter()
            .map(|ep| ep.key)
            .collect()
    }

    fn tools(map: &mut EndpointMap, method: &str, names: &[&str]) {
        let mut store = TrafficStore::default();
        for (n, name) in names.iter().enumerate() {
            let url = format!("https://a.test/v1/tools/{name}/run");
            answered(&mut store, name, method, &url, 200, RUN, n as u64 + 1);
        }
        map.apply(&store);
        map.read_shapes(&store);
    }

    #[test]
    fn three_value_siblings_fold_into_one_row() {
        let mut map = EndpointMap::folding();
        tools(&mut map, "GET", &["tool01", "tool02", "tool15"]);
        assert_eq!(
            folded_keys(&mut map),
            ["GET https://a.test/v1/tools/:id/run"]
        );
        assert_eq!(map.folded().endpoints[0].count, 3);
    }

    #[test]
    fn a_later_sibling_joins_and_a_second_value_folds_too() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::folding();
        let mut at = 0;
        let mut draw = |paths: &[&str]| {
            for path in paths {
                at += 1;
                let url = format!("https://a.test{path}");
                answered(&mut store, &at.to_string(), "GET", &url, 200, RUN, at);
            }
            map.apply(&store);
            map.read_shapes(&store);
            folded_keys(&mut map)
        };
        draw(&["/tools/north-gate", "/tools/south-gate", "/tools/west-gate"]);
        // A word alone: it is one of four values, and no slot takes it.
        let one = "GET https://a.test/tools/:id";
        assert_eq!(draw(&["/tools/east-gate"]), [one]);

        let shop = ["first-shop", "second-shop", "third-shop"];
        let paths = shop.map(|shop| format!("/shops/{shop}/items/red-hat"));
        let folded = draw(&paths.each_ref().map(String::as_str));
        assert!(folded.contains(&"GET https://a.test/shops/:id/items/red-hat".to_owned()));
        for name in ["blue-hat", "old-hat"] {
            let paths = shop.map(|shop| format!("/shops/{shop}/items/{name}"));
            draw(&paths.each_ref().map(String::as_str));
        }
        let mut folded = draw(&[]);
        folded.sort();
        assert_eq!(folded, ["GET https://a.test/shops/:id/items/:id", one]);
    }

    #[test]
    fn two_siblings_and_writes_do_not_fold() {
        let mut map = EndpointMap::folding();
        tools(&mut map, "GET", &["tool01", "tool02"]);
        assert_eq!(folded_keys(&mut map).len(), 2);
        let mut map = EndpointMap::folding();
        tools(&mut map, "POST", &["tool01", "tool02", "tool15"]);
        assert_eq!(folded_keys(&mut map).len(), 3);
    }

    #[test]
    fn plain_words_do_not_fold() {
        let mut store = TrafficStore::default();
        let list = r#"{"items":[{"id":1}],"total":1}"#;
        for (n, word) in ["users", "orders", "products"].iter().enumerate() {
            let url = format!("https://a.test/api/{word}");
            answered(&mut store, word, "GET", &url, 200, list, n as u64 + 1);
        }
        let mut map = EndpointMap::folding();
        map.apply(&store);
        map.read_shapes(&store);
        assert_eq!(folded_keys(&mut map).len(), 3);
    }

    #[test]
    fn a_fold_while_rows_exist_sums_counts_and_merges_statuses() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::folding();
        let url = |name: &str| format!("https://a.test/v1/tools/{name}/run");
        answered(&mut store, "a", "GET", &url("tool01"), 200, RUN, 1);
        answered(&mut store, "b", "GET", &url("tool01"), 200, RUN, 2);
        answered(&mut store, "c", "GET", &url("tool02"), 200, RUN, 3);
        map.apply(&store);
        map.read_shapes(&store);
        assert_eq!(folded_keys(&mut map).len(), 2);
        answered(&mut store, "d", "GET", &url("tool15"), 200, RUN, 4);
        answered(&mut store, "e", "GET", &url("tool15"), 500, "{}", 5);
        map.apply(&store);
        map.read_shapes(&store);
        let folded = map.folded().endpoints;
        assert_eq!(folded.len(), 1);
        let row = &folded[0];
        assert_eq!(row.count, 5);
        assert_eq!(row.statuses, [200, 500]);
        assert_eq!(row.status_counts, [(200, 4), (500, 1)]);
        assert_eq!((row.last_seen, row.last_request_id.as_str()), (5, "e"));
    }

    #[test]
    fn a_sibling_key_maps_to_its_folded_row() {
        let mut map = EndpointMap::folding();
        tools(&mut map, "GET", &["tool01", "tool02", "tool15"]);
        let folded = map.folded();
        let row = "GET https://a.test/v1/tools/:id/run";
        assert_eq!(folded.key_of("GET https://a.test/v1/tools/tool02/run"), row);
        assert_eq!(folded.key_of(row), row);
        assert_eq!(
            folded.key_of("GET https://a.test/other"),
            "GET https://a.test/other"
        );
    }

    #[test]
    fn a_digit_value_joins_an_id_row_and_a_word_does_not() {
        let mut store = TrafficStore::default();
        let item = r#"{"id":1,"name":"n"}"#;
        let calls = [
            "https://a.test/v1/tools/12/run",
            "https://a.test/v1/tools/tool20/run",
            "https://a.test/users/12",
            "https://a.test/users/current-user",
        ];
        for (n, url) in calls.iter().enumerate() {
            answered(
                &mut store,
                &n.to_string(),
                "GET",
                url,
                200,
                item,
                n as u64 + 1,
            );
        }
        let mut map = EndpointMap::folding();
        map.apply(&store);
        map.read_shapes(&store);
        let mut keys = folded_keys(&mut map);
        keys.sort();
        assert_eq!(
            keys,
            [
                "GET https://a.test/users/:id",
                "GET https://a.test/users/current-user",
                "GET https://a.test/v1/tools/:id/run",
            ]
        );
    }

    /// One capture has as many endpoints on the map as in `list_endpoints`, in the Client
    /// tab and in an export, which is made of the Client shelf.
    #[test]
    fn the_map_the_list_and_the_client_shelf_have_the_same_endpoints() {
        let mut store = TrafficStore::default();
        let calls = [
            ("POST", "/orders/ORD-7001/cancel", "{}"),
            ("POST", "/orders/ORD-7002/cancel", "{}"),
            ("GET", "/users/u6", "{}"),
            ("GET", "/users/u7", "{}"),
            ("GET", "/items/ck_7003", "{}"),
            ("GET", "/files/7.json", "{}"),
            ("GET", "/files/9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8:a", "{}"),
            ("GET", "/tools/north-gate", RUN),
            ("GET", "/tools/south-gate", RUN),
            ("GET", "/tools/west-gate", RUN),
            ("GET", "/shops/first-shop/items/red-hat", RUN),
            ("GET", "/shops/first-shop/items/blue-hat", RUN),
            ("GET", "/shops/first-shop/items/old-hat", RUN),
            ("GET", "/shops/second-shop/items/red-hat", RUN),
            ("GET", "/shops/second-shop/items/blue-hat", RUN),
            ("GET", "/shops/second-shop/items/old-hat", RUN),
            ("GET", "/shops/third-shop/items/red-hat", RUN),
            ("GET", "/shops/third-shop/items/blue-hat", RUN),
            ("GET", "/shops/third-shop/items/old-hat", RUN),
            ("OPTIONS", "/orders", ""),
        ];
        for (n, (method, path, body)) in calls.into_iter().enumerate() {
            let url = format!("https://a.test{path}");
            let at = n as u64 + 1;
            answered(&mut store, &format!("r{n}"), method, &url, 200, body, at);
        }
        let jsonp = RequestPatch {
            resource_type: Some("Script".into()),
            mime_type: Some("text/javascript".into()),
            response_body: Some("cb({})".into()),
            ..fetch("jsonp", "https://a.test/feed?callback=cb")
        };
        store.upsert(jsonp, 50);
        store.upsert(asked("slow", "https://a.test/slow"), 60);

        let mut map = EndpointMap::folding();
        map.apply(&store);
        map.read_shapes(&store);
        let on_map = map.folded().endpoints;
        let rows = store.live_snapshot();
        let listed = rever_analysis::endpoints::summarize_endpoints(rows.iter().map(|row| &**row));
        let captured: Vec<_> = rows
            .iter()
            .rev()
            .filter(|row| is_listed_call(row))
            .map(|row| rever_api_export::capture::captured_call(row))
            .collect();
        let mut shelf = rever_cli_spec::shelf::Shelf::default();
        shelf.ingest(&captured, 1);

        let sorted = |mut endpoints: Vec<String>| {
            endpoints.sort();
            endpoints
        };
        let expected = [
            "GET /feed",
            "GET /files/:id",
            "GET /files/:id.json",
            "GET /items/:id",
            "GET /shops/:id/items/:id",
            "GET /tools/:id",
            "GET /users/:id",
            "POST /orders/:id/cancel",
        ];
        let named = |method: &str, path: &str| format!("{method} {path}");
        let on_map = on_map.iter().map(|ep| named(&ep.method, &ep.path));
        assert_eq!(sorted(on_map.collect()), expected, "the map");
        let listed = listed.iter().map(|ep| named(&ep.method, &ep.path));
        assert_eq!(sorted(listed.collect()), expected, "list_endpoints");
        let on_shelf = shelf.sites()[0].endpoints.iter().map(|endpoint| {
            let command = &endpoint.command;
            named(
                &command.method,
                &command.path.replace("{id0}", ":id").replace("{id1}", ":id"),
            )
        });
        assert_eq!(sorted(on_shelf.collect()), expected, "the Client shelf");
    }

    #[test]
    fn folding_leaves_the_counted_keys_of_a_scan_alone() {
        // The scan's stop rule and ledger count `apply`'s arrivals and `sorted`.
        let names = ["tool01", "tool02", "tool15"];
        let raw: Vec<String> = names
            .iter()
            .map(|name| format!("GET https://a.test/v1/tools/{name}/run"))
            .collect();
        for mut map in [EndpointMap::uncapped(), EndpointMap::folding()] {
            let mut store = TrafficStore::default();
            for (n, name) in names.iter().enumerate() {
                let url = format!("https://a.test/v1/tools/{name}/run");
                answered(&mut store, name, "GET", &url, 200, RUN, n as u64 + 1);
            }
            let arrivals: Vec<String> = map.apply(&store).into_iter().map(|a| a.key).collect();
            assert_eq!(arrivals, raw);
            let mut sorted: Vec<String> = map.sorted().into_iter().map(|ep| ep.key).collect();
            sorted.sort();
            assert_eq!(sorted, raw);
        }
        // A scan's map keeps no shape, so it never folds.
        let mut scan = EndpointMap::uncapped();
        tools(&mut scan, "GET", &names);
        assert_eq!(folded_keys(&mut scan).len(), 3);
    }

    #[test]
    fn a_folded_json_family_is_noise_like_its_files() {
        let mut store = TrafficStore::default();
        let bundle = r#"{"hello":"h","bye":"b"}"#;
        for (n, locale) in ["en-us", "ko-kr", "ja-jp"].iter().enumerate() {
            let url = format!("https://a.test/locales/{locale}.json");
            answered(&mut store, locale, "GET", &url, 200, bundle, n as u64 + 1);
        }
        let mut map = EndpointMap::folding();
        map.apply(&store);
        map.read_shapes(&store);
        let folded = map.folded();
        assert_eq!(
            keys(&folded.endpoints),
            ["GET https://a.test/locales/:id.json"]
        );
        assert!(folded.is_noise(&folded.endpoints[0]));
        assert_eq!(
            hidden_count(&folded.endpoints, "a.test", |ep| folded.is_noise(ep)),
            1
        );
    }

    #[test]
    fn a_body_over_the_cap_has_no_shape_and_never_folds() {
        let cap = rever_cli_spec::cli_spec::SHAPE_BODY_CAP;
        let big = format!(r#"{{"tool":"a","pad":"{}"}}"#, "x".repeat(cap));
        let mut store = TrafficStore::default();
        for (n, name) in ["tool01", "tool02", "tool15"].iter().enumerate() {
            let url = format!("https://a.test/v1/tools/{name}/run");
            answered(&mut store, name, "GET", &url, 200, &big, n as u64 + 1);
        }
        let mut map = EndpointMap::folding();
        map.apply(&store);
        map.read_shapes(&store);
        assert_eq!(folded_keys(&mut map).len(), 3);
    }

    #[test]
    fn apply_reads_no_answer_and_read_shapes_does() {
        let mut store = TrafficStore::default();
        for (n, name) in ["tool01", "tool02", "tool15"].iter().enumerate() {
            let url = format!("https://a.test/v1/tools/{name}/run");
            answered(&mut store, name, "GET", &url, 200, RUN, n as u64 + 1);
        }
        let mut map = EndpointMap::folding();
        map.apply(&store);
        assert_eq!(folded_keys(&mut map).len(), 3);
        assert!(map.read_shapes(&store));
        assert_eq!(folded_keys(&mut map).len(), 1);
        // Nothing is left to read.
        assert!(!map.read_shapes(&store));
    }

    #[test]
    fn unread_ids_stay_bounded_while_the_panel_never_draws() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::folding();
        for n in 0..MAX_ENTRIES as u64 * 4 {
            let url = format!("https://a.test/v1/items/{}", n % 7);
            answered(&mut store, &format!("r{n}"), "GET", &url, 200, RUN, n + 1);
            map.apply(&store);
        }
        assert!(map.pending.len() <= MAX_ENTRIES, "{}", map.pending.len());
    }

    #[test]
    fn a_backlog_is_read_over_several_calls() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::folding();
        for n in 0..100u64 {
            let url = format!("https://a.test/p{n}");
            answered(&mut store, &format!("r{n}"), "GET", &url, 200, RUN, n + 1);
        }
        map.apply(&store);
        map.read_shapes(&store);
        assert!(map.more_to_read());
        assert_eq!(map.pending.len(), 100 - READ_ANSWERS);
        let mut calls = 1;
        while map.more_to_read() {
            map.read_shapes(&store);
            calls += 1;
        }
        assert!(map.pending.is_empty());
        assert_eq!(calls, 4);
    }

    #[test]
    fn a_fold_stays_after_an_eviction_and_another_shape() {
        let mut store = TrafficStore::default();
        let mut map = EndpointMap::folding();
        let url = |name: &str| format!("https://a.test/v1/tools/{name}/run");
        for (n, name) in ["tool01", "tool02", "tool15"].iter().enumerate() {
            answered(&mut store, name, "GET", &url(name), 200, RUN, n as u64 + 1);
        }
        map.apply(&store);
        map.read_shapes(&store);
        assert_eq!(folded_keys(&mut map).len(), 1);
        // tool02 answers with another shape: the row stays one.
        answered(
            &mut store,
            "odd",
            "GET",
            &url("tool02"),
            200,
            r#"{"a":1,"b":2}"#,
            10,
        );
        map.apply(&store);
        map.read_shapes(&store);
        assert_eq!(folded_keys(&mut map).len(), 1);
        // tool01, seen least recently, is dropped at the cap: the other two stay one row.
        for n in 0..MAX_ENDPOINTS as u64 - 2 {
            store.upsert(
                fetch(&format!("o{n}"), &format!("https://a.test/other-{n}")),
                20 + n,
            );
        }
        map.apply(&store);
        let row = "GET https://a.test/v1/tools/:id/run";
        let folded = map.folded();
        let tools: Vec<&ApiEndpoint> = folded
            .endpoints
            .iter()
            .filter(|ep| ep.path.starts_with("/v1/tools/"))
            .collect();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].key, row);
        assert_eq!(tools[0].count, 3);
    }

    // ── domains and hosts ───────────────────────────────────────────────────

    fn sample() -> Vec<ApiEndpoint> {
        vec![
            endpoint("GET", "https://api.example.com", "/products", 9),
            endpoint("POST", "https://api.example.com", "/login", 4),
            endpoint("GET", "https://mail.naver.co.kr", "/list", 3),
            endpoint("GET", "https://www.example.com", "/config", 2),
            endpoint("GET", "http://localhost:8777", "/fixtures", 2),
            endpoint("GET", "https://api.example.com", "/orders", 1),
        ]
    }

    #[test]
    fn hidden_count_counts_the_framework_files_of_one_domain() {
        let all = [
            endpoint("GET", "https://www.a.test", "/_next/data/b1/home.json", 1),
            endpoint(
                "GET",
                "https://www.a.test",
                "/_next/static/chunks/main.js",
                1,
            ),
            endpoint("GET", "https://api.a.test", "/api/me", 1),
            endpoint("GET", "https://b.test", "/_next/data/b1/home.json", 1),
        ];
        let noise = |ep: &ApiEndpoint| {
            rever_core::traffic::hidden_map_endpoint(ep.kind, &ep.method, &ep.path)
        };
        assert_eq!(hidden_count(&all, "a.test", noise), 2);
        assert_eq!(hidden_count(&all, "b.test", noise), 1);
    }

    #[test]
    fn domains_ordered_by_endpoint_count_then_first_appearance() {
        assert_eq!(
            domains(&sample()),
            [
                ("example.com".to_owned(), 4),
                ("naver.co.kr".to_owned(), 1),
                ("localhost".to_owned(), 1),
            ]
        );
        assert!(domains(&[]).is_empty());
    }

    #[test]
    fn uses_picked_domain_if_still_present_else_first_domain() {
        let all = domains(&sample());
        assert_eq!(pick_domain(Some("localhost"), &all), Some("localhost"));
        assert_eq!(pick_domain(None, &all), Some("example.com"));
        // Cleared traffic took the picked domain away.
        assert_eq!(pick_domain(Some("gone.test"), &all), Some("example.com"));
        assert_eq!(pick_domain(Some(""), &all), Some("example.com"));
        assert_eq!(pick_domain(Some("localhost"), &[]), None);
        assert_eq!(pick_domain(None, &[]), None);
    }

    #[test]
    fn groups_hosts_in_domain_by_most_endpoints_first() {
        let endpoints = sample();
        let groups = hosts(&endpoints, "example.com");
        let summary: Vec<(&str, usize, usize)> = groups
            .iter()
            .map(|group| (group.host.as_str(), group.eps.len(), group.hits))
            .collect();
        assert_eq!(
            summary,
            [("api.example.com", 3, 14), ("www.example.com", 1, 2)]
        );
        // Inside a host the endpoints keep the list's order: most-called first.
        let paths: Vec<&str> = groups[0].eps.iter().map(|ep| ep.path.as_str()).collect();
        assert_eq!(paths, ["/products", "/login", "/orders"]);
        assert!(hosts(&endpoints, "nowhere.test").is_empty());
    }

    #[test]
    fn domain_with_empty_name_has_no_hosts() {
        // An origin with nothing after the scheme has the empty host and domain.
        let endpoints = vec![endpoint("GET", "https://", "/x", 1)];
        assert_eq!(domains(&endpoints), [(String::new(), 1)]);
        assert!(hosts(&endpoints, "").is_empty());
    }

    #[test]
    fn host_order_follows_endpoint_count_not_request_count() {
        let endpoints = vec![
            endpoint("GET", "https://busy.a.test", "/one", 100),
            endpoint("GET", "https://wide.a.test", "/x", 1),
            endpoint("GET", "https://wide.a.test", "/y", 1),
            endpoint("GET", "https://late.a.test", "/z", 1),
        ];
        let order: Vec<String> = hosts(&endpoints, "a.test")
            .into_iter()
            .map(|group| group.host)
            .collect();
        // `busy` and `late` tie on one endpoint and keep their first-seen order.
        assert_eq!(order, ["wide.a.test", "busy.a.test", "late.a.test"]);
    }
}

/// The view in a window: clicks, hover, the domain list and the motion.
#[cfg(test)]
mod view_tests {
    use super::*;
    use gpui::{Modifiers, TestAppContext, VisualTestContext};
    use rever_core::traffic::RequestPatch;

    fn request(id: &str, url: &str) -> RequestPatch {
        RequestPatch {
            request_id: id.into(),
            url: Some(url.into()),
            method: Some("GET".into()),
            resource_type: Some("Fetch".into()),
            status: Some(200),
            ..RequestPatch::default()
        }
    }

    /// A store with one Fetch request per URL, in order; ids are `r0`, `r1`, …
    fn store_of(urls: &[&str]) -> Arc<Mutex<TrafficStore>> {
        let mut store = TrafficStore::default();
        for (index, url) in urls.iter().enumerate() {
            store.upsert(request(&format!("r{index}"), url), 1_000 + index as u64);
        }
        Arc::new(Mutex::new(store))
    }

    fn open_in<'a>(
        view: MapView,
        store: &Arc<Mutex<TrafficStore>>,
        cx: &'a mut TestAppContext,
    ) -> (Entity<ApiMapPanel>, &'a mut VisualTestContext) {
        let store = store.clone();
        let (panel, cx) = cx.add_window_view(move |_, cx| {
            ApiMapPanel::new(store, view, false, Lang::En, ThemeMode::Light, cx)
        });
        cx.run_until_parked();
        (panel, cx)
    }

    fn open<'a>(
        store: &Arc<Mutex<TrafficStore>>,
        cx: &'a mut TestAppContext,
    ) -> (Entity<ApiMapPanel>, &'a mut VisualTestContext) {
        open_in(MapView::Tree, store, cx)
    }

    fn click(selector: &'static str, cx: &mut VisualTestContext) {
        let bounds = cx
            .debug_bounds(selector)
            .unwrap_or_else(|| panic!("{selector} is not on screen"));
        cx.simulate_click(bounds.center(), Modifiers::none());
        cx.run_until_parked();
    }

    /// Two hosts under example.com (api with two endpoints, www with one), and one
    /// endpoint on other.test.
    const TWO_DOMAINS: [&str; 4] = [
        "https://api.example.com/users",
        "https://api.example.com/orders",
        "https://www.example.com/config",
        "https://other.test/ping",
    ];

    #[gpui::test]
    fn shows_only_hint_text_without_traffic(cx: &mut TestAppContext) {
        let store = store_of(&[]);
        let (_, cx) = open(&store, cx);
        assert!(cx.debug_bounds("apimap-empty").is_some());
        assert!(cx.debug_bounds("apimap-domain").is_none());
        assert!(cx.debug_bounds("apimap-row-0").is_none());
    }

    #[gpui::test]
    fn toggle_switches_view_and_emits_view_changed(cx: &mut TestAppContext) {
        let store = store_of(&TWO_DOMAINS);
        let (panel, cx) = open(&store, cx);
        let mut events = cx.events::<ApiMapEvent, _>(&panel);
        assert!(cx.debug_bounds("apimap-row-0").is_some());
        assert!(cx.debug_bounds("apimap-flow-row-0").is_none());

        click("apimap-view-flow", cx);
        panel.read_with(cx, |panel, _| assert_eq!(panel.view, MapView::Flow));
        assert_eq!(
            events.try_recv().ok(),
            Some(ApiMapEvent::ViewChanged(MapView::Flow))
        );
        // GPUI keeps the bounds of boxes no longer drawn, so only new ones can be told apart.
        assert!(cx.debug_bounds("apimap-flow-row-0").is_some());

        // The view already shown changes nothing.
        click("apimap-view-flow", cx);
        assert!(events.try_recv().is_err());
        click("apimap-view-tree", cx);
        assert_eq!(
            events.try_recv().ok(),
            Some(ApiMapEvent::ViewChanged(MapView::Tree))
        );
        assert!(cx.debug_bounds("apimap-row-0").is_some());
    }

    #[gpui::test]
    fn tree_leaf_click_opens_request(cx: &mut TestAppContext) {
        let store = store_of(&["https://solo.test/items/1", "https://solo.test/items/2"]);
        let (panel, cx) = open(&store, cx);
        let mut opened = cx.events::<ApiMapEvent, _>(&panel);
        assert!(cx.debug_bounds("apimap-row-1").is_none());
        click("apimap-row-0", cx);
        // Both requests are /items/:id; the later one is the endpoint's last.
        assert_eq!(
            opened.try_recv().ok(),
            Some(ApiMapEvent::OpenRequest("r1".into()))
        );
    }

    #[gpui::test]
    fn flow_more_row_opens_its_host_in_full_and_the_chip_goes_back(cx: &mut TestAppContext) {
        let urls: Vec<String> = (0..20)
            .map(|i| format!("https://api.example.com/item-{i}"))
            .collect();
        let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
        let store = store_of(&urls);
        let (panel, cx) = open_in(MapView::Flow, &store, cx);
        // 170px of rows hold eight endpoints and one "N+" row.
        cx.simulate_resize(gpui::size(px(1020.0), px(230.0)));
        cx.run_until_parked();
        assert!(cx.debug_bounds("apimap-focus").is_none());
        click("apimap-flow-row-8", cx);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.flow_host.as_deref(), Some("api.example.com"))
        });
        // Every endpoint has its own row now, past the bottom of the panel.
        assert!(cx.debug_bounds("apimap-flow-row-19").is_some());
        click("apimap-focus", cx);
        panel.read_with(cx, |panel, _| assert_eq!(panel.flow_host, None));
    }

    #[gpui::test]
    fn an_operation_has_a_row_of_its_own_in_both_views(cx: &mut TestAppContext) {
        let store = store_of(&[]);
        let posted = |id: &str, name: &str| RequestPatch {
            method: Some("POST".into()),
            request_post_data: Some(format!(r#"{{"operationName":"{name}"}}"#)),
            ..request(id, "https://gql.solo.test/gql")
        };
        for (at, (id, name)) in [("a", "Shell"), ("b", "Live"), ("c", "Shell")]
            .into_iter()
            .enumerate()
        {
            store.lock().unwrap().upsert(posted(id, name), at as u64);
        }
        let (panel, cx) = open_in(MapView::Flow, &store, cx);
        let mut events = cx.events::<ApiMapEvent, _>(&panel);
        assert!(cx.debug_bounds("apimap-operations").is_some());
        // The one with the most calls stands first and opens its own latest request.
        for (row, id) in [("apimap-flow-row-0", "c"), ("apimap-flow-row-1", "b")] {
            click(row, cx);
            let opened = ApiMapEvent::OpenRequest(id.into());
            assert_eq!(events.try_recv().ok(), Some(opened));
        }
        // The address is a branch of the tree, and its operations go by name.
        click("apimap-view-tree", cx);
        events.try_recv().unwrap();
        for (row, id) in [("apimap-row-0", "b"), ("apimap-row-1", "c")] {
            click(row, cx);
            let opened = ApiMapEvent::OpenRequest(id.into());
            assert_eq!(events.try_recv().ok(), Some(opened));
        }
        click("apimap-node-b:gql.solo.test/gql", cx);
        panel.read_with(cx, |panel, _| {
            assert!(!panel.overrides["b:gql.solo.test/gql"])
        });
        // A new call runs to the line of its operation.
        store.lock().unwrap().upsert(posted("d", "Live"), 9_000);
        panel.update(cx, |panel, cx| panel.refresh(cx));
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.pulses[0].operation.as_deref(), Some("Live"))
        });
    }

    #[gpui::test]
    fn flow_row_click_opens_request(cx: &mut TestAppContext) {
        let store = store_of(&["https://solo.test/items/1", "https://solo.test/items/2"]);
        let (panel, cx) = open_in(MapView::Flow, &store, cx);
        let mut opened = cx.events::<ApiMapEvent, _>(&panel);
        assert!(cx.debug_bounds("apimap-host-0").is_some());
        assert!(cx.debug_bounds("apimap-status-0").is_some());
        click("apimap-flow-row-0", cx);
        assert_eq!(
            opened.try_recv().ok(),
            Some(ApiMapEvent::OpenRequest("r1".into()))
        );
    }

    #[gpui::test]
    fn tree_branch_click_folds_and_unfolds(cx: &mut TestAppContext) {
        let store = store_of(&[
            "https://solo.test/v1/a",
            "https://solo.test/v1/b",
            "https://solo.test/other",
        ]);
        let (panel, cx) = open(&store, cx);
        let mut events = cx.events::<ApiMapEvent, _>(&panel);
        // /other hangs on the host, /v1/a and /v1/b on their branch.
        assert!(cx.debug_bounds("apimap-row-2").is_some());

        click("apimap-node-b:solo.test/v1", cx);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.overrides.get("b:solo.test/v1"), Some(&false));
        });
        // The branch is one summary row now, and clicking it opens the branch again.
        click("apimap-row-1", cx);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.overrides.get("b:solo.test/v1"), Some(&true));
        });
        assert!(events.try_recv().is_err());

        // Row 1 is /v1/a again: an endpoint, which opens its request.
        click("apimap-row-1", cx);
        assert_eq!(
            events.try_recv().ok(),
            Some(ApiMapEvent::OpenRequest("r0".into()))
        );
        click("apimap-node-b:solo.test/v1", cx);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.overrides.get("b:solo.test/v1"), Some(&false));
        });
    }

    #[gpui::test]
    fn does_not_ask_to_open_request_evicted_from_buffer(cx: &mut TestAppContext) {
        let store = store_of(&["https://solo.test/items"]);
        let (panel, cx) = open(&store, cx);
        let mut opened = cx.events::<ApiMapEvent, _>(&panel);
        // The request leaves the store while the map still shows its endpoint.
        store.lock().unwrap().clear();
        click("apimap-row-0", cx);
        assert!(opened.try_recv().is_err());
    }

    #[gpui::test]
    fn row_stays_after_request_eviction_but_click_does_not_open(cx: &mut TestAppContext) {
        let store = store_of(&["https://solo.test/items"]);
        let (panel, cx) = open(&store, cx);
        let mut opened = cx.events::<ApiMapEvent, _>(&panel);
        for n in 0..MAX_ENTRIES {
            let patch = RequestPatch {
                resource_type: Some("Document".into()),
                ..request(&format!("d{n}"), "https://solo.test/")
            };
            store.lock().unwrap().upsert(patch, 2_000);
        }
        assert!(store.lock().unwrap().get("r0").is_none());
        panel.update(cx, |panel, cx| panel.refresh(cx));
        cx.run_until_parked();
        panel.read_with(cx, |panel, _| assert_eq!(panel.endpoints.len(), 1));
        click("apimap-row-0", cx);
        assert!(opened.try_recv().is_err());
    }

    #[gpui::test]
    fn picking_domain_from_list_switches_to_it_and_drops_folds(cx: &mut TestAppContext) {
        let store = store_of(&TWO_DOMAINS);
        let (panel, cx) = open(&store, cx);
        click("apimap-node-h:api.example.com", cx);
        // The list is not there until the select is clicked.
        click("apimap-domain", cx);
        panel.read_with(cx, |panel, _| assert!(panel.menu_open));

        // Choosing the domain already shown changes nothing, as with a <select>.
        click("apimap-domain-option-0", cx);
        panel.read_with(cx, |panel, _| {
            assert!(!panel.menu_open);
            assert_eq!(panel.picked, None);
            assert_eq!(panel.overrides.len(), 1);
        });

        click("apimap-domain", cx);
        click("apimap-domain-option-1", cx);
        panel.read_with(cx, |panel, _| {
            assert!(!panel.menu_open);
            assert_eq!(panel.picked.as_deref(), Some("other.test"));
            assert!(panel.overrides.is_empty());
            assert_eq!(panel.current_domain().as_deref(), Some("other.test"));
        });
    }

    #[gpui::test]
    fn clicking_outside_list_closes_only_list(cx: &mut TestAppContext) {
        let store = store_of(&TWO_DOMAINS);
        let (panel, cx) = open(&store, cx);
        let mut opened = cx.events::<ApiMapEvent, _>(&panel);
        click("apimap-domain", cx);
        // The click lands on a row, but the open list swallows it.
        click("apimap-row-0", cx);
        panel.read_with(cx, |panel, _| assert!(!panel.menu_open));
        assert!(opened.try_recv().is_err());
    }

    #[gpui::test]
    fn hovering_flow_row_marks_it_and_leaving_clears_hover(cx: &mut TestAppContext) {
        let store = store_of(&TWO_DOMAINS);
        let (panel, cx) = open_in(MapView::Flow, &store, cx);
        let row = cx
            .debug_bounds("apimap-flow-row-1")
            .expect("the second row");
        cx.simulate_mouse_move(row.center(), None, Modifiers::none());
        cx.run_until_parked();
        panel.read_with(cx, |panel, _| {
            assert!(
                panel
                    .hover
                    .as_deref()
                    .is_some_and(|key| key.starts_with("r:GET "))
            );
        });

        let toolbar = cx.debug_bounds("apimap-legend").expect("the toolbar");
        cx.simulate_mouse_move(toolbar.center(), None, Modifiers::none());
        cx.run_until_parked();
        panel.read_with(cx, |panel, _| assert_eq!(panel.hover, None));
    }

    #[gpui::test]
    fn leave_event_from_other_node_keeps_current_highlight(cx: &mut TestAppContext) {
        let store = store_of(&TWO_DOMAINS);
        let (panel, cx) = open(&store, cx);
        panel.update(cx, |panel, cx| {
            panel.set_hover("b", true, cx);
            panel.set_hover("a", false, cx);
            assert_eq!(panel.hover.as_deref(), Some("b"));
            panel.set_hover("b", false, cx);
            assert_eq!(panel.hover, None);
        });
    }

    #[gpui::test]
    fn new_traffic_appears_on_map_only_after_refresh(cx: &mut TestAppContext) {
        let store = store_of(&["https://solo.test/items"]);
        let (panel, cx) = open(&store, cx);
        let patch = RequestPatch {
            method: Some("POST".into()),
            resource_type: Some("XHR".into()),
            ..request("late", "https://solo.test/orders")
        };
        store.lock().unwrap().upsert(patch, 9_000);
        panel.read_with(cx, |panel, _| assert_eq!(panel.endpoints.len(), 1));
        panel.update(cx, |panel, cx| panel.refresh(cx));
        cx.run_until_parked();
        panel.read_with(cx, |panel, _| assert_eq!(panel.endpoints.len(), 2));
        assert!(cx.debug_bounds("apimap-row-1").is_some());
    }

    #[gpui::test]
    fn first_refresh_launches_no_pulse(cx: &mut TestAppContext) {
        let store = store_of(&TWO_DOMAINS);
        let (panel, cx) = open(&store, cx);
        panel.read_with(cx, |panel, _| assert!(panel.pulses.is_empty()));
        // Reading the same capture again brings nothing new either.
        panel.update(cx, |panel, cx| panel.refresh(cx));
        panel.read_with(cx, |panel, _| assert!(panel.pulses.is_empty()));
    }

    #[gpui::test]
    fn arrival_launches_one_pulse(cx: &mut TestAppContext) {
        let store = store_of(&["https://solo.test/items"]);
        let (panel, cx) = open(&store, cx);
        store
            .lock()
            .unwrap()
            .upsert(request("next", "https://solo.test/items"), 9_000);
        // Read before a frame is drawn: the pulse lives well under a second.
        panel.update(cx, |panel, cx| panel.refresh(cx));
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.pulses.len(), 1);
            assert_eq!(panel.pulses[0].key, "GET https://solo.test/items");
            assert_eq!(panel.pulses[0].status, Some(200));
        });
        // A second call while the first pulse is young rides along with it.
        store
            .lock()
            .unwrap()
            .upsert(request("again", "https://solo.test/items"), 9_001);
        panel.update(cx, |panel, cx| panel.refresh(cx));
        panel.read_with(cx, |panel, _| assert_eq!(panel.pulses.len(), 1));
    }

    #[gpui::test]
    fn a_pulse_and_the_hover_of_a_sibling_land_on_its_folded_row(cx: &mut TestAppContext) {
        let run = r#"{"tool":"a","result":{"ok":true}}"#;
        let answered = |id: &str, url: &str| RequestPatch {
            mime_type: Some("application/json".into()),
            response_body: Some(run.into()),
            ..request(id, url)
        };
        let store = store_of(&[]);
        let (panel, cx) = open(&store, cx);
        let tool = |name: &str| format!("https://solo.test/v1/tools/{name}/run");
        store
            .lock()
            .unwrap()
            .upsert(answered("a", &tool("tool01")), 9_000);
        store
            .lock()
            .unwrap()
            .upsert(answered("b", &tool("tool02")), 9_001);
        panel.update(cx, |panel, cx| {
            panel.refresh(cx);
            panel.hover = Some("GET https://solo.test/v1/tools/tool02/run".into());
            panel.pulses.clear();
        });
        // The third sibling folds the rows while the panel is open.
        store
            .lock()
            .unwrap()
            .upsert(answered("c", &tool("tool15")), 9_002);
        store
            .lock()
            .unwrap()
            .upsert(answered("d", &tool("tool02")), 9_003);
        panel.update(cx, |panel, cx| panel.refresh(cx));
        // The answers are read when the panel draws.
        cx.run_until_parked();
        let row = "GET https://solo.test/v1/tools/:id/run";
        panel.read_with(cx, |panel, _| {
            assert_eq!(keys_of(&panel.endpoints), [row]);
            assert_eq!(panel.endpoints[0].count, 4);
            assert_eq!(panel.hover.as_deref(), Some(row));
            assert!(!panel.pulses.is_empty());
            assert!(panel.pulses.iter().all(|pulse| pulse.key == row));
        });
    }

    fn answered_by(id: &str, url: &str, body: &str) -> RequestPatch {
        RequestPatch {
            mime_type: Some("application/json".into()),
            response_body: Some(body.into()),
            ..request(id, url)
        }
    }

    #[gpui::test]
    fn answers_are_read_only_when_the_panel_draws(cx: &mut TestAppContext) {
        let store = store_of(&[]);
        let (panel, cx) = open_in(MapView::Flow, &store, cx);
        let run = r#"{"tool":"a","result":{"ok":true}}"#;
        for (n, name) in ["tool01", "tool02", "tool15"].iter().enumerate() {
            let url = format!("https://solo.test/v1/tools/{name}/run");
            store
                .lock()
                .unwrap()
                .upsert(answered_by(name, &url, run), 9_000 + n as u64);
        }
        // A refresh while nothing draws reads no answer: three rows.
        panel.update(cx, |panel, cx| {
            panel.refresh(cx);
            assert_eq!(panel.endpoints.len(), 3);
            assert_eq!(panel.endpoint_count(), 3);
        });
        cx.run_until_parked();
        panel.read_with(cx, |panel, _| {
            // The header count and the Flow row of the folded family.
            assert_eq!(panel.endpoint_count(), 1);
            let groups = hosts(&panel.endpoints, "solo.test");
            assert_eq!(groups.len(), 1);
            assert_eq!(groups[0].hits, 3);
            assert_eq!(groups[0].eps.len(), 1);
            assert_eq!(groups[0].eps[0].count, 3);
        });
    }

    #[gpui::test]
    fn hide_static_hides_a_folded_json_family(cx: &mut TestAppContext) {
        let store = store_of(&[]);
        let bundle = r#"{"hello":"h","bye":"b"}"#;
        for (n, locale) in ["en-us", "ko-kr", "ja-jp"].iter().enumerate() {
            let url = format!("https://solo.test/locales/{locale}.json");
            store
                .lock()
                .unwrap()
                .upsert(answered_by(locale, &url, bundle), 9_000 + n as u64);
        }
        store
            .lock()
            .unwrap()
            .upsert(request("api", "https://solo.test/v1/me"), 9_010);
        let shared = store.clone();
        let (panel, cx) = cx.add_window_view(move |_, cx| {
            ApiMapPanel::new(shared, MapView::Flow, true, Lang::En, ThemeMode::Light, cx)
        });
        cx.run_until_parked();
        panel.read_with(cx, |panel, _| {
            assert_eq!(keys_of(&panel.endpoints), ["GET https://solo.test/v1/me"]);
        });
        panel.update(cx, |panel, cx| panel.set_hide_static(false, cx));
        cx.run_until_parked();
        panel.read_with(cx, |panel, _| {
            let mut keys = keys_of(&panel.endpoints);
            keys.sort();
            assert_eq!(
                keys,
                [
                    "GET https://solo.test/locales/:id.json",
                    "GET https://solo.test/v1/me"
                ]
            );
        });
    }

    fn keys_of(endpoints: &[ApiEndpoint]) -> Vec<&str> {
        endpoints.iter().map(|ep| ep.key.as_str()).collect()
    }
}
