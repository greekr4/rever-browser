//! The parameter tables of an API scan's report: for each endpoint of a host with a
//! section, what its captured calls sent (path, query, header and body fields) and
//! what they answered (the fields of a JSON answer and the status codes). Built from
//! the capture only, with no model.
//!
//! The examples come from the owner's real traffic and the report is a file the owner
//! may share, so [`example`] shows a value only when it is plainly not personal: a
//! boolean, null, a short number, or a short identifier-like word in the path or the
//! query. A name that looks like a secret or personal data is masked, an id keeps its
//! shape and not its value, and every other value (every string of a body included)
//! shows its type only. A key of a JSON map that looks like data is written `{key}`.

use rever_ui_apimap::api_map_panel::{ApiEndpoint, Arrival, EndpointMap};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};

use regex::Regex;
use rever_analysis::operation::{Operations, operation_of};
use rever_api_export::capture::is_api_call;
use rever_cli_spec::cli_spec::CliCommand;
pub(crate) use rever_cli_spec::field_name::key_segment;
use rever_cli_spec::field_name::{is_uuid, long_hex};
use rever_cli_spec::shelf::ShelfEndpoint;
use rever_core::call_kind::{CallKind, call_kind, http_address};
use rever_core::secret_scan::{is_sensitive_field, is_sign_in_key};
use rever_core::traffic::{StoredRequest, TrafficStore, status_text};
use rever_scan_report::{EndpointRow, Table};
use rever_ui_kit::i18n::Lang;
use serde_json::Value;

use crate::scan_credentials::{Credentials, cookies, credential_name, real_value, shown};
use crate::scan_items::Names;
use crate::scan_report::{ApiHosts, command_for, hidden_endpoint, kind_of, md_text, scrub, slot};

/// The newest calls of one endpoint a table reads.
pub(crate) const CALLS_READ: usize = 20;
/// The levels of a nested body or answer a table goes into: `a.b.c.d`.
const DEPTH: usize = 4;
/// The elements of an array whose fields a table reads.
const ELEMENTS: usize = 5;
/// The rows of one table. The caption counts the rest.
const ROWS: usize = 60;
/// The letters of the name of an operation a table shows.
const OPERATION: usize = 48;
/// The bytes of a body or an answer a table reads: a larger one is not read.
const BODY_MAX: usize = 1024 * 1024;
/// Calls under which "yes" says how many calls it is from.
const FEW_CALLS: usize = 5;

/// Parts of a name that mark a secret or personal data: its value is never shown.
const PRIVATE_WORDS: [&str; 34] = [
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
    "key",
    "session",
    "auth",
    "cookie",
    "csrf",
    "xsrf",
    "signature",
    "credential",
    "phone",
    "mobile",
    "tel",
    "email",
    "mail",
    "name",
    "address",
    "birth",
    "ssn",
    "card",
    "otp",
    "pw",
    "pass",
    "pin",
    "addr",
    "nick",
    "hp",
    "jumin",
    "rrn",
    "code",
    "nonce",
];

/// Request headers a table lists besides the endpoint's own and the sign-in keys
/// ([`is_sign_in_key`]): the rest are what any browser sends.
const LISTED_HEADERS: [&str; 4] = ["authorization", "cookie", "content-type", "x-api-key"];

/// Where a request carries a parameter, in the order a table lists them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Place {
    Path,
    Query,
    Header,
    Body,
}

/// What a table shows as the example of a parameter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Example {
    /// A value plainly not personal: see [`example`].
    Text(String),
    /// A value never shown: its name looks like a secret or personal data, or the
    /// value itself looks like one.
    Masked,
    /// An id: its shape (`uuid`, `hex`, `number`, `id`) and not its value.
    Shape(&'static str),
    /// No example, the type only: an object, an array, or a value that may be
    /// personal.
    None,
}

/// One parameter of an endpoint over its captured calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Param {
    pub(crate) place: Place,
    /// The name, or the dotted path of a nested body field (`items[].id`).
    pub(crate) name: String,
    /// The JSON types seen, in the order first seen.
    pub(crate) types: Vec<&'static str>,
    /// The calls that sent it.
    pub(crate) seen: usize,
    /// The calls that could have sent it: all of them, or those with a body read.
    pub(crate) of: usize,
    /// From the newest call that sent it.
    pub(crate) example: Example,
}

/// What the captured calls of one endpoint show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Params {
    pub(crate) calls: usize,
    pub(crate) request: Vec<Param>,
    /// Calls whose body is neither JSON nor a form, so it was not read.
    pub(crate) unread_bodies: usize,
    /// Calls whose body was cut or is over [`BODY_MAX`], so it was not read.
    pub(crate) cut_bodies: usize,
    /// The fields of the JSON answers, with their types.
    pub(crate) response: Vec<(String, Vec<&'static str>)>,
    pub(crate) statuses: Vec<u16>,
}

/// Whether `row` is a call of the scan's own pages: made in one of its tabs `tabs`
/// after it started at `since`. The tables read no other row, so a value the user
/// sent in another tab, before the scan or after it from the same tab, is never shown.
pub(crate) fn scan_row(row: &StoredRequest, since: u64, tabs: &HashSet<u64>) -> bool {
    row.started_at >= since && row.tab_id.is_some_and(|tab| tabs.contains(&tab))
}

/// Per-scan budget for retained rows. Charge for the row, its strings and header
/// entries, not just bodies. Never copy a stack or a binary response.
const KEEP_BYTES: usize = 8 * 1024 * 1024;
const KEEP_BODY: usize = 128 * 1024;
const KEEP_ROWS: usize = 1024;

/// Owned by a single run. The traffic store holds only a weak reference.
pub(crate) struct ScanCapture {
    pub map: EndpointMap,
    pub tabs: HashSet<u64>,
    /// First sightings evicted between UI updates. No request bodies or headers.
    pending: Vec<Arrival>,
    kept: KeptCalls,
    /// For the machine checks of a Red Team scan, which read only what the store has.
    pub gone: crate::scan::GoneCalls,
    active: bool,
}

impl Default for ScanCapture {
    fn default() -> Self {
        Self {
            map: EndpointMap::uncapped(),
            tabs: HashSet::new(),
            pending: Vec::new(),
            kept: KeptCalls::default(),
            gone: crate::scan::GoneCalls::default(),
            active: false,
        }
    }
}

impl ScanCapture {
    pub(crate) fn attach(
        capture: &Arc<Mutex<Self>>,
        store: &mut TrafficStore,
        since: u64,
        purpose: crate::scan::ScanPurpose,
    ) {
        capture.lock().unwrap().active = true;
        let weak = Arc::downgrade(capture);
        store.observe_evictions(Some(Box::new(move |row, leaving| {
            let Some(capture) = weak.upgrade() else {
                return;
            };
            let mut capture = capture.lock().unwrap();
            if !capture.active {
                return;
            }
            let of_scan = scan_row(&row, since, &capture.tabs);
            let eligible = of_scan && is_api_call(&row);
            if leaving && of_scan && purpose == crate::scan::ScanPurpose::RedTeam {
                capture.gone.add(&row);
            }
            if leaving {
                if eligible {
                    let Self { map, pending, .. } = &mut *capture;
                    let before = map.entries().len();
                    let queued = pending.len();
                    map.observe(&row, pending);
                    if map.entries().len() == before {
                        pending.truncate(queued);
                    }
                }
                capture.map.forget_request(&row.request_id);
            }
            // Red Team needs only the map, never retained samples.
            if eligible && purpose == crate::scan::ScanPurpose::ApiScan {
                capture.kept.keep(row);
            }
        })));
    }

    pub(crate) fn observe(&mut self, rows: &[&StoredRequest], since: u64) -> Vec<Arrival> {
        let mut arrivals = std::mem::take(&mut self.pending);
        if self.active {
            for row in rows.iter().rev() {
                if scan_row(row, since, &self.tabs) && is_api_call(row) {
                    self.map.observe(row, &mut arrivals);
                }
            }
        }
        arrivals
    }

    /// Count `row` whatever tab sent it, and when.
    pub(crate) fn take_in(&mut self, row: &StoredRequest) {
        self.map.observe(row, &mut Vec::new());
    }

    /// What left the traffic so far. The scan goes on.
    pub(crate) fn kept(&self) -> KeptCalls {
        self.kept.clone()
    }

    pub(crate) fn finish(&mut self) -> KeptCalls {
        self.active = false;
        self.pending.clear();
        std::mem::take(&mut self.kept)
    }
}

#[derive(Clone, Default)]
pub(crate) struct KeptCalls {
    rows: std::collections::VecDeque<Sample>,
    bytes: usize,
}

#[derive(Clone)]
struct Sample {
    group: u64,
    size: usize,
    row: StoredRequest,
}

impl KeptCalls {
    /// Eviction normally happens once per call. A body can leave before the
    /// metadata, so merge a later eviction of that same request by id.
    fn keep(&mut self, row: Arc<StoredRequest>) {
        use std::hash::{Hash, Hasher};
        if hidden_endpoint(kind_of(&row), &row.method, &row.url) {
            return;
        }
        let Some((origin, path)) = rever_analysis::endpoints::endpoint_parts(&row) else {
            return;
        };
        // Group ids before a shelf command exists. Final assignment uses the
        // latest shelf and can fold more siblings into one command.
        let mut hash = std::hash::DefaultHasher::new();
        // Where one address does many things, each of them keeps its own calls.
        let does = operation_of(&row);
        (origin, row.method.to_ascii_uppercase(), path, does).hash(&mut hash);
        let group = hash.finish();
        let size = metadata_size(&row);
        if size > KEEP_BYTES || (size > KEEP_BODY && Arc::strong_count(&row) > 1) {
            return;
        }
        let old = self
            .rows
            .iter()
            .position(|s| s.row.request_id == row.request_id)
            .and_then(|i| self.rows.remove(i));
        if let Some(old) = &old {
            self.bytes -= old.size;
        }
        let count = self.rows.iter().filter(|s| s.group == group).count();
        if count >= CALLS_READ {
            let i = self.rows.iter().position(|s| s.group == group).unwrap();
            self.bytes -= self.rows.remove(i).unwrap().size;
        }
        if self.rows.len() == KEEP_ROWS {
            self.bytes -= self.rows.pop_front().unwrap().size;
        }
        // Keep a row for a new endpoint even if older bodies filled the budget.
        if self.bytes + size > KEEP_BYTES {
            for sample in &mut self.rows {
                for (body, cut) in [
                    (
                        &mut sample.row.response_body,
                        &mut sample.row.response_body_truncated,
                    ),
                    (
                        &mut sample.row.request_post_data,
                        &mut sample.row.request_post_data_truncated,
                    ),
                ] {
                    if let Some(text) = body.take() {
                        self.bytes -= text.len();
                        sample.size -= text.len();
                        *cut = Some(true);
                    }
                    if self.bytes + size <= KEEP_BYTES {
                        break;
                    }
                }
                if self.bytes + size <= KEEP_BYTES {
                    break;
                }
            }
        }
        let mut budget = KEEP_BYTES - self.bytes;
        if size > budget {
            return;
        }
        // On FIFO eviction we normally own the row. Move its data instead of
        // copying it under the lock. A shared row can only cost a bounded copy.
        let mut saved = match Arc::try_unwrap(row) {
            Ok(mut owned) => {
                budget -= size;
                owned.initiator_stack = None;
                owned.initiator_type = None;
                owned.initiator_url = None;
                owned.response_body_error = None;
                owned.host = String::new();
                if owned.response_body_base64 == Some(true) {
                    owned.response_body = None;
                }
                for (body, cut) in [
                    (
                        &mut owned.request_post_data,
                        &mut owned.request_post_data_truncated,
                    ),
                    (&mut owned.response_body, &mut owned.response_body_truncated),
                ] {
                    if let Some(text) = body {
                        if text.len() <= KEEP_BODY.min(budget) {
                            text.shrink_to_fit();
                            budget -= text.len();
                        } else {
                            *body = None;
                            *cut = Some(true);
                        }
                    }
                }
                owned
            }
            Err(shared) => {
                let Some(mut saved) = copy_metadata(&shared, &mut budget) else {
                    return;
                };
                copy_bodies(&mut saved, &shared, KEEP_BODY, &mut budget);
                saved
            }
        };
        if let Some(previous) = old {
            copy_bodies(&mut saved, &previous.row, KEEP_BODY, &mut budget);
        }
        let size = KEEP_BYTES - self.bytes - budget;
        self.bytes += size;
        self.rows.push_back(Sample {
            group,
            size,
            row: saved,
        });
    }

    /// Consume the eviction samples and supplement them from a frozen live
    /// snapshot. This runs after the traffic lock has been released.
    pub(crate) fn merged(
        self,
        live: &[Arc<StoredRequest>],
        since: u64,
        tabs: &HashSet<u64>,
    ) -> Vec<StoredRequest> {
        use crate::scan_credentials::{BODY_SEARCHED, TOTAL_SEARCHED};
        let mut budget = TOTAL_SEARCHED;
        let mut kept: Vec<_> = self.rows.into_iter().rev().map(|s| s.row).collect();
        let mut live: Vec<_> = live
            .iter()
            .map(Arc::as_ref)
            .filter(|r| scan_row(r, since, tabs))
            .collect();
        live.sort_by_key(|r| !is_api_call(r));
        let mut rows = Vec::new();
        // Reserve metadata before large page files or answers can consume the budget.
        let mut extra = Vec::new();
        for row in live {
            if let Some(copy) = copy_metadata(row, &mut budget) {
                extra.push((copy, row));
            }
        }
        for (mut copy, row) in extra {
            copy_bodies(&mut copy, row, BODY_SEARCHED, &mut budget);
            // The response body may have left before the status, headers or
            // finish time arrived. Move only bodies missing from the live row.
            if let Some(i) = kept.iter().position(|s| s.request_id == row.request_id) {
                let saved = kept.remove(i);
                if row.request_post_data.is_none() && saved.request_post_data.is_some() {
                    copy.request_post_data = saved.request_post_data;
                    copy.request_post_data_base64 = saved.request_post_data_base64;
                    copy.request_post_data_truncated = saved.request_post_data_truncated;
                }
                if row.response_body.is_none() && saved.response_body.is_some() {
                    copy.response_body = saved.response_body;
                    copy.response_body_truncated = saved.response_body_truncated;
                }
            }
            rows.push(copy);
        }
        rows.extend(kept);
        rows.sort_by_key(|row| std::cmp::Reverse(row.started_at));
        rows
    }
}

pub(crate) fn mark(hosts: &mut ApiHosts, rows: &[StoredRequest], seen: &[ApiEndpoint]) {
    let index = Index::new(hosts, rows);
    for host in &mut hosts.full {
        let base = &host.site.base_url;
        let mut observed: HashSet<_> = seen
            .iter()
            .filter(|r| r.origin == *base)
            .filter_map(|r| command_for(&host.site, &r.method, &r.path))
            .map(|ep| ep.command.name.clone())
            .collect();
        for ep in &mut host.site.endpoints {
            let calls = || index.all_calls(&ep.command.method, base, &ep.command.path);
            // The app answered what it held, not the site.
            let answered = calls().find(|row| !row.kept_back());
            let newest = answered.or_else(|| calls().next());
            // Only the report's command copy supplies the summary's evidence.
            ep.command.evidence_request_ids.clear();
            if let Some(row) = newest {
                ep.command.evidence_request_ids.push(row.request_id.clone());
                observed.insert(ep.command.name.clone());
            }
        }
        host.observed = Some(observed);
    }
}

fn metadata_size(row: &StoredRequest) -> usize {
    let mut size = size_of::<StoredRequest>()
        + row.url.len()
        + row.request_id.len()
        + row.method.len()
        + row.resource_type.len()
        + row.mime_type.as_ref().map_or(0, String::len);
    for headers in [&row.request_headers, &row.response_headers]
        .into_iter()
        .flatten()
    {
        size += headers
            .iter()
            .map(|(k, v)| 128 + k.len() + v.len())
            .sum::<usize>();
    }
    size
}

fn copy_metadata(row: &StoredRequest, budget: &mut usize) -> Option<StoredRequest> {
    *budget = budget.checked_sub(metadata_size(row))?;
    Some(StoredRequest {
        request_id: row.request_id.clone(),
        url: row.url.clone(),
        method: row.method.clone(),
        resource_type: row.resource_type.clone(),
        started_at: row.started_at,
        completed_at: row.completed_at,
        tab_id: row.tab_id,
        status: row.status,
        mime_type: row.mime_type.clone(),
        request_headers: row.request_headers.clone(),
        response_headers: row.response_headers.clone(),
        request_post_data_base64: row.request_post_data_base64,
        request_post_data_truncated: row.request_post_data_truncated,
        response_body_truncated: row.response_body_truncated,
        let_go: row.let_go,
        ..Default::default()
    })
}

fn copy_bodies(saved: &mut StoredRequest, row: &StoredRequest, limit: usize, budget: &mut usize) {
    let mut copy = |target: &mut Option<String>,
                    cut: &mut Option<bool>,
                    source: Option<(&String, Option<bool>)>| {
        if let Some((text, truncated)) = source
            && target.is_none()
        {
            if text.len() <= limit.min(*budget) {
                *budget -= text.len();
                *target = Some(text.clone());
                *cut = truncated;
            } else if limit == crate::scan_credentials::BODY_SEARCHED && *budget > 0 {
                // The live credential search also reads prefixes of large page files.
                let end = text.floor_char_boundary(limit.min(*budget));
                *budget -= end;
                *target = Some(text[..end].to_owned());
                *cut = Some(true);
            } else {
                *cut = Some(true);
            }
        }
    };
    copy(
        &mut saved.request_post_data,
        &mut saved.request_post_data_truncated,
        row.request_post_data
            .as_ref()
            .map(|s| (s, row.request_post_data_truncated)),
    );
    if row.response_body_base64 != Some(true) {
        copy(
            &mut saved.response_body,
            &mut saved.response_body_truncated,
            row.response_body
                .as_ref()
                .map(|s| (s, row.response_body_truncated)),
        );
    }
}

/// The calls of each endpoint of the hosts of `hosts` with a section in `captured`
/// (newest first): the host's index in [`ApiHosts::full`], the endpoint, and its newest
/// calls, at most [`CALLS_READ`]: the calls its tables read.
pub(crate) fn endpoint_calls<'a, 'h>(
    hosts: &'h ApiHosts,
    captured: impl IntoIterator<Item = &'a StoredRequest>,
) -> Vec<(usize, &'h ShelfEndpoint, Vec<&'a StoredRequest>)> {
    let index = Index::new(hosts, captured);
    let mut out = Vec::new();
    for (at, host) in hosts.full.iter().enumerate() {
        for endpoint in &host.site.endpoints {
            let command = &endpoint.command;
            let calls = index.calls(&command.method, &host.site.base_url, &command.path);
            out.push((at, endpoint, calls));
        }
    }
    out
}

/// Each call in `captured` of an endpoint of the hosts of `hosts` with a section, by its
/// request id: the host's index in [`ApiHosts::full`] and the endpoint. Every call,
/// not only the newest [`CALLS_READ`].
pub(crate) fn endpoint_of<'a, 'h>(
    hosts: &'h ApiHosts,
    captured: impl IntoIterator<Item = &'a StoredRequest>,
) -> HashMap<&'a str, (usize, &'h ShelfEndpoint)> {
    let index = Index::new(hosts, captured);
    let mut out = HashMap::new();
    for (at, host) in hosts.full.iter().enumerate() {
        for endpoint in &host.site.endpoints {
            let command = &endpoint.command;
            for row in index.all_calls(&command.method, &host.site.base_url, &command.path) {
                out.entry(row.request_id.as_str()).or_insert((at, endpoint));
            }
        }
    }
    out
}

/// Assign once per call, even when multiple templates could match.
#[derive(Default)]
struct Index<'a> {
    rows: HashMap<(String, String, String), Vec<&'a StoredRequest>>,
    preflight: HashSet<(String, String, String)>,
}

impl<'a> Index<'a> {
    fn new(hosts: &ApiHosts, captured: impl IntoIterator<Item = &'a StoredRequest>) -> Self {
        let mut index = Self::default();
        for row in captured {
            let options = row.method.eq_ignore_ascii_case("OPTIONS");
            if rever_core::traffic::is_framework_path(&row.url) || (!options && !is_api_call(row)) {
                continue;
            }
            let Ok(url) = url::Url::parse(&http_address(&row.url)) else {
                continue;
            };
            let origin = url.origin().ascii_serialization();
            let Some(host) = hosts.full.iter().find(|h| h.site.base_url == origin) else {
                continue;
            };
            if options {
                let method = row
                    .request_headers
                    .iter()
                    .flatten()
                    .find(|(key, _)| key.eq_ignore_ascii_case("access-control-request-method"))
                    .map(|(_, v)| v.as_str());
                for ep in &host.site.endpoints {
                    let c = &ep.command;
                    if method.is_none_or(|m| m.eq_ignore_ascii_case(&c.method))
                        && command_for(&host.site, &c.method, url.path())
                            .is_some_and(|matched| std::ptr::eq(ep, matched))
                    {
                        index
                            .preflight
                            .insert((origin.clone(), c.method.clone(), c.path.clone()));
                    }
                }
            } else if let Some(ep) = command_for(&host.site, &row.method, url.path()) {
                let c = &ep.command;
                index
                    .rows
                    .entry((origin, c.method.to_ascii_uppercase(), c.path.clone()))
                    .or_default()
                    .push(row);
            }
        }
        index
    }

    fn calls(&self, method: &str, base_url: &str, template: &str) -> Vec<&'a StoredRequest> {
        self.all_calls(method, base_url, template)
            .take(CALLS_READ)
            .collect()
    }

    fn all_calls(
        &self,
        method: &str,
        base_url: &str,
        template: &str,
    ) -> impl Iterator<Item = &'a StoredRequest> {
        self.rows
            .get(&(
                base_url.to_owned(),
                method.to_ascii_uppercase(),
                template.to_owned(),
            ))
            .into_iter()
            .flatten()
            .copied()
    }
}

/// What `calls` (newest first) of `endpoint` sent and answered.
pub(crate) fn params(endpoint: &ShelfEndpoint, calls: &[&StoredRequest]) -> Params {
    let mut out = Params {
        calls: calls.len(),
        ..Params::default()
    };
    let template: Vec<&str> = endpoint.command.path.split('/').collect();
    let own_headers: Vec<String> = endpoint
        .command
        .session_headers
        .iter()
        .chain(endpoint.command.headers.keys())
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let mut request: Vec<Param> = Vec::new();
    let mut bodies = 0;
    let mut response: Vec<(String, Vec<&'static str>)> = Vec::new();
    let mut statuses: Vec<u16> = Vec::new();
    for call in calls {
        let mut sent: Vec<(Place, String, &'static str, Example)> = Vec::new();
        if let Ok(url) = url::Url::parse(&call.url) {
            for (part, value) in template.iter().zip(url.path().split('/')) {
                if let Some((name, suffix)) = slot(part) {
                    let name = name.to_owned();
                    let value = scalar(value.strip_suffix(suffix).unwrap_or(value));
                    sent.push((
                        Place::Path,
                        name.clone(),
                        kind(&value),
                        example(Place::Path, &name, &value),
                    ));
                }
            }
            for (name, value) in url.query_pairs() {
                let value = scalar(&value);
                let name = key_segment(&name);
                sent.push((
                    Place::Query,
                    name.clone(),
                    kind(&value),
                    example(Place::Query, &name, &value),
                ));
            }
        }
        for (name, value) in call.request_headers.iter().flatten() {
            let lower = name.to_ascii_lowercase();
            if LISTED_HEADERS.contains(&lower.as_str())
                || own_headers.contains(&lower)
                || is_sign_in_key(&lower)
            {
                let value = Value::String(value.clone());
                sent.push((
                    Place::Header,
                    lower.clone(),
                    "string",
                    example(Place::Header, &lower, &value),
                ));
            }
        }
        match call.request_text().filter(|body| !body.is_empty()) {
            None if call.request_post_data_truncated == Some(true) => out.cut_bodies += 1,
            None => {}
            Some(body)
                if body.len() > BODY_MAX || call.request_post_data_truncated == Some(true) =>
            {
                out.cut_bodies += 1
            }
            Some(body) => match read_body(&body, content_type(call).as_deref()) {
                Some(fields) => {
                    bodies += 1;
                    sent.extend(
                        fields
                            .into_iter()
                            .map(|(name, kind, example)| (Place::Body, name, kind, example)),
                    );
                }
                None => out.unread_bodies += 1,
            },
        }
        // What somebody typed into a page's form is not shown, just what it is called.
        if matches!(call_kind(call), Some(CallKind::Form | CallKind::Download)) {
            for (place, _, _, example) in &mut sent {
                if matches!(place, Place::Query | Place::Body) {
                    *example = Example::None;
                }
            }
        }
        // Each parameter counts once per call.
        let mut counted: HashSet<(Place, String)> = HashSet::new();
        for (place, name, kind, example) in sent {
            let first = counted.insert((place, name.clone()));
            match request
                .iter_mut()
                .find(|param| param.place == place && param.name == name)
            {
                Some(param) => {
                    if first {
                        param.seen += 1;
                    }
                    if !param.types.contains(&kind) {
                        param.types.push(kind);
                    }
                }
                None => request.push(Param {
                    place,
                    name,
                    types: vec![kind],
                    seen: 1,
                    of: 0,
                    example,
                }),
            }
        }
        if let Some(answer) = json_answer(call) {
            let mut fields = Vec::new();
            flatten("", &answer, 0, &mut fields);
            for (path, kind, _) in fields {
                match response.iter_mut().find(|(known, _)| *known == path) {
                    Some((_, kinds)) if !kinds.contains(&kind) => kinds.push(kind),
                    Some(_) => {}
                    None => response.push((path, vec![kind])),
                }
            }
        }
        if let Some(status) = call.site_status().filter(|status| *status > 0)
            && !statuses.contains(&status)
        {
            statuses.push(status);
        }
    }
    for param in &mut request {
        param.of = if param.place == Place::Body {
            bodies
        } else {
            calls.len()
        };
    }
    // Stable: the first-seen order stays within each place.
    request.sort_by_key(|param| param.place);
    statuses.sort_unstable();
    out.request = request;
    out.response = response;
    out.statuses = statuses;
    out
}

/// The `content-type` a call sent, lower case.
fn content_type(call: &StoredRequest) -> Option<String> {
    call.request_headers
        .iter()
        .flatten()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.to_ascii_lowercase())
}

/// The fields of a request body: JSON by its dotted paths, or a URL-encoded form.
/// `None` for any other body.
fn read_body(
    body: &str,
    content_type: Option<&str>,
) -> Option<Vec<(String, &'static str, Example)>> {
    let mut fields = Vec::new();
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        flatten("", &value, 0, &mut fields);
        return Some(fields);
    }
    if content_type.is_some_and(|kind| kind.contains("multipart/form-data")) {
        return Some(multipart_fields(body));
    }
    let form = content_type.is_some_and(|kind| kind.contains("x-www-form-urlencoded"))
        || (content_type.is_none() && body.contains('=') && !body.contains(char::is_whitespace));
    if !form {
        return None;
    }
    for (name, value) in url::form_urlencoded::parse(body.as_bytes()) {
        let value = scalar(&value);
        let name = key_segment(&name);
        let example = example(Place::Body, &name, &value);
        fields.push((name, kind(&value), example));
    }
    Some(fields)
}

/// The fields of a multipart form by name. No value of one is read.
fn multipart_fields(body: &str) -> Vec<(String, &'static str, Example)> {
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?im)^content-disposition:\s*form-data;.*?\bname="([^"\r\n]+)"(.*)$"#)
            .expect("constant pattern")
    });
    FIELD
        .captures_iter(body)
        .map(|field| {
            let kind = if field[2].contains("filename") {
                "file"
            } else {
                "string"
            };
            (key_segment(&field[1]), kind, Example::None)
        })
        .collect()
}

/// The JSON answer of a call, when it has one as text.
fn json_answer(call: &StoredRequest) -> Option<Value> {
    let json = call
        .mime_type
        .as_deref()
        .is_some_and(|mime| mime.to_ascii_lowercase().contains("json"));
    if !json || call.response_body_base64 == Some(true) {
        return None;
    }
    let body = call.response_body.as_deref()?;
    if body.len() > BODY_MAX {
        return None;
    }
    serde_json::from_str(body).ok()
}

/// Each field of `value` under `path`, as its dotted path, its type and its example
/// (as a body field's). An object's fields go [`DEPTH`] levels deep, and an array's
/// elements are read as one (`items[]`), from the first [`ELEMENTS`] of them. A key
/// that looks like data is written `{key}` ([`key_segment`]), and equal paths merge.
fn flatten(
    path: &str,
    value: &Value,
    depth: usize,
    out: &mut Vec<(String, &'static str, Example)>,
) {
    let mut push = |path: String| {
        if !out.iter().any(|(known, ..)| *known == path) {
            let example = example(Place::Body, &path, value);
            out.push((path, kind(value), example));
        }
    };
    match value {
        Value::Object(map) if depth < DEPTH && !map.is_empty() => {
            for (key, child) in map {
                let key = key_segment(key);
                let child_path = if path.is_empty() {
                    key
                } else {
                    format!("{path}.{key}")
                };
                flatten(&child_path, child, depth + 1, out);
            }
        }
        Value::Array(items) if depth < DEPTH && !items.is_empty() => {
            let child_path = format!("{path}[]");
            for item in items.iter().take(ELEMENTS) {
                flatten(&child_path, item, depth + 1, out);
            }
        }
        _ if path.is_empty() => {}
        _ => push(path.to_owned()),
    }
}

/// A query, path or form value as the JSON value it reads as.
fn scalar(text: &str) -> Value {
    match text {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => text
            .parse::<i64>()
            .map(Value::from)
            .or_else(|_| text.parse::<f64>().map(Value::from))
            .ok()
            .filter(|_| !text.starts_with('0') || text == "0" || text.starts_with("0."))
            .unwrap_or_else(|| Value::String(text.to_owned())),
    }
}

/// The JSON type of a value.
fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Whether a name or a dotted path looks like it holds a secret or personal data.
pub(crate) fn private(name: &str) -> bool {
    name.split(['.', '[', ']', '-', '_'])
        .filter(|part| !part.is_empty())
        .chain(std::iter::once(name))
        .any(|part| {
            let lower = part.to_ascii_lowercase();
            is_sensitive_field(part) || PRIVATE_WORDS.iter().any(|word| lower.contains(word))
        })
}

/// Whole parts of a name that mark personal data where a substring would mask too
/// much (`age` in `page`, `lat` in `template`).
const PRIVATE_PARTS: [&str; 16] = [
    "user", "u", "login", "handle", "q", "query", "search", "keyword", "age", "dob", "yob",
    "gender", "zip", "lat", "lng", "lon",
];

/// Whether a part of `name` ([`name_parts`]) is one of [`PRIVATE_PARTS`].
pub(crate) fn private_part(name: &str) -> bool {
    name_parts(name)
        .iter()
        .any(|part| PRIVATE_PARTS.contains(&part.as_str()))
}

/// The parts of `name`, lower case: split at any character that is not a letter or a
/// digit and at a lower to upper case step (`userName`).
pub(crate) fn name_parts(name: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut after_lower = false;
    for c in name.chars() {
        if !c.is_alphanumeric() || (c.is_uppercase() && after_lower) {
            parts.push(std::mem::take(&mut part));
        }
        if c.is_alphanumeric() {
            part.extend(c.to_lowercase());
        }
        after_lower = c.is_lowercase() || c.is_ascii_digit();
    }
    parts.push(part);
    parts
}

/// Whether a name is an id's: `id`, `userId`, `user_id`, `ids`.
fn id_name(name: &str) -> bool {
    let last = name
        .rsplit(['.', '[', ']'])
        .find(|part| !part.is_empty())
        .unwrap_or(name);
    let lower = last.to_ascii_lowercase();
    lower == "id"
        || lower == "ids"
        || lower.ends_with("_id")
        || last.ends_with("Id")
        || last.ends_with("ID")
}

/// The example a table shows for the value of `name` sent in `place`. An allow list:
/// a name that looks private is masked, a path slot is an `<id>`, an id or a long
/// number keeps its shape, and a value is shown only when it is a boolean, null, a
/// number under 6 digits, or (in the query, or a content type) a short identifier-like
/// word with fewer than 4 digits.
/// Anything else, every string of a body included, shows its type only.
pub(crate) fn example(place: Place, name: &str, value: &Value) -> Example {
    static WORD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z][A-Za-z0-9_.:-]{0,23}$").expect("constant pattern"));
    static MIME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[a-z]+/[a-z0-9.+-]{1,40}(; ?charset=[A-Za-z0-9-]{1,20})?$")
            .expect("constant pattern")
    });
    if let Some(found) = credential_example(place, name, value) {
        return found;
    }
    if private(name) || private_part(name) {
        return Example::Masked;
    }
    if place == Place::Path {
        // A slot can hold a user name or a slug as well as an id.
        return Example::Shape("id");
    }
    match value {
        Value::Null => Example::Text("null".to_owned()),
        Value::Bool(flag) => Example::Text(flag.to_string()),
        Value::Number(number) => {
            let digits = number
                .to_string()
                .chars()
                .filter(char::is_ascii_digit)
                .count();
            if id_name(name) || digits >= 6 {
                Example::Shape("number")
            } else {
                Example::Text(number.to_string())
            }
        }
        Value::String(text) => {
            let shown = match place {
                Place::Query => WORD.is_match(text),
                Place::Header => name == "content-type" && MIME.is_match(text),
                Place::Path | Place::Body => false,
            };
            if is_uuid(text) {
                Example::Shape("uuid")
            } else if long_hex(text) {
                Example::Shape("hex")
            } else if text.len() >= 6 && text.chars().all(|c| c.is_ascii_digit()) {
                Example::Shape("number")
            } else if id_name(name) && !text.is_empty() {
                Example::Shape("id")
            } else if shown
                && text.chars().filter(char::is_ascii_digit).count() < 4
                && scrub(text) == *text
            {
                Example::Text(text.clone())
            } else {
                Example::None
            }
        }
        Value::Array(_) | Value::Object(_) => Example::None,
    }
}

/// The example of a credential parameter (as the report's Credentials part reads one:
/// [`credential_name`], [`real_value`]): its value where the report prints credential
/// values ([`shown`]), else masked. Of a Cookie header only its credential cookies.
/// `None` for any other parameter.
fn credential_example(place: Place, name: &str, value: &Value) -> Option<Example> {
    let Value::String(text) = value else {
        return None;
    };
    let print = |text: &str| Some(shown(text).map_or(Example::Masked, Example::Text));
    match place {
        Place::Path => None,
        Place::Header if name == "authorization" => {
            let token = text.trim().rsplit(' ').next().unwrap_or_default();
            if real_value(token) { print(text) } else { None }
        }
        Place::Header if name == "cookie" => {
            let kept: Vec<String> = cookies(text)
                .filter(|(name, value)| credential_name(name) && real_value(value))
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            if kept.is_empty() {
                None
            } else {
                print(&kept.join("; "))
            }
        }
        _ if credential_name(name) && real_value(text) => print(text),
        _ => None,
    }
}

/// The tables of `params` in `lang`: a request table and a response table, or a
/// note line where there is nothing to list.
pub(crate) fn tables(params: &Params, lang: Lang) -> Vec<Table> {
    let t = |key: &'static str| lang.t(key).to_owned();
    let note = |caption: String| Table {
        caption,
        ..Table::default()
    };
    if params.calls == 0 {
        return vec![note(t("apiScan.params.notKept"))];
    }
    let mut out = Vec::new();
    let more = |shown: usize, all: usize| {
        if all > shown {
            let n = (all - shown).to_string();
            format!(" ({})", t("apiScan.params.more").replace("{n}", &n))
        } else {
            String::new()
        }
    };
    if params.request.is_empty() {
        out.push(note(t("apiScan.params.noInput")));
    } else {
        let caption = t("apiScan.params.request").replace("{n}", &params.calls.to_string());
        out.push(Table {
            caption: format!("{caption}{}", more(ROWS, params.request.len())),
            head: [
                "apiScan.params.name",
                "apiScan.params.where",
                "apiScan.params.type",
                "apiScan.params.required",
                "apiScan.params.example",
            ]
            .into_iter()
            .map(t)
            .collect(),
            rows: params
                .request
                .iter()
                .take(ROWS)
                .map(|param| {
                    vec![
                        param.name.clone(),
                        t(match param.place {
                            Place::Path => "apiScan.params.path",
                            Place::Query => "apiScan.params.query",
                            Place::Header => "apiScan.params.header",
                            Place::Body => "apiScan.params.body",
                        }),
                        param.types.join(" | "),
                        required(param, lang),
                        match &param.example {
                            Example::Text(text) => text.clone(),
                            Example::Masked => t("apiScan.params.masked"),
                            Example::Shape(shape) => format!("<{shape}>"),
                            Example::None => String::new(),
                        },
                    ]
                })
                .collect(),
        });
    }
    if params.unread_bodies > 0 {
        out.push(note(
            t("apiScan.params.notRead").replace("{n}", &params.unread_bodies.to_string()),
        ));
    }
    if params.cut_bodies > 0 {
        out.push(note(
            t("apiScan.params.cut").replace("{n}", &params.cut_bodies.to_string()),
        ));
    }
    let status = match params.statuses.as_slice() {
        [] => String::new(),
        codes => format!(
            " ({})",
            t("apiScan.params.status").replace(
                "{codes}",
                &codes
                    .iter()
                    .map(|code| status_text(*code, lang.t("status.held")))
                    .collect::<Vec<_>>()
                    .join(&t("apiScan.params.or")),
            )
        ),
    };
    if params.response.is_empty() {
        out.push(note(format!("{}{status}", t("apiScan.params.noAnswer"))));
    } else {
        out.push(Table {
            caption: format!(
                "{}{status}{}",
                t("apiScan.params.response"),
                more(ROWS, params.response.len())
            ),
            head: vec![t("apiScan.params.field"), t("apiScan.params.type")],
            rows: params
                .response
                .iter()
                .take(ROWS)
                .map(|(path, kinds)| vec![path.clone(), kinds.join(" | ")])
                .collect(),
        });
    }
    out
}

/// What `call` does at its address, as a report prints it: a batch does several things.
fn names_of(call: &StoredRequest, operations: &Operations) -> Vec<String> {
    let does = scrub(&operations.of(call));
    let names = does.split('+').filter(|name| !name.is_empty());
    names
        .map(|name| {
            let mut short: String = name.chars().take(OPERATION).collect();
            if short.len() < name.len() {
                short.push('…');
            }
            short
        })
        .collect()
}

/// A row of its own for each thing that an address does, with the tables of its calls.
pub(crate) fn operation_rows(
    hosts: &ApiHosts,
    captured: &[StoredRequest],
    lang: Lang,
) -> Vec<EndpointRow> {
    let index = Index::new(hosts, captured);
    let operations = Operations::read(captured);
    let mut rows = Vec::new();
    for host in &hosts.full {
        for endpoint in &host.site.endpoints {
            let command = &endpoint.command;
            let mut found: BTreeMap<String, Vec<&StoredRequest>> = BTreeMap::new();
            for call in index.all_calls(&command.method, &host.site.base_url, &command.path) {
                for does in names_of(call, &operations) {
                    found.entry(does).or_default().push(call);
                }
            }
            for (does, calls) in found {
                let statuses = calls.iter().filter_map(|call| call.site_status());
                let statuses: BTreeSet<u16> = statuses.filter(|status| *status > 0).collect();
                let read = &calls[..calls.len().min(CALLS_READ)];
                rows.push(EndpointRow {
                    host: host.site.title.clone(),
                    method: command.method.clone(),
                    path: format!("{} {does}", command.path),
                    kind: command.kind,
                    calls: calls.len(),
                    statuses: statuses.into_iter().collect(),
                    params: tables(&params(endpoint, read), lang),
                    ..EndpointRow::default()
                });
            }
        }
    }
    rows
}

/// What one address does by the word its calls carry ([`operation_of`]), with the calls and
/// the status codes of each: the operations of a GraphQL endpoint, of a JSON-RPC one and of
/// one that reads an `action`. `None` when its calls name nothing.
fn operation_table<'a>(
    calls: impl Iterator<Item = &'a StoredRequest>,
    operations: &Operations,
    lang: Lang,
) -> Option<Table> {
    let mut found: BTreeMap<String, (usize, BTreeSet<u16>)> = BTreeMap::new();
    for call in calls {
        for does in names_of(call, operations) {
            let (count, statuses) = found.entry(does).or_default();
            *count += 1;
            statuses.extend(call.site_status().filter(|status| *status > 0));
        }
    }
    let t = |key: &'static str| lang.t(key).to_owned();
    let row = |(does, (count, statuses)): (&String, &(usize, BTreeSet<u16>))| {
        let held = lang.t("status.held");
        let statuses = statuses.iter().map(|code| status_text(*code, held));
        let statuses: Vec<String> = statuses.collect();
        vec![does.clone(), count.to_string(), statuses.join(", ")]
    };
    (!found.is_empty()).then(|| Table {
        caption: t("apiScan.params.operations").replace("{n}", &found.len().to_string()),
        head: [
            "apiScan.params.operation",
            "apiScan.params.calls",
            "apiScan.params.answers",
        ]
        .map(t)
        .into(),
        rows: found.iter().take(ROWS).map(row).collect(),
    })
}

/// What the capture knows of the messages of a stream or a socket: their count and the
/// fields of the JSON ones. The messages of an open stream are not known (`None`).
fn message_table(command: &CliCommand, lang: Lang) -> Table {
    let t = |key: &'static str| lang.t(key).to_owned();
    let note = |caption: String| Table {
        caption,
        ..Table::default()
    };
    let messages = match &command.messages {
        Some(messages) if messages.sent + messages.received > 0 => messages,
        None if command.kind == CallKind::EventStream => {
            return note(t("apiScan.messages.open"));
        }
        _ => return note(t("apiScan.messages.none")),
    };
    let caption = t("apiScan.messages.count")
        .replace("{s}", &messages.sent.to_string())
        .replace("{r}", &messages.received.to_string());
    let rows: Vec<Vec<String>> = [
        ("apiScan.messages.sent", &messages.sent_fields),
        ("apiScan.messages.received", &messages.received_fields),
    ]
    .into_iter()
    .flat_map(|(way, fields)| {
        fields
            .iter()
            .map(move |(name, kind)| vec![name.clone(), t(way), kind.to_string()])
    })
    .collect();
    if rows.is_empty() {
        return note(caption);
    }
    Table {
        caption,
        head: vec![
            t("apiScan.params.field"),
            t("apiScan.messages.direction"),
            t("apiScan.params.type"),
        ],
        rows,
    }
}

/// Whether a parameter is required: sent by every call that could send it. One call
/// cannot tell, and the cell says so.
fn required(param: &Param, lang: Lang) -> String {
    if param.place == Place::Path {
        return lang.t("apiScan.params.yes").to_owned();
    }
    match (param.seen, param.of) {
        (_, 0 | 1) => lang.t("apiScan.params.oneCall").to_owned(),
        (_, of) if param.seen >= of && of < FEW_CALLS => lang
            .t("apiScan.params.yesOf")
            .replace("{n}", &of.to_string()),
        (seen, of) if seen >= of => lang.t("apiScan.params.yes").to_owned(),
        (seen, of) => lang
            .t("apiScan.params.no")
            .replace("{k}", &seen.to_string())
            .replace("{n}", &of.to_string()),
    }
}

/// The tables of each endpoint of the hosts of `hosts` with a section, by host title,
/// method and path, read from `captured` (newest first).
pub(crate) type Tables = HashMap<(String, String, String), Vec<Table>>;

pub(crate) fn endpoint_tables(hosts: &ApiHosts, captured: &[StoredRequest], lang: Lang) -> Tables {
    let mut out = Tables::new();
    let index = Index::new(hosts, captured);
    let operations = Operations::read(captured);
    for host in &hosts.full {
        for endpoint in &host.site.endpoints {
            let command = &endpoint.command;
            let calls = index.calls(&command.method, &host.site.base_url, &command.path);
            // The browser's CORS preflight of this call: its row is hidden, so the real
            // call says it was seen.
            let preflight = index.preflight.contains(&(
                host.site.base_url.clone(),
                command.method.clone(),
                command.path.clone(),
            ));
            let key = (
                host.site.title.clone(),
                endpoint.command.method.clone(),
                endpoint.command.path.clone(),
            );
            let mut found = tables(&params(endpoint, &calls), lang);
            if calls.is_empty()
                && host
                    .observed
                    .as_ref()
                    .is_some_and(|set| !set.contains(&command.name))
            {
                found[0].caption = lang.t("apiScan.params.notCalled").to_owned();
            }
            if command.kind.is_open_ended() {
                // Its messages are its answer, unless a plain call got one there too.
                if !calls.is_empty() && !command.answers() {
                    found.pop();
                }
                found.push(message_table(command, lang));
            }
            let base = &host.site.base_url;
            let calls = index.all_calls(&command.method, base, &command.path);
            if let Some(does) = operation_table(calls, &operations, lang) {
                found.insert(0, does);
            }
            if preflight && !endpoint.command.method.eq_ignore_ascii_case("OPTIONS") {
                found.insert(
                    0,
                    Table {
                        caption: lang.t("apiScan.params.preflight").to_owned(),
                        ..Table::default()
                    },
                );
            }
            out.insert(key, found);
        }
    }
    out
}

/// Puts a note first on each endpoint of `hosts` with `names` behind it that says which these are.
pub(crate) fn note_names(tables: &mut Tables, hosts: &ApiHosts, names: &Names, lang: Lang) {
    for host in &hosts.full {
        let label = rever_ui_apimap::api_map_panel::host_of(&ApiEndpoint {
            origin: host.site.base_url.clone(),
            ..ApiEndpoint::default()
        });
        for endpoint in &host.site.endpoints {
            let command = &endpoint.command;
            let row = crate::scan_summary::key(&label, &command.method, &command.path);
            let Some(names) = names.get(&row) else {
                continue;
            };
            let (names, left) = names;
            let text = match (names.is_empty(), left) {
                (true, _) => lang.t("apiScan.params.standsForCount"),
                (_, 0) => lang.t("apiScan.params.standsFor"),
                _ => lang.t("apiScan.params.standsForMore"),
            };
            let note = Table {
                // The names last: one of them can have a brace.
                caption: text
                    .replace("{n}", &left.to_string())
                    .replace("{names}", names),
                ..Table::default()
            };
            let key = (
                host.site.title.clone(),
                command.method.clone(),
                command.path.clone(),
            );
            tables.entry(key).or_default().insert(0, note);
        }
    }
}

/// Puts the tables on the report's rows of a section's endpoints. A framework row and
/// a row with no shelf structure get none.
pub(crate) fn attach(rows: &mut [EndpointRow], hosts: &ApiHosts, tables: &Tables) {
    for row in rows.iter_mut().filter(|row| !row.framework) {
        let Some(endpoint) = row.shelf.as_ref() else {
            continue;
        };
        let Some(host) = hosts
            .full
            .iter()
            .find(|host| host.site.endpoints.contains(endpoint))
        else {
            continue;
        };
        let key = (
            host.site.title.clone(),
            endpoint.command.method.clone(),
            endpoint.command.path.clone(),
        );
        if let Some(found) = tables.get(&key) {
            row.params = found.clone();
        }
        // The HTML uses a shelf entry for its command lists and last status.
        // Without one it shows the observed status and keeps the tables.
        if endpoint.report_only {
            row.shelf = None;
        }
    }
}

/// The Markdown of the tables, host by host and endpoint by endpoint in the order of
/// `hosts`, under one heading. A host's section starts with its Credentials part
/// (`credentials`, [`crate::scan_credentials`]). Empty when no endpoint has a table.
pub(crate) fn markdown(
    hosts: &ApiHosts,
    tables: &Tables,
    credentials: &Credentials,
    lang: Lang,
) -> String {
    let mut out = String::new();
    for host in &hosts.full {
        let mut section = String::new();
        for endpoint in &host.site.endpoints {
            let command = &endpoint.command;
            let key = (
                host.site.title.clone(),
                command.method.clone(),
                command.path.clone(),
            );
            let Some(found) = tables.get(&key) else {
                continue;
            };
            section.push_str(&format!("\n#### `{} {}`\n", command.method, command.path));
            for table in found {
                md_table(&mut section, table, 4, lang);
            }
        }
        if let Some((_, found)) = credentials
            .iter()
            .find(|(title, _)| *title == host.site.title)
        {
            let mut part = format!("\n#### {}\n", md_text(lang.t("apiScan.creds.heading")));
            for table in crate::scan_credentials::tables(found, lang) {
                md_table(&mut part, &table, 2, lang);
            }
            section.insert_str(0, &part);
        }
        if !section.is_empty() {
            out.push_str(&format!("\n### {}\n{section}", host.site.title));
        }
    }
    if out.is_empty() {
        return out;
    }
    format!("\n## {}\n{out}", lang.t("apiScan.params.heading"))
}

/// One table as Markdown: its caption, then its rows with the first cell as code. The
/// cell of column `value` is a code span too when it prints a value (not empty, not
/// masked, not a `<shape>`), so a value copied from the raw Markdown is the value.
pub(crate) fn md_table(out: &mut String, table: &Table, value: usize, lang: Lang) {
    let masked = lang.t("apiScan.params.masked");
    out.push_str(&format!("\n{}\n", md_text(&table.caption)));
    if table.head.is_empty() {
        return;
    }
    out.push_str(&format!(
        "\n| {} |\n",
        table
            .head
            .iter()
            .map(|h| md_text(h))
            .collect::<Vec<_>>()
            .join(" | ")
    ));
    out.push_str(&format!("|{}\n", " --- |".repeat(table.head.len())));
    for row in &table.rows {
        let cells: Vec<String> = row
            .iter()
            .enumerate()
            .map(|(i, cell)| match i {
                0 if !cell.is_empty() => {
                    let cell: String = cell
                        .chars()
                        .map(|c| match c {
                            '\n' | '\r' => ' ',
                            '`' => '\'',
                            _ => c,
                        })
                        .collect();
                    format!("`{}`", cell.replace('|', "\\|"))
                }
                _ if i == value
                    && !cell.is_empty()
                    && cell != masked
                    && !(cell.starts_with('<') && cell.ends_with('>')) =>
                {
                    md_code(cell)
                }
                _ => md_text(cell),
            })
            .collect();
        out.push_str(&format!("| {} |\n", cells.join(" | ")));
    }
}

/// A value as a Markdown code span in a table cell, its text kept as it is: fenced by
/// one backtick more than its longest run of them, a pipe escaped as a table needs, and
/// a line break (which no table row can hold) made a space.
fn md_code(text: &str) -> String {
    let text: String = text
        .chars()
        .map(|c| if matches!(c, '\n' | '\r') { ' ' } else { c })
        .collect();
    let mut longest = 0;
    let mut run = 0;
    for c in text.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest + 1);
    let pad = if text.starts_with('`') || text.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{}{pad}{fence}", text.replace('|', "\\|"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_report::tests::{site, structure};
    use crate::scan_report::{ApiHost, Why};
    use rever_cli_spec::messages::Messages;

    const BASE: &str = "https://api.made-up.test";

    /// The captured calls of `endpoint` on `base_url`, newest first: same origin and
    /// method, and a path that fits the endpoint's template. At most [`CALLS_READ`].
    fn calls_of<'a>(
        endpoint: &ShelfEndpoint,
        base_url: &str,
        captured: &'a [StoredRequest],
    ) -> Vec<&'a StoredRequest> {
        let mut group = hosts(vec![endpoint.clone()]);
        group.full[0].site.base_url = base_url.to_owned();
        Index::new(&group, captured).calls(
            &endpoint.command.method,
            base_url,
            &endpoint.command.path,
        )
    }

    /// A captured call of `method` to `url` with `body`, answered `status` with `answer`.
    fn call(
        method: &str,
        url: &str,
        body: Option<&str>,
        status: u16,
        answer: &str,
    ) -> StoredRequest {
        let mut headers = rever_core::traffic::Headers::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert("accept-language".to_owned(), "en".to_owned());
        StoredRequest {
            url: url.to_owned(),
            host: "api.made-up.test".to_owned(),
            method: method.to_owned(),
            resource_type: "Fetch".to_owned(),
            request_headers: Some(headers),
            request_post_data: body.map(str::to_owned),
            status: Some(status),
            mime_type: Some("application/json".to_owned()),
            response_body: Some(answer.to_owned()),
            ..StoredRequest::default()
        }
    }

    fn hosts(endpoints: Vec<ShelfEndpoint>) -> ApiHosts {
        ApiHosts {
            full: vec![ApiHost {
                site: site(BASE, endpoints),
                observed: None,
                why: Why::SameSite,
                uncommanded: 0,
            }],
            others: Vec::new(),
        }
    }

    fn live_call(n: usize, path: &str) -> rever_core::traffic::RequestPatch {
        rever_core::traffic::RequestPatch {
            request_id: n.to_string(),
            method: Some("GET".into()),
            url: Some(format!("{BASE}{path}?page={n}")),
            tab_id: Some(7),
            resource_type: Some("Fetch".into()),
            status: Some(200),
            mime_type: Some("application/json".into()),
            response_body: Some(format!(r#"{{"field{n}":true}}"#)),
            ..Default::default()
        }
    }

    fn watch(live: &mut TrafficStore) -> crate::scan::ScanRun {
        let mut scan = crate::scan::ScanRun::api_scan(BASE, 1);
        scan.since_ms = 100;
        scan.capture.lock().unwrap().tabs.insert(7);
        ScanCapture::attach(&scan.capture, live, 100, scan.purpose());
        scan
    }

    fn freeze(scan: &crate::scan::ScanRun, live: &TrafficStore) -> Vec<StoredRequest> {
        let snapshot = live.live_snapshot();
        let mut capture = scan.capture.lock().unwrap();
        capture.observe(&snapshot.iter().map(Arc::as_ref).collect::<Vec<_>>(), 100);
        capture.finish().merged(&snapshot, 100, &capture.tabs)
    }

    #[test]
    fn scan_calls_outlive_six_hundred_files_and_are_read_once() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        let shelf = rever_cli_spec::shelf::Shelf::default();

        for n in 0..3 {
            live.upsert(live_call(n, &format!("/api/item{n}")), 100);
        }
        for n in 3..603 {
            live.upsert(live_call(n, &format!("/_next/static/{n}.js")), 101);
        }
        assert!(live.get("0").is_none());

        let rows = freeze(&scan, &live);
        let seen = scan.api_seen();
        let mut hosts = crate::scan_report::report_hosts(
            shelf.sites().to_vec(),
            &seen,
            &scan.site_calls,
            BASE,
            &rows,
        );
        mark(&mut hosts, &rows, &seen);
        let tables = endpoint_tables(&hosts, &rows, Lang::En);
        let map = markdown(&hosts, &tables, &vec![], Lang::En);
        for n in 0..3 {
            assert!(map.contains(&format!("field{n}")));
        }
        let mut input =
            crate::scan_report::api_report_input(Default::default(), BASE, &seen, &hosts, 100);
        let commands = crate::scan_report::api_map_markdown(
            &input.endpoints,
            &hosts,
            BASE,
            100,
            &Default::default(),
            &Default::default(),
            Lang::En,
        );
        attach(&mut input.endpoints, &hosts, &tables);
        let html = rever_scan_report::render(&input);
        let exported = crate::scan_report::api_hosts(shelf.sites(), &seen, &scan.site_calls, BASE);
        let advertised: Vec<_> = input
            .endpoints
            .iter()
            .filter_map(|e| e.shelf.as_ref())
            .collect();
        let actual: Vec<_> = exported
            .full
            .iter()
            .flat_map(|h| &h.site.endpoints)
            .collect();
        assert!(advertised == actual && actual.is_empty());
        assert_eq!(html.matches("No command was compiled").count(), 1);
        assert!(!commands.contains("```"));
        assert_eq!(html.matches("Last status 200.").count(), 3);
        for n in 0..3 {
            assert!(html.contains(&format!("field{n}")));
        }
        assert!(shelf.sites().is_empty());
        assert_eq!(input.endpoints.len(), 3);
        assert!(input.endpoints.iter().all(|e| !e.earlier_session));
        assert_eq!(scan.api_seen().len(), 3);
    }

    #[test]
    fn a_held_call_is_the_example_of_an_endpoint_only_when_the_site_answered_none() {
        let (listed, taken) = ("/api/orders", "/api/cart/clear");
        let mut hosts = hosts(vec![structure("GET", listed), structure("GET", taken)]);
        let held = format!("{}7", rever_core::traffic::HOOK_ID);
        let row = |id: &str, address: &str, status| StoredRequest {
            request_id: id.to_owned(),
            ..call("GET", &format!("{BASE}{address}"), None, status, "")
        };
        let rows = [
            row(&held, "/api/orders?act=delete", 204),
            row("real", listed, 200),
            row(&held, taken, 204),
        ];
        mark(&mut hosts, &rows, &[]);
        let examples = hosts.full[0].site.endpoints.iter();
        let examples: Vec<_> = examples.map(ShelfEndpoint::example_request_id).collect();
        assert_eq!(examples, [Some("real"), Some(&*held)]);
    }

    #[test]
    fn scan_calls_choose_one_command_and_require_the_slot_suffix() {
        let mut hosts = hosts(vec![
            structure("GET", "/users/{id0}"),
            structure("GET", "/users/me"),
            structure("GET", "/kits/{id0}.xml"),
        ]);
        let mut live = TrafficStore::default();
        for (n, path) in [
            "/users/me",
            "/users/list",
            "/kits/KIT-1.xml",
            "/kits/KIT-2.txt",
        ]
        .iter()
        .enumerate()
        {
            live.upsert(live_call(n, path), 100);
        }
        let mut doc = live_call(4, "/users/45");
        doc.resource_type = Some("Document".into());
        doc.mime_type = Some("text/html".into());
        live.upsert(doc, 100);
        let scan = watch(&mut live);
        live.clear();
        let rows = freeze(&scan, &live);
        mark(&mut hosts, &rows, &scan.api_seen());
        let groups = endpoint_calls(&hosts, &rows);
        assert!(groups[0].2.is_empty());
        assert_eq!(groups[1].2.len(), 1);
        assert_eq!(groups[2].2.len(), 1);
        assert_eq!(
            param(&params(groups[2].1, &groups[2].2), "id0").place,
            Place::Path
        );
        let assigned = endpoint_of(&hosts, &rows);
        assert_eq!(assigned["0"].1.command.path, "/users/me");
        assert_eq!(assigned["2"].1.command.path, "/kits/{id0}.xml");
        let input =
            crate::scan_report::api_report_input(Default::default(), BASE, &[], &hosts, 100);
        assert!(input.endpoints[0].earlier_session);
        assert!(!input.endpoints[1].earlier_session && !input.endpoints[2].earlier_session);
    }

    #[test]
    fn scan_calls_mask_echoed_names_before_line_hashing() {
        let run = |letter: char, fallback: bool| {
            let value = letter.to_string().repeat(12);
            let mut hosts = hosts(vec![structure("GET", "/api/profile")]);
            let mut live = TrafficStore::default();
            let mut row = live_call(1, "/api/profile");
            row.request_headers = Some(
                [("authorization".to_owned(), format!("Bearer {value}"))]
                    .into_iter()
                    .collect(),
            );
            let mut profile = serde_json::Map::new();
            profile.insert(value.clone(), Value::Bool(true));
            profile.insert("status".to_owned(), Value::Bool(false));
            profile.sort_keys();
            row.response_body =
                (!fallback).then(|| serde_json::json!({"profile":profile}).to_string());
            hosts.full[0].site.endpoints[0].command.response_pointers =
                vec![format!("/profile/{value}")];
            let scan = watch(&mut live);

            live.upsert(row, 100);

            for n in 2..602 {
                live.upsert(live_call(n, "/_next/static/page.js"), 101);
            }
            let rows = freeze(&scan, &live);
            mark(&mut hosts, &rows, &scan.api_seen());
            let input =
                crate::scan_report::api_report_input(Default::default(), BASE, &[], &hosts, 100);
            let items = crate::scan_summary::items(&input.endpoints, &rows);
            assert!(!crate::scan_summary::prompt(&items, Lang::En).contains(&value));
            assert!(items[0].line.contains("{key}"));
            crate::summary_store::hash(&items[0].line)
        };
        for fallback in [false, true] {
            assert!(run('q', fallback) == run('z', fallback));
        }
    }

    #[test]
    fn red_team_map_uses_scan_tabs_without_keeping_samples() {
        let mut live = TrafficStore::default();
        let scan = crate::scan::ScanRun::new(BASE, 1, "readonly");
        scan.capture.lock().unwrap().tabs.insert(7);
        ScanCapture::attach(&scan.capture, &mut live, 100, scan.purpose());
        live.upsert(live_call(0, "/old"), 99);
        let mut other = live_call(1, "/other");
        other.tab_id = Some(8);
        live.upsert(other, 101);
        live.upsert(live_call(2, "/ours"), 101);
        live.clear();
        let mut capture = scan.capture.lock().unwrap();
        let arrivals = capture.observe(&[], 100);
        assert_eq!(arrivals.len(), 1);
        assert_eq!(arrivals[0].request_id, "2");
        assert!(capture.observe(&[], 100).is_empty());
        assert!(capture.finish().rows.is_empty());
        let rows = capture.map.sorted();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].path, "/ours");
    }

    #[test]
    fn scan_map_noise_never_takes_a_named_activity_line() {
        let mut live = TrafficStore::default();
        let mut scan = watch(&mut live);
        for (n, path) in [
            "/_next",
            "/_next/image",
            "/main.js",
            "/api/cart.json",
            "/data.JSON",
            "/api/cart",
            "/api/cart",
        ]
        .iter()
        .enumerate()
        {
            let mut row = live_call(n, path);
            if n == 5 {
                row.method = Some("OPTIONS".into());
            }
            live.upsert(row, 100);
        }
        let arrivals = scan
            .capture
            .lock()
            .unwrap()
            .observe(&live.list(&Default::default()), 100);
        let named = scan.note_endpoints(&arrivals);
        let named: Vec<&str> = named.iter().map(|(_, first)| first.key.as_str()).collect();
        let shown = ["/api/cart.json", "/data.JSON", "/api/cart"];
        assert_eq!(named, shown.map(|path| format!("GET {BASE}{path}")));
        assert_eq!(scan.activity.total, 3);
    }

    /// `.json` says nothing about what an address is: how the page loaded it does. A
    /// path the pages fetched is one endpoint in every table, and a file they loaded
    /// another way is in none.
    #[test]
    fn a_json_path_the_pages_fetched_is_in_every_table_of_the_scan() {
        let calls = [
            ("GET", "Fetch", "/products.json"),
            ("POST", "XHR", "/api/search.json"),
            // One endpoint of two calls. The map writes both as `/posts/:id.json`.
            (
                "GET",
                "Fetch",
                "/posts/9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8.json",
            ),
            (
                "GET",
                "Fetch",
                "/posts/0a1b2c3d-3d4e-5f60-7182-93a4b5c6d7e8.json",
            ),
            // Loaded as a script too: one call as data is enough.
            ("GET", "Script", "/feed.json"),
            ("GET", "Fetch", "/feed.json"),
            // Not certain: a file or an answer.
            ("GET", "Fetch", "/languages.json"),
            ("GET", "Fetch", "/api/translations/42.json"),
            // A folder says that they are translations and animations.
            ("GET", "Fetch", "/locales/ko.json"),
            ("GET", "Fetch", "/static/lottie/loader.json"),
            ("GET", "Manifest", "/manifest.json"),
            ("GET", "Script", "/bundle.json"),
            ("GET", "Stylesheet", "/theme.json"),
            ("GET", "Image", "/sprite.json"),
            // Opened as a page, and its answer is data and no page.
            ("GET", "Document", "/raw.json"),
            // `import data from './module.json'`
            ("GET", "Other", "/module.json"),
            ("GET", "Fetch", "/_next/data/build/home.json"),
            ("OPTIONS", "Fetch", "/products.json"),
            ("GET", "Script", "/app.js"),
        ];
        let mut live = TrafficStore::default();
        let mut scan = watch(&mut live);
        for (n, (method, kind, path)) in calls.into_iter().enumerate() {
            let mut row = live_call(n, path);
            row.method = Some(method.into());
            row.resource_type = Some(kind.into());
            if path == "/app.js" {
                row.response_body = Some(
                    "fetch('/products.json');fetch('/api/unseen.json');fetch('/a.woff2');\
                     fetch('/locales/en.json')"
                        .into(),
                );
            }
            live.upsert(row, 100);
        }
        let arrivals = scan
            .capture
            .lock()
            .unwrap()
            .observe(&live.list(&Default::default()), 100);
        scan.note_endpoints(&arrivals);
        scan.refresh_site_endpoints(true);
        let rows = freeze(&scan, &live);
        let scripts =
            crate::scan_report::source_rows(BASE, &live.live_snapshot(), &scan.site_calls);
        let mut client = rever_ui_client::store::ClientStore::new(None);
        client.ingest(&std::sync::Mutex::new(live), 100);
        let shelf = client.shelf().sites();

        let sorted = |mut names: Vec<String>| {
            names.sort();
            names
        };
        let shown = [
            "GET /api/translations/{id0}.json",
            "GET /feed.json",
            "GET /languages.json",
            "GET /posts/{id0}.json",
            "GET /products.json",
            "GET /raw.json",
            "POST /api/search.json",
        ];
        let seen = scan.api_seen();
        let read = crate::scan_report::api_shelf(shelf, 100);
        let mut hosts =
            crate::scan_report::report_hosts(read.clone(), &seen, &scan.site_calls, BASE, &rows);
        mark(&mut hosts, &rows, &seen);
        let input =
            crate::scan_report::api_report_input(Default::default(), BASE, &seen, &hosts, 100);
        let of_rows = |rows: &[EndpointRow]| {
            let name = |row: &EndpointRow| format!("{} {}", row.method, row.path);
            sorted(rows.iter().map(name).collect())
        };
        assert_eq!(of_rows(&input.endpoints), shown, "the report");
        assert!(
            input
                .endpoints
                .iter()
                .all(|row| !row.earlier_session
                    && row.shelf.as_ref().is_some_and(|e| !e.report_only))
        );
        let post = input.endpoints.iter().find(|r| r.path.contains("/posts/"));
        assert_eq!(post.map(|row| row.calls), Some(2));

        let exported = crate::scan_report::api_hosts(&read, &seen, &scan.site_calls, BASE);
        let commands = exported.full.iter().flat_map(|host| &host.site.endpoints);
        let commands = commands.map(|e| format!("{} {}", e.command.method, e.command.path));
        assert_eq!(sorted(commands.collect()), shown, "the export");

        let tables = endpoint_tables(&hosts, &rows, Lang::En);
        let keys = tables
            .keys()
            .map(|(_, method, path)| format!("{method} {path}"));
        assert_eq!(sorted(keys.collect()), shown, "the parameter tables");

        let items = crate::scan_summary::items(&input.endpoints, &rows);
        let keys = items
            .iter()
            .map(|item| format!("{} {}", item.key.1, item.key.2));
        assert_eq!(sorted(keys.collect()), shown, "the summaries");

        // Five by name, and one line that counts the rest.
        assert_eq!(scan.activity.total, 6, "the activity log");
        assert_eq!(scan.site_endpoints(), shown.len(), "the count of the scan");

        let held =
            crate::scan_report::framework_rows(shelf, &scan.api_seen_all(), &hosts, BASE, 100);
        assert_eq!(
            of_rows(&held),
            [
                "GET /_next/data/build/home.json",
                "GET /locales/ko.json",
                "GET /static/lottie/loader.json",
            ],
            "the files behind the switch"
        );

        // A path only a script names has no call to go by: it is listed as not sent.
        let named = crate::scan_report::api_source(BASE, &scripts, &seen, &scan.site_calls);
        let named = named.endpoints.iter().map(|e| (e.url.as_str(), e.seen));
        assert_eq!(
            named.collect::<Vec<_>>(),
            [
                ("/products.json", true),
                ("/api/unseen.json", false),
                ("/locales/en.json", false),
            ],
            "found in source"
        );

        let red_team = crate::scan_report::report_input(
            Default::default(),
            BASE,
            &scan.capture.lock().unwrap().map.sorted(),
            &[],
            shelf,
            Vec::new(),
            String::new(),
        );
        assert_eq!(
            of_rows(&red_team.endpoints),
            [
                "GET /api/translations/:id.json",
                "GET /feed.json",
                "GET /languages.json",
                "GET /posts/:id.json",
                "GET /products.json",
                "GET /raw.json",
                "POST /api/search.json",
            ],
            "the Red Team report"
        );
        assert!(red_team.endpoints.iter().all(|row| row.shelf.is_some()));
    }

    /// `/posts/<id>` and `/posts/<id>.json` are two endpoints, and the numbers of one
    /// `/users/<n>.json` are one, in both reports and in the counts of the scan.
    #[test]
    fn an_id_with_a_json_ending_is_an_endpoint_of_its_own() {
        let mut live = TrafficStore::default();
        let mut scan = watch(&mut live);
        for (n, path) in [
            "/posts/9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8",
            "/posts/9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8.json",
            "/posts/0a1b2c3d-3d4e-5f60-7182-93a4b5c6d7e8.json",
            "/jobs/12.json",
            // Still open when the scan ends, so the shelf does not hold it.
            "/jobs/13",
            "/users/1.json",
            "/users/2.json",
        ]
        .into_iter()
        .enumerate()
        {
            let mut row = live_call(n, path);
            if path == "/jobs/13" {
                row.status = None;
            }
            live.upsert(row, 100);
        }
        let arrivals = scan
            .capture
            .lock()
            .unwrap()
            .observe(&live.list(&Default::default()), 100);
        scan.note_endpoints(&arrivals);
        let rows = freeze(&scan, &live);
        let mut client = rever_ui_client::store::ClientStore::new(None);
        client.ingest(&std::sync::Mutex::new(live), 100);
        let shelf = client.shelf().sites();
        let table = |rows: &[EndpointRow]| {
            let mut rows: Vec<(String, usize)> =
                rows.iter().map(|r| (r.path.clone(), r.calls)).collect();
            rows.sort();
            rows
        };
        let expect = |rows: [(&str, usize); 5]| rows.map(|(path, calls)| (path.to_owned(), calls));

        let seen = scan.api_seen();
        let read = crate::scan_report::api_shelf(shelf, 100);
        let mut hosts =
            crate::scan_report::report_hosts(read, &seen, &scan.site_calls, BASE, &rows);
        mark(&mut hosts, &rows, &seen);
        let input =
            crate::scan_report::api_report_input(Default::default(), BASE, &seen, &hosts, 100);
        assert_eq!(
            table(&input.endpoints),
            expect([
                ("/jobs/{id0}", 1),
                ("/jobs/{id0}.json", 1),
                ("/posts/{id0}", 1),
                ("/posts/{id0}.json", 2),
                ("/users/{id0}.json", 2),
            ])
        );
        assert!(input.endpoints.iter().all(|row| !row.earlier_session));

        let red_team = crate::scan_report::report_input(
            Default::default(),
            BASE,
            &scan.capture.lock().unwrap().map.sorted(),
            &[],
            shelf,
            Vec::new(),
            String::new(),
        );
        assert_eq!(
            table(&red_team.endpoints),
            expect([
                ("/jobs/:id", 1),
                ("/jobs/:id.json", 1),
                ("/posts/:id", 1),
                ("/posts/:id.json", 2),
                ("/users/:id.json", 2),
            ])
        );
        assert_eq!(scan.activity.total, 5);
    }

    #[test]
    fn scan_calls_log_distinct_paths_before_the_report() {
        let dir = crate::scan::Scratch::new("api-paths");
        let mut live = TrafficStore::default();
        let mut scan = watch(&mut live);
        scan.open_run_log(dir.path(), "test");
        for (n, path) in ["/api/orders/42", "/api/cart"].iter().enumerate() {
            live.upsert(live_call(n, path), 100);
        }
        let arrivals = scan
            .capture
            .lock()
            .unwrap()
            .observe(&live.list(&Default::default()), 100);
        scan.note_endpoints(&arrivals);
        // Read the open file without preparing a report or closing the log.
        let file = std::fs::read_dir(dir.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let text = std::fs::read_to_string(file.path()).unwrap();
        let keys: HashSet<_> = text
            .lines()
            .map(|s| serde_json::from_str::<Value>(s).unwrap())
            .filter(|e| e["event"] == "api")
            .map(|e| e["key"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(keys.len(), 2);
        for path in ["/api/orders/:id", "/api/cart"] {
            assert!(keys.contains(&format!("GET {BASE}{path}")));
        }
    }

    #[test]
    fn scan_calls_hide_unverifiable_names_and_path_values() {
        let run = |letter: char, cut: bool, suffix: &str| {
            let value = letter.to_string().repeat(12);
            let path = if cut {
                "/api/profile".to_owned()
            } else {
                format!("/api/{value}{suffix}")
            };
            let mut hosts = hosts(vec![structure("POST", &path)]);
            hosts.full[0].site.endpoints[0].command.response_pointers =
                vec![format!("/{value}"), format!("/profile/{value}")];
            let mut live = TrafficStore::default();
            let scan = watch(&mut live);
            let mut row = live_call(1, &path);
            row.method = Some("POST".into());
            if cut {
                row.request_post_data = Some(
                    serde_json::json!({
                        "padding":"x".repeat(KEEP_BODY), "access_token":value
                    })
                    .to_string(),
                );
            } else {
                row.request_headers = Some(
                    [("authorization".into(), format!("Bearer {value}"))]
                        .into_iter()
                        .collect(),
                );
            }
            row.response_body = Some(
                serde_json::json!({(value.clone()):true,"profile":{(value.clone()):true}})
                    .to_string(),
            );
            live.upsert(row, 100);
            for n in 2..602 {
                live.upsert(live_call(n, "/_next/static/page.js"), 101);
            }
            let rows = freeze(&scan, &live);
            let seen = scan.api_seen();
            mark(&mut hosts, &rows, &seen);
            let input =
                crate::scan_report::api_report_input(Default::default(), BASE, &seen, &hosts, 100);
            let items = crate::scan_summary::items(&input.endpoints, &rows);
            assert_eq!(items.len(), 1);
            let prompt = crate::scan_summary::prompt(&items, Lang::En);
            assert!(!prompt.contains(&value));
            assert!(!items[0].key.2.contains(&value));
            if cut {
                let old = crate::scan_summary::items(&input.endpoints, &[]);
                assert!(!old[0].line.contains(&value));
                assert!(!items[0].line.contains("keys /profile"));
            }
            (
                prompt,
                items[0].key.clone(),
                crate::summary_store::hash(&items[0].line),
            )
        };
        for (cut, suffix) in [(true, ""), (false, ""), (false, ".xml")] {
            assert!(run('q', cut, suffix) == run('z', cut, suffix));
        }
    }

    #[test]
    fn scan_calls_use_only_compiler_confirmed_numbered_members() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        for (n, suffix) in ["", "/v4", "/v6", "/v8"].iter().enumerate() {
            let mut row = live_call(n, &format!("/api/records{suffix}"));
            row.response_body = None;
            live.upsert(row, 100);
        }
        let rows = freeze(&scan, &live);
        let mut shelf = rever_cli_spec::shelf::Shelf::default();
        shelf.ingest(
            &rows
                .iter()
                .map(rever_api_export::capture::captured_call)
                .collect::<Vec<_>>(),
            100,
        );
        let seen = scan.api_seen();
        let mut hosts = crate::scan_report::report_hosts(
            shelf.sites().to_vec(),
            &seen,
            &scan.site_calls,
            BASE,
            &rows,
        );
        mark(&mut hosts, &rows, &seen);
        let site = &hosts.full[0].site;
        assert!(command_for(site, "GET", "/api/records/v9").is_none());
        let saved = serde_json::to_string(site).unwrap();
        assert!(!saved.contains("numberedMembers"));
        let restarted: rever_cli_spec::shelf::ShelfSite = serde_json::from_str(&saved).unwrap();
        assert!(command_for(&restarted, "GET", "/api/records/v4").is_none());
        // A later scan may retain just one member. Use the compiler's
        // decision even when its collection read is no longer available.
        let one = rows.iter().find(|r| r.request_id == "1").unwrap();
        let partial = crate::scan_report::report_hosts(
            crate::scan_report::api_shelf(shelf.sites(), 100),
            &seen,
            &scan.site_calls,
            BASE,
            std::slice::from_ref(one),
        );
        assert!(
            command_for(&partial.full[0].site, "GET", "/api/records/v4")
                .is_some_and(|e| e.command.path == "/api/records/{id0}")
        );
        let groups = endpoint_calls(&hosts, &rows);
        assert_eq!(
            groups
                .iter()
                .find(|(_, e, _)| e.command.path == "/api/records/{id0}")
                .unwrap()
                .2
                .len(),
            3
        );
        let input =
            crate::scan_report::api_report_input(Default::default(), BASE, &seen, &hosts, 100);
        assert_eq!(input.endpoints.len(), 2);
        assert!(input.endpoints.iter().all(|r| !r.earlier_session));
    }

    #[test]
    fn scan_calls_keep_only_the_newest_of_each_section_endpoint() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        for n in 0..=CALLS_READ {
            live.upsert(live_call(n, &format!("/api/{n}")), 100);
        }
        let mut outside = live_call(30, "/api/outside");
        outside.tab_id = Some(8);
        live.upsert(outside, 101);
        live.upsert(live_call(31, "/api/before"), 99);
        live.upsert(live_call(32, "/_next/static/file.js"), 101);
        let mut doc = live_call(33, "/api/doc");
        doc.resource_type = Some("Document".into());
        doc.mime_type = Some("text/html".into());
        live.upsert(doc, 101);
        live.clear();
        let rows = freeze(&scan, &live);
        assert_eq!(rows.len(), CALLS_READ);
        assert!(
            rows.iter()
                .all(|r| (1..=CALLS_READ).contains(&r.request_id.parse().unwrap()))
        );
        let seen = scan.api_seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].count, CALLS_READ + 1);
    }

    #[test]
    fn scan_calls_record_eligible_streams_even_when_the_sample_does_not_fit() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        let mut row = live_call(1, "/api/stream");
        row.resource_type = Some("EventSource".to_owned());
        row.mime_type = Some("text/event-stream".to_owned());
        row.response_headers = Some(
            [("large".to_owned(), "x".repeat(KEEP_BYTES))]
                .into_iter()
                .collect(),
        );
        live.upsert(row, 101);
        live.clear();
        assert!(freeze(&scan, &live).is_empty());
        assert_eq!(scan.api_seen().len(), 1);
    }

    #[test]
    fn scan_calls_scope_the_live_map_and_freeze_it_before_summaries() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        let mut foreign = live_call(1, "/api/not-ours");
        foreign.tab_id = Some(8);
        foreign.status = None;
        live.upsert(foreign, 101);
        live.upsert(live_call(2, "/api/ours"), 101);
        let mut foreign = live_call(3, "/api/ours");
        foreign.tab_id = Some(8);
        foreign.status = Some(404);
        live.upsert(foreign, 102);
        let rows = freeze(&scan, &live);
        assert_eq!(rows.len(), 1);
        live.upsert(live_call(4, "/api/late"), 103);
        live.clear();
        let seen = scan.api_seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].statuses, [200]);
        assert_eq!(seen[0].count, 1);
        let input = crate::scan_report::api_report_input(
            Default::default(),
            BASE,
            &seen,
            &ApiHosts::default(),
            100,
        );
        let items = crate::scan_summary::items(&input.endpoints, &rows);
        assert_eq!(crate::scan_summary::seen_now(&items), 1);
        let map = crate::scan_report::api_map_markdown(
            &input.endpoints,
            &ApiHosts::default(),
            BASE,
            100,
            &Default::default(),
            &Default::default(),
            Lang::En,
        );
        assert!(map.contains("1 endpoint(s) on 1 host(s)"));
        assert!(map.contains("/api/ours") && !map.contains("not-ours") && !map.contains("late"));
    }

    #[test]
    fn scan_calls_fold_after_eviction_and_do_not_double_count_rows_already_read() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        for n in 1..=3 {
            live.upsert(live_call(n, &format!("/api/tool{n}")), 100);
        }
        let snapshot = live.live_snapshot();
        scan.capture
            .lock()
            .unwrap()
            .observe(&snapshot.iter().map(Arc::as_ref).collect::<Vec<_>>(), 100);
        drop(snapshot);
        for n in 4..604 {
            live.upsert(live_call(n, "/_next/static/page.js"), 101);
        }
        let rows = freeze(&scan, &live);
        let mut hosts = hosts(vec![structure("GET", "/api/{id0}")]);
        let seen = scan.api_seen();
        mark(&mut hosts, &rows, &seen);
        let input =
            crate::scan_report::api_report_input(Default::default(), BASE, &seen, &hosts, 100);
        assert_eq!(input.endpoints.len(), 1);
        assert_eq!(input.endpoints[0].calls, 3);
        assert_eq!(endpoint_calls(&hosts, &rows)[0].2.len(), 3);
        assert_eq!(
            crate::scan_summary::seen_now(&crate::scan_summary::items(&input.endpoints, &rows)),
            1
        );
    }

    #[test]
    fn scan_calls_merge_once_and_ignore_framework_files_even_under_a_slot() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        let hosts = hosts(vec![structure("GET", "/{id0}/static/{id1}")]);
        live.upsert(live_call(1, "/_next/static/1"), 101);
        live.upsert(live_call(2, "/app1/static/2"), 102);
        live.clear();
        live.upsert(live_call(3, "/app1/static/3"), 103);
        let rows = freeze(&scan, &live);
        let calls = endpoint_calls(&hosts, &rows);
        assert_eq!(calls[0].2.len(), 2);
        assert_eq!(calls[0].2[0].request_id, "3");
    }

    fn charged(row: &StoredRequest) -> usize {
        metadata_size(row)
            + row.request_post_data.as_ref().map_or(0, String::len)
            + row.response_body.as_ref().map_or(0, String::len)
    }

    #[test]
    fn scan_calls_share_the_byte_limit_and_preserve_each_endpoints_first_row() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        let count = KEEP_BYTES / KEEP_BODY + 10;
        for n in 0..count {
            let mut row = live_call(n, &format!("/api/group{n}"));
            row.request_headers =
                Some([("sent".to_owned(), "x".repeat(200))].into_iter().collect());
            row.response_headers = Some(
                [("received".to_owned(), "y".repeat(300))]
                    .into_iter()
                    .collect(),
            );
            row.request_post_data = Some("q".repeat(KEEP_BODY));
            row.response_body = Some("a".repeat(KEEP_BODY));
            live.upsert(row, 101);
        }
        live.clear();
        let rows = freeze(&scan, &live);
        assert_eq!(rows.len(), count);
        let bytes = rows.iter().map(charged).sum::<usize>();
        assert!(bytes > KEEP_BYTES / 2 && bytes <= KEEP_BYTES);
        let r = &rows[0];
        assert_eq!(
            metadata_size(r),
            size_of::<StoredRequest>()
                + r.url.len()
                + r.request_id.len()
                + 3
                + 5
                + 16
                + 2 * 128
                + 4
                + 8
                + 200
                + 300
        );
    }

    #[test]
    fn scan_calls_respect_the_report_budget() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        for n in 0..12 {
            let mut row = live_call(n, "/api/answer");
            row.response_body = Some("a".repeat(crate::scan_credentials::BODY_SEARCHED));
            live.upsert(row, 101);
        }
        let rows = freeze(&scan, &live);
        assert_eq!(
            rows.iter().map(charged).sum::<usize>(),
            crate::scan_credentials::TOTAL_SEARCHED
        );
        assert!(rows.last().unwrap().response_body.is_none());
    }

    #[test]
    fn scan_calls_keep_an_answer_that_the_live_body_budget_dropped() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        live.upsert(live_call(1, "/api/a"), 101);
        use rever_core::traffic::{MAX_BODY_CHARS, MAX_TOTAL_BODY_BYTES, RequestPatch};
        for n in 0..MAX_TOTAL_BODY_BYTES / MAX_BODY_CHARS {
            live.upsert(
                RequestPatch {
                    request_id: format!("file{n}"),
                    response_body: Some("x".repeat(MAX_BODY_CHARS)),
                    ..Default::default()
                },
                102,
            );
        }
        assert!(live.get("1").unwrap().response_body.is_none());
        live.upsert(
            RequestPatch {
                request_id: "1".into(),
                status: Some(201),
                completed_at: Some(103),
                response_headers: Some(
                    [("content-type".into(), "application/json".into())]
                        .into_iter()
                        .collect(),
                ),
                ..Default::default()
            },
            103,
        );
        let rows = freeze(&scan, &live);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].response_body.is_some());
        assert_eq!(rows[0].completed_at, Some(103));
        assert_eq!(rows[0].status, Some(201));
        assert!(rows[0].response_headers.is_some());
    }

    #[test]
    fn scan_calls_release_samples_after_stop_failure_and_replacement() {
        let mut live = TrafficStore::default();
        for failed in [false, true] {
            let mut scan = watch(&mut live);
            live.upsert(live_call(1, "/api/a"), 101);
            live.clear();
            assert!(!scan.capture.lock().unwrap().kept.rows.is_empty());
            if failed {
                scan.set_report(Err("failed".to_owned()), Lang::En);
            } else {
                scan.stop();
                scan.set_report(Ok("done".to_owned()), Lang::En);
            }
            live.upsert(live_call(2, "/api/b"), 101);
            live.clear();
            assert!(scan.capture.lock().unwrap().kept.rows.is_empty());
        }
        let mut scan = watch(&mut live);
        let previous = Arc::downgrade(&scan.capture);
        live.upsert(live_call(3, "/api/c"), 101);
        live.clear();
        scan = watch(&mut live);
        assert!(previous.upgrade().is_none());
        assert!(freeze(&scan, &live).is_empty());
    }

    #[test]
    fn scan_calls_bound_rows_over_repeated_rollovers() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        for n in 0..1600 {
            live.upsert(live_call(n, &format!("/api/group{n}")), 100 + n as u64);
        }
        live.clear();
        let rows = freeze(&scan, &live);
        assert_eq!(rows.len(), KEEP_ROWS);
        assert_eq!(rows[0].request_id, "1599");
        assert_eq!(scan.api_seen().len(), 1600);
    }

    #[test]
    fn scan_calls_respect_the_byte_budget_and_distinguish_a_missed_call() {
        let mut live = TrafficStore::default();
        let scan = watch(&mut live);
        let mut hosts = hosts(vec![
            structure("GET", "/api/old"),
            structure("GET", "/api/current"),
        ]);
        let mut row = live_call(0, "/api/current");
        row.response_body = Some("x".repeat(KEEP_BODY + 1));
        live.upsert(row, 101);
        live.clear();
        let rows = freeze(&scan, &live);
        assert!(rows[0].response_body.is_none());
        assert!(rows[0].response_body_truncated == Some(true));
        let scan = watch(&mut live);
        let mut huge = live_call(2, "/api/current");
        huge.request_headers = Some(
            [("large".to_owned(), "x".repeat(KEEP_BYTES))]
                .into_iter()
                .collect(),
        );
        live.upsert(huge, 103);
        live.clear();
        assert!(freeze(&scan, &live).is_empty());
        mark(&mut hosts, &[], &scan.api_seen());
        for (lang, old, missed) in [
            (
                Lang::En,
                "It is listed from an earlier session.",
                "This scan called this endpoint.",
            ),
            (
                Lang::Ko,
                "이전 세션에서 본 엔드포인트입니다.",
                "이번 스캔에서 호출됐지만",
            ),
        ] {
            let tables = endpoint_tables(&hosts, &[], lang);
            let map = markdown(&hosts, &tables, &vec![], lang);
            let mut input =
                crate::scan_report::api_report_input(Default::default(), BASE, &[], &hosts, 100);
            assert!(input.endpoints[0].earlier_session && !input.endpoints[1].earlier_session);
            attach(&mut input.endpoints, &hosts, &tables);
            let html = rever_scan_report::render(&input);
            for report in [html, map] {
                assert!(report.contains(old) && report.contains(missed));
            }
        }
    }

    fn param<'a>(params: &'a Params, name: &str) -> &'a Param {
        params
            .request
            .iter()
            .find(|param| param.name == name)
            .unwrap_or_else(|| panic!("no {name} in {:?}", params.request))
    }

    /// The parameters of `calls` (newest first) of `endpoint`.
    fn read(endpoint: &ShelfEndpoint, calls: &[StoredRequest]) -> Params {
        let found = calls_of(endpoint, BASE, calls);
        params(endpoint, &found)
    }

    #[test]
    fn a_nested_body_and_an_array_go_by_dotted_paths() {
        let save = structure("POST", "/api/save");
        let body = r#"{"job":{"title":"made-up","level":{"rank":2}},"items":[{"id":7,"qty":1},{"id":8,"note":"x"}]}"#;
        let found = read(
            &save,
            &[call(
                "POST",
                &format!("{BASE}/api/save"),
                Some(body),
                204,
                "",
            )],
        );
        let names: Vec<&str> = found
            .request
            .iter()
            .filter(|p| p.place == Place::Body)
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "job.title",
                "job.level.rank",
                "items[].id",
                "items[].qty",
                "items[].note"
            ]
        );
        assert_eq!(param(&found, "job.level.rank").types, ["number"]);
        assert_eq!(
            param(&found, "job.level.rank").example,
            Example::Text("2".to_owned())
        );
        assert_eq!(
            param(&found, "items[].id").example,
            Example::Shape("number")
        );
        assert_eq!(found.statuses, [204]);
    }

    #[test]
    fn a_field_in_every_call_is_required_and_one_in_some_is_not() {
        let save = structure("POST", "/api/save");
        let url = format!("{BASE}/api/save?draft=true");
        let calls = [
            call(
                "POST",
                &url,
                Some(r#"{"title":"one","tag":"a"}"#),
                200,
                "{}",
            ),
            call(
                "POST",
                &format!("{BASE}/api/save"),
                Some(r#"{"title":"two"}"#),
                200,
                "{}",
            ),
        ];
        let found = read(&save, &calls);
        assert_eq!(required(param(&found, "title"), Lang::En), "yes (2 of 2)");
        assert_eq!(
            required(param(&found, "title"), Lang::Ko),
            "예 (2건 중 2건)"
        );
        assert_eq!(required(param(&found, "tag"), Lang::En), "no (1 of 2)");
        assert_eq!(required(param(&found, "draft"), Lang::En), "no (1 of 2)");
        assert_eq!(param(&found, "draft").place, Place::Query);
        assert_eq!(param(&found, "draft").types, ["boolean"]);
    }

    #[test]
    fn a_single_call_says_so_instead_of_claiming_required() {
        let save = structure("POST", "/api/save");
        let found = read(
            &save,
            &[call(
                "POST",
                &format!("{BASE}/api/save"),
                Some(r#"{"title":"one"}"#),
                200,
                "{}",
            )],
        );
        assert_eq!(required(param(&found, "title"), Lang::En), "one call only");
        assert_eq!(required(param(&found, "title"), Lang::Ko), "호출 1건뿐");
    }

    #[test]
    fn a_path_slot_is_required_and_shows_only_an_id() {
        let item = structure("GET", "/api/items/{id0}");
        let calls = [
            call("GET", &format!("{BASE}/api/items/123456"), None, 200, "{}"),
            call("GET", &format!("{BASE}/api/other/123456"), None, 200, "{}"),
            call("POST", &format!("{BASE}/api/items/1"), None, 200, "{}"),
        ];
        let found = read(&item, &calls);
        assert_eq!(found.calls, 1);
        let slot = param(&found, "id0");
        assert_eq!(slot.place, Place::Path);
        assert_eq!(slot.example, Example::Shape("id"));
        assert_eq!(required(slot, Lang::En), "yes");
        // A slot holding a user name or a slug is still only an id.
        let user = structure("GET", "/api/users/{id0}");
        let found = read(
            &user,
            &[call(
                "GET",
                &format!("{BASE}/api/users/kim.made-up"),
                None,
                200,
                "{}",
            )],
        );
        assert_eq!(param(&found, "id0").example, Example::Shape("id"));
    }

    #[test]
    fn yes_says_how_many_calls_it_is_from_under_five() {
        let save = structure("POST", "/api/save");
        let calls: Vec<StoredRequest> = (0..5)
            .map(|_| {
                call(
                    "POST",
                    &format!("{BASE}/api/save"),
                    Some(r#"{"a":1}"#),
                    200,
                    "{}",
                )
            })
            .collect();
        assert_eq!(
            required(param(&read(&save, &calls[..4]), "a"), Lang::En),
            "yes (4 of 4)"
        );
        assert_eq!(required(param(&read(&save, &calls), "a"), Lang::En), "yes");
    }

    #[test]
    fn secret_and_personal_names_are_masked() {
        for name in [
            "password",
            "accessToken",
            "api_key",
            "sessionId",
            "user.email",
            "phone",
            "user.name",
            "address.city",
            "birthDate",
            "client_secret",
            "authCode",
            "csrf",
            "pw",
            "userPw",
            "pass",
            "pin",
            "addr1",
            "nickname",
            "hp",
            "jumin",
            "rrn",
            "code",
            "nonce",
        ] {
            assert_eq!(
                example(Place::Query, name, &Value::String("plain".to_owned())),
                Example::Masked,
                "{name}"
            );
        }
        assert_eq!(
            example(Place::Query, "sort", &Value::String("plain".to_owned())),
            Example::Text("plain".to_owned())
        );
    }

    #[test]
    fn personal_text_never_reaches_an_example() {
        let text = |value: &str| Value::String(value.to_owned());
        let cases = [
            // Free text in a body or the query.
            (Place::Body, "memo", text("call me after six")),
            (Place::Body, "content", text("a made-up note")),
            (Place::Query, "query", text("made up search words")),
            (Place::Body, "title", text("plain")),
            // A Korean name under a field that is not on the name list.
            (Place::Body, "writer", text("\u{d64d}\u{ae38}\u{b3d9}")),
            (Place::Query, "receiver", text("\u{d64d}\u{ae38}\u{b3d9}")),
            // An address.
            (Place::Body, "addr", text("12 Made-up Road")),
            (Place::Query, "location", text("12 Made-up Road")),
            // A short password under a name that does not say so.
            (Place::Body, "pw", text("hunter22")),
            (Place::Body, "value", text("hunter22")),
            (Place::Body, "p", text("hunter22")),
            // A 4 or 5 digit code.
            (Place::Body, "code", text("4821")),
            (Place::Query, "code", Value::from(48213)),
            (Place::Body, "otp", Value::from(4821)),
            (Place::Body, "v", text("4821")),
            // A short word or number under a name that tells what it is.
            (Place::Query, "u", text("johndoe")),
            (Place::Query, "userName", text("johndoe")),
            (Place::Query, "q", text("cancer")),
            (Place::Query, "search_term", text("hiv-test")),
            (Place::Query, "gender", text("female")),
            (Place::Body, "age", Value::from(34)),
            (Place::Query, "yob", Value::from(1990)),
            (Place::Body, "address.zip", Value::from(13494)),
            (Place::Query, "lat", Value::from(37.566)),
            (Place::Query, "lng", Value::from(126.97)),
            (Place::Body, "user.login", text("jd")),
        ];
        for (place, name, value) in cases {
            let shown = example(place, name, &value);
            assert!(
                matches!(shown, Example::None | Example::Masked),
                "{name} = {value} showed {shown:?}"
            );
        }
    }

    #[test]
    fn only_plain_values_are_shown() {
        let text = |value: &str| Value::String(value.to_owned());
        let shown = |place, name: &str, value: Value| example(place, name, &value);
        assert_eq!(
            shown(Place::Query, "sort", text("created_at")),
            Example::Text("created_at".to_owned())
        );
        assert_eq!(
            shown(Place::Body, "draft", Value::Bool(true)),
            Example::Text("true".to_owned())
        );
        assert_eq!(
            shown(Place::Body, "next", Value::Null),
            Example::Text("null".to_owned())
        );
        assert_eq!(
            shown(Place::Body, "page", Value::from(3)),
            Example::Text("3".to_owned())
        );
        // A word in a body is text someone may have typed.
        assert_eq!(shown(Place::Body, "status", text("active")), Example::None);
        // Too long, a space, or not starting with a letter.
        assert_eq!(
            shown(Place::Query, "tag", text("abcdefghijklmnopqrstuvwxy")),
            Example::None
        );
        assert_eq!(shown(Place::Query, "tag", text("a b")), Example::None);
        assert_eq!(shown(Place::Query, "tag", text("1abc")), Example::None);
        // A private part is a whole part, not a substring.
        assert_eq!(
            shown(Place::Query, "template", text("basic")),
            Example::Text("basic".to_owned())
        );
        assert_eq!(
            shown(Place::Query, "pageSize", Value::from(20)),
            Example::Text("20".to_owned())
        );
        assert_eq!(
            shown(Place::Body, "count", Value::from(123456)),
            Example::Shape("number")
        );
    }

    #[test]
    fn values_that_look_private_are_hidden_and_ids_keep_their_shape() {
        let text = |value: &str| Value::String(value.to_owned());
        let query = |name: &str, value: Value| example(Place::Query, name, &value);
        assert_eq!(query("note", text("someone@made-up.test")), Example::None);
        assert_eq!(query("note", text("010-1234-5678")), Example::None);
        // Word-shaped but token-like: 4 or more digits.
        assert_eq!(query("state", text("af3k29x8q71z")), Example::None);
        assert_eq!(query("v", text("hunter2222")), Example::None);
        assert_eq!(
            query("ref", text("3f2b8c1e-0000-4000-8000-0123456789ab")),
            Example::Shape("uuid")
        );
        assert_eq!(
            query("ref", text("0123456789abcdef0123")),
            Example::Shape("hex")
        );
        assert_eq!(query("jobId", text("job-abc")), Example::Shape("id"));
        assert_eq!(query("orderId", Value::from(12)), Example::Shape("number"));
        // A user's id names the user: masked, not even its shape.
        assert_eq!(query("userId", Value::from(12)), Example::Masked);
    }

    #[test]
    fn credential_headers_show_their_value_and_other_cookies_stay_out() {
        let me = structure("GET", "/api/me");
        let mut row = call("GET", &format!("{BASE}/api/me"), None, 200, "{}");
        let headers = row.request_headers.as_mut().unwrap();
        headers.insert(
            "Authorization".to_owned(),
            "Bearer made-up-secret-value".to_owned(),
        );
        headers.insert(
            "Cookie".to_owned(),
            "sid=made-up-cookie-value; theme=made-up-dark-theme".to_owned(),
        );
        let found = read(&me, &[row]);
        // The owner's decision of 2026-12-15: the report prints credential values.
        assert_eq!(
            param(&found, "authorization").example,
            Example::Text("Bearer made-up-secret-value".to_owned())
        );
        assert_eq!(
            param(&found, "cookie").example,
            Example::Text("sid=made-up-cookie-value".to_owned())
        );
        // A logged-out page's placeholder and a cookie header of no credential stay masked.
        let mut out = call("GET", &format!("{BASE}/api/me"), None, 200, "{}");
        let headers = out.request_headers.as_mut().unwrap();
        headers.insert("authorization".to_owned(), "Bearer null".to_owned());
        headers.insert("cookie".to_owned(), "theme=made-up-dark-theme".to_owned());
        let found = read(&me, &[out]);
        assert_eq!(param(&found, "authorization").example, Example::Masked);
        assert_eq!(param(&found, "cookie").example, Example::Masked);
        assert_eq!(
            param(&found, "content-type").example,
            Example::Text("application/json".to_owned())
        );
        assert!(found.request.iter().all(|p| p.name != "accept-language"));
        let mut odd = call("GET", &format!("{BASE}/api/me"), None, 200, "{}");
        odd.request_headers.as_mut().unwrap().insert(
            "content-type".to_owned(),
            "text/plain; name=made-up person".to_owned(),
        );
        assert_eq!(
            param(&read(&me, &[odd]), "content-type").example,
            Example::None
        );
    }

    #[test]
    fn a_key_with_digits_is_a_slot_only_when_it_reads_as_a_number() {
        for data in [
            "2024",
            "item_1234",
            "1234-a",
            "u1234567",
            "01012345678",
            "3f2b8c1e-0000-4000-8000-0123456789ab",
            "65a1f0c2e4b0a1b2c3d4e5f6",
            "user12345",
            "order98765",
        ] {
            assert_eq!(key_segment(data), "{key}", "{data}");
        }
        for name in [
            "iso8601",
            "rfc3339Time",
            "sha3_512",
            "y2024Total",
            "sha256",
            "v2",
            "item_12",
        ] {
            assert_eq!(key_segment(name), name);
        }
    }

    #[test]
    fn a_map_keyed_by_data_writes_the_key_as_a_slot() {
        let me = structure("GET", "/api/me");
        let answer = concat!(
            r#"{"byEmail":{"someone@made-up.test":{"seen":true},"other@made-up.test":{"seen":false}},"#,
            r#""byId":{"1234567":{"n":1},"7654321":{"n":2}},"#,
            "\"byName\":{\"\u{d64d}\u{ae38}\u{b3d9}\":1},",
            r#""a key with spaces":1,"v2":{"rev1":1}}"#
        );
        let found = read(
            &me,
            &[call("GET", &format!("{BASE}/api/me"), None, 200, answer)],
        );
        let paths: Vec<&str> = found
            .response
            .iter()
            .map(|(path, _)| path.as_str())
            .collect();
        assert_eq!(
            paths,
            [
                "byEmail.{key}.seen",
                "byId.{key}.n",
                "byName.{key}",
                "{key}",
                "v2.rev1"
            ]
        );
        for data in ["someone@", "1234567", "\u{d64d}", "spaces"] {
            assert!(paths.iter().all(|path| !path.contains(data)), "{data}");
        }
    }

    #[test]
    fn a_body_over_the_read_limit_is_not_read() {
        let save = structure("POST", "/api/save");
        let big = format!(r#"{{"pad":"{}"}}"#, "x".repeat(BODY_MAX));
        let found = read(
            &save,
            &[call(
                "POST",
                &format!("{BASE}/api/save"),
                Some(&big),
                200,
                &big,
            )],
        );
        assert_eq!((found.cut_bodies, found.unread_bodies), (1, 0));
        assert!(found.response.is_empty());
        assert!(found.request.iter().all(|p| p.name != "pad"));
        // A body the engine or the store cut says so, even under the limit.
        let mut cut = call(
            "POST",
            &format!("{BASE}/api/save"),
            Some(r#"{"a":"#),
            200,
            "{}",
        );
        cut.request_post_data_truncated = Some(true);
        let found = read(&save, &[cut]);
        assert_eq!((found.cut_bodies, found.unread_bodies), (1, 0));
        assert!(tables(&found, Lang::En).iter().any(|table| table.caption
            == "1 calls sent a body that was cut or is over 1 MiB. It was not read."));
    }

    #[test]
    fn the_answer_table_lists_field_paths_and_types_only() {
        let me = structure("GET", "/api/me");
        let answer = r#"{"user":{"id":5,"nickname":"made-up"},"tags":["a"],"ok":true}"#;
        let found = read(
            &me,
            &[call("GET", &format!("{BASE}/api/me"), None, 200, answer)],
        );
        assert_eq!(
            found.response,
            [
                ("user.id".to_owned(), vec!["number"]),
                ("user.nickname".to_owned(), vec!["string"]),
                ("tags[]".to_owned(), vec!["string"]),
                ("ok".to_owned(), vec!["boolean"]),
            ]
        );
    }

    #[test]
    fn a_held_write_with_a_body_tapped_after_the_fence_gets_its_fields() {
        // The fence answers a held write itself; the engine patch taps its body under
        // the same id (engine.rs, the strict fence test), so the row has both.
        let save = structure("POST", "/api/save/jobpost");
        let found = read(
            &save,
            &[call(
                "POST",
                &format!("{BASE}/api/save/jobpost"),
                Some(r#"{"post":{"title":"made-up"}}"#),
                204,
                "",
            )],
        );
        assert_eq!(param(&found, "post.title").place, Place::Body);
        let tables = tables(&found, Lang::En);
        assert_eq!(tables[0].head.len(), 5);
        assert_eq!(tables[1].caption, "No JSON answer (status 204)");
    }

    #[test]
    fn the_tables_follow_the_app_language() {
        let save = structure("POST", "/api/save");
        let found = read(
            &save,
            &[call(
                "POST",
                &format!("{BASE}/api/save"),
                Some(r#"{"title":"one"}"#),
                200,
                r#"{"ok":true}"#,
            )],
        );
        let en = tables(&found, Lang::En);
        let ko = tables(&found, Lang::Ko);
        assert_eq!(en[0].head, ["Name", "Where", "Type", "Required", "Example"]);
        assert_eq!(ko[0].head, ["이름", "위치", "타입", "필수", "예시"]);
        assert_eq!(en[0].caption, "Request (captured calls: 1)");
        assert_eq!(ko[0].caption, "요청 (캡처 호출 1건)");
        assert!(
            ko[0]
                .rows
                .iter()
                .any(|row| row[0] == "title" && row[1] == "본문")
        );
        assert_eq!(ko[1].caption, "응답 필드 (상태 200)");
        assert_eq!(ko[1].head, ["필드", "타입"]);
    }

    /// The owner's decision of 2026-12-15 covers every sign-in header alike.
    #[test]
    fn the_sign_in_keys_are_listed_and_printed_as_one_group() {
        let hosts = hosts(vec![structure("GET", "/api/me")]);
        let mut row = call("GET", &format!("{BASE}/api/me"), None, 200, "{}");
        let names = [
            "Ocp-Apim-Subscription-Key",
            "X-Functions-Key",
            "X-Auth-Key",
            "Access-Key",
        ];
        for name in names {
            let headers = row.request_headers.as_mut().unwrap();
            headers.insert(name.to_owned(), format!("made-up-value-of-{name}"));
        }
        let tables = endpoint_tables(&hosts, &[row], Lang::En);
        let markdown = markdown(&hosts, &tables, &Vec::new(), Lang::En);
        for name in names {
            let lower = name.to_lowercase();
            assert!(
                markdown.contains(&format!("| `{lower}` | header |"))
                    && markdown.contains(&format!("made-up-value-of-{name}")),
                "{name}: {markdown}"
            );
        }
    }

    #[test]
    fn no_secret_but_a_credential_reaches_the_markdown_or_the_html() {
        let save = structure("POST", "/api/save");
        let hosts = hosts(vec![save.clone()]);
        let mut row = call(
            "POST",
            &format!("{BASE}/api/save?token=made-up-query-token"),
            Some(
                r#"{"password":"made-up-password","user":{"email":"someone@made-up.test","note":"ghp_madeupmadeupmadeupmadeupmadeup1234"},"title":"plain"}"#,
            ),
            200,
            r#"{"accessToken":"made-up-answer-token"}"#,
        );
        row.request_headers.as_mut().unwrap().insert(
            "authorization".to_owned(),
            "Bearer made-up-bearer".to_owned(),
        );
        let tables = endpoint_tables(&hosts, &[row], Lang::En);
        let markdown = markdown(&hosts, &tables, &Vec::new(), Lang::En);
        let mut rows = vec![EndpointRow {
            host: "api.made-up.test".to_owned(),
            method: "POST".to_owned(),
            path: "/api/save".to_owned(),
            shelf: Some(save),
            ..EndpointRow::default()
        }];
        attach(&mut rows, &hosts, &tables);
        assert!(!rows[0].params.is_empty());
        let html = rever_scan_report::render(&rever_scan_report::ReportInput {
            endpoints: rows,
            ..rever_scan_report::ReportInput::default()
        });
        for secret in [
            "made-up-password",
            "someone@made-up.test",
            "ghp_madeup",
            "made-up-answer-token",
        ] {
            assert!(!markdown.contains(secret), "{secret} in the Markdown");
            assert!(!html.contains(secret), "{secret} in the HTML");
        }
        // Credential parameters are printed by the owner's decision of 2026-12-15.
        for credential in ["made-up-query-token", "Bearer made-up-bearer"] {
            assert!(
                markdown.contains(credential),
                "{credential} not in the Markdown"
            );
            assert!(html.contains(credential), "{credential} not in the HTML");
        }
        assert!(
            markdown.contains("| `title` | body | string | one call only |  |"),
            "{markdown}"
        );
        assert!(!markdown.contains("plain"));
        assert!(!html.contains("plain"));
    }

    #[test]
    fn the_real_call_of_a_preflight_is_marked() {
        let save = structure("POST", "/api/save/{id0}");
        let hosts = hosts(vec![save]);
        let rows = [
            call(
                "POST",
                &format!("{BASE}/api/save/12"),
                Some("{}"),
                200,
                "{}",
            ),
            call("OPTIONS", &format!("{BASE}/api/save/12"), None, 204, ""),
        ];
        let tables = endpoint_tables(&hosts, &rows, Lang::En);
        let found = &tables[&(
            "api.made-up.test".to_owned(),
            "POST".to_owned(),
            "/api/save/{id0}".to_owned(),
        )];
        assert_eq!(found[0].caption, "Preflight seen (OPTIONS)");
        assert!(found[0].head.is_empty());
        let unmarked = endpoint_tables(&hosts, &rows[..1], Lang::Ko);
        assert!(
            unmarked
                .values()
                .flatten()
                .all(|table| !table.caption.contains("OPTIONS"))
        );
    }

    #[test]
    fn an_address_that_does_many_things_lists_them() {
        let hosts = hosts(vec![structure("POST", "/q"), structure("POST", "/save")]);
        let ask = |name: &str, status: u16| {
            let body = format!(r#"{{"operationName":"{name}","query":"query {name} {{ x }}"}}"#);
            call("POST", &format!("{BASE}/q"), Some(&body), status, "{}")
        };
        let plain = call("POST", &format!("{BASE}/save"), Some("{}"), 200, "{}");
        let rows = [
            ask("Orders", 200),
            ask("Close", 403),
            ask("Orders", 400),
            plain,
        ];
        let tables = endpoint_tables(&hosts, &rows, Lang::En);
        let of = |path: &str| {
            let host = "api.made-up.test".to_owned();
            &tables[&(host, "POST".to_owned(), path.to_owned())]
        };
        assert_eq!(of("/q")[0].caption, "What this address does (2)");
        assert_eq!(
            of("/q")[0].rows,
            [["Close", "1", "403"], ["Orders", "2", "200, 400"]]
        );
        assert!(of("/save")[0].caption.starts_with("Request"));
        // Each of them has a row with what its own calls sent.
        let of_its_own = operation_rows(&hosts, &rows, Lang::En);
        let shown: Vec<_> = of_its_own
            .iter()
            .map(|row| (&*row.path, row.calls, &*row.statuses))
            .collect();
        assert_eq!(
            shown,
            [("/q Close", 1, &[403][..]), ("/q Orders", 2, &[200, 400])]
        );
        assert!(
            of_its_own[0].params[0]
                .caption
                .contains("captured calls: 1")
        );
    }

    #[test]
    fn a_call_that_was_held_has_no_204_in_the_tables() {
        let hosts = hosts(vec![structure("POST", "/q")]);
        let ask = |name: &str, status: u16| {
            let body = format!(r#"{{"operationName":"{name}","query":"query {name} {{ x }}"}}"#);
            call("POST", &format!("{BASE}/q"), Some(&body), status, "")
        };
        let held = StoredRequest {
            request_id: format!("{}7", rever_core::traffic::HOOK_ID),
            ..ask("Close", 204)
        };
        let rows = [ask("Orders", 200), held];
        for (lang, both, one) in [
            (Lang::En, "held or 200", "held"),
            (Lang::Ko, "막음 또는 200", "막음"),
        ] {
            let tables = endpoint_tables(&hosts, &rows, lang);
            let tables = tables.values().next().unwrap();
            assert_eq!(
                tables[0].rows,
                [["Close", "1", one], ["Orders", "1", "200"]]
            );
            let answer = tables.iter().find(|table| table.caption.contains(both));
            assert!(answer.is_some(), "{tables:?}");
            assert!(!format!("{tables:?}").contains("204"));
        }
    }

    /// A rule held it and let it go: the 204 is one of the site.
    #[test]
    fn a_copied_row_keeps_what_became_of_it() {
        use rever_core::traffic::{HELD, HOOK_ID, LetGo};
        for (let_go, status) in [(LetGo::No, HELD), (LetGo::Sent, 204)] {
            let row = StoredRequest {
                request_id: format!("{HOOK_ID}7"),
                tab_id: Some(7),
                let_go,
                ..call("POST", &format!("{BASE}/q"), None, 204, "")
            };
            let mut scan = crate::scan::ScanRun::new(BASE, 1, "full");
            scan.take_in(&[format!("POST {BASE}/q")], &[(&row).into()]);
            let seen = scan.capture.lock().unwrap().map.sorted();
            assert_eq!(seen[0].statuses, [status]);
            let kept = KeptCalls::default().merged(&[Arc::new(row)], 0, &[7].into());
            assert_eq!(kept[0].site_status(), Some(status));
        }
    }

    #[test]
    fn the_markdown_section_reads_as_tables() {
        let save = structure("POST", "/api/save");
        let hosts = hosts(vec![save]);
        let row = call(
            "POST",
            &format!("{BASE}/api/save"),
            Some(r#"{"title":"one","user":{"email":"someone@made-up.test"}}"#),
            201,
            r#"{"ok":true,"id":5}"#,
        );
        let tables = endpoint_tables(&hosts, &[row], Lang::En);
        assert_eq!(
            markdown(&hosts, &tables, &Vec::new(), Lang::En),
            "\n## Parameters\n\n### api.made-up.test\n\n#### `POST /api/save`\n\n\
             Request (captured calls: 1)\n\n\
             | Name | Where | Type | Required | Example |\n\
             | --- | --- | --- | --- | --- |\n\
             | `content-type` | header | string | one call only | `application/json` |\n\
             | `title` | body | string | one call only |  |\n\
             | `user.email` | body | string | one call only | masked |\n\n\
             Response fields (status 201)\n\n\
             | Field | Type |\n\
             | --- | --- |\n\
             | `ok` | boolean |\n\
             | `id` | number |\n"
        );
    }

    #[test]
    fn a_name_with_a_line_break_keeps_its_markdown_row_whole() {
        let save = structure("POST", "/api/save");
        let hosts = hosts(vec![save]);
        let row = call(
            "POST",
            &format!("{BASE}/api/save?a%0Ab=1&made%60up%7Cname=2"),
            None,
            200,
            "",
        );
        let tables = endpoint_tables(&hosts, &[row], Lang::En);
        let markdown = markdown(&hosts, &tables, &Vec::new(), Lang::En);
        assert!(markdown.contains("| `{key}` | query |"), "{markdown}");
        assert!(
            markdown.contains("| `made'up\\|name` | query |"),
            "{markdown}"
        );
        assert!(
            markdown
                .lines()
                .filter(|line| line.starts_with('|'))
                .all(|line| line.ends_with('|')),
            "{markdown}"
        );
    }

    #[test]
    fn a_local_scan_tables_hold_nothing_of_another_project_or_tab() {
        use crate::scan_report::{SiteCalls, api_hosts, api_report_input, api_shelf};
        use std::collections::HashSet;
        const LOCAL: &str = "http://127.0.0.1:8765/";
        let mut items = structure("POST", "/api/items");
        items.last_seen = 200;
        let mut save = structure("POST", "/api/save");
        save.last_seen = 200;
        let shelf = vec![
            site("http://127.0.0.1:8766", vec![items]),
            site("http://localhost:3000", vec![save]),
        ];
        let at = |mut row: StoredRequest, tab: u64, referer: &str| {
            row.tab_id = Some(tab);
            row.started_at = 200;
            row.request_headers
                .get_or_insert_with(Default::default)
                .insert("Referer".to_owned(), referer.to_owned());
            row
        };
        let captured = vec![
            at(
                call(
                    "POST",
                    "http://127.0.0.1:8766/api/items",
                    Some(r#"{"qty":2}"#),
                    200,
                    "{}",
                ),
                7,
                LOCAL,
            ),
            // The user's own tab on another local project.
            at(
                call(
                    "POST",
                    "http://localhost:3000/api/save",
                    Some(r#"{"heading":"their-made-up-title","draft":true}"#),
                    200,
                    r#"{"saved":true}"#,
                ),
                9,
                "http://localhost:3000/",
            ),
            // The same tab calling the scan's API port.
            at(
                call(
                    "POST",
                    "http://127.0.0.1:8766/api/items",
                    Some(r#"{"stray":"from-the-other-tab"}"#),
                    200,
                    "{}",
                ),
                9,
                "http://localhost:3000/",
            ),
            // The scan's tab before the scan started.
            {
                let mut row = at(
                    call(
                        "POST",
                        "http://127.0.0.1:8766/api/items",
                        Some(r#"{"early":true}"#),
                        200,
                        "{}",
                    ),
                    7,
                    LOCAL,
                );
                row.started_at = 50;
                row
            },
        ];
        let tabs = HashSet::from([7]);
        let mut calls = SiteCalls::default();
        calls.read(&captured, LOCAL, 100, &tabs);
        let hosts = api_hosts(&api_shelf(&shelf, 100), &[], &calls, LOCAL);
        // What the app hands the tables: the scan's own calls only.
        let rows: Vec<StoredRequest> = captured
            .iter()
            .filter(|row| scan_row(row, 100, &tabs))
            .cloned()
            .collect();
        assert_eq!(rows.len(), 1);
        let tables = endpoint_tables(&hosts, &rows, Lang::En);
        let markdown = markdown(&hosts, &tables, &Vec::new(), Lang::En);
        let mut input = api_report_input(
            rever_scan_report::ReportMeta::default(),
            LOCAL,
            &[],
            &hosts,
            100,
        );
        attach(&mut input.endpoints, &hosts, &tables);
        let html = rever_scan_report::render(&input);
        assert!(markdown.contains("`qty`"), "{markdown}");
        for other in [
            "3000",
            "/api/save",
            "heading",
            "their-made-up-title",
            "draft",
            "saved",
            "stray",
            "from-the-other-tab",
            "early",
        ] {
            assert!(
                !markdown.contains(other),
                "{other} in the Markdown: {markdown}"
            );
            assert!(!html.contains(other), "{other} in the HTML");
        }
    }

    #[test]
    fn a_value_code_span_keeps_the_value_whole_in_a_table_cell() {
        assert_eq!(md_code("a_b*c"), "`a_b*c`");
        assert_eq!(md_code("a|b"), "`a\\|b`");
        assert_eq!(md_code("a`b"), "``a`b``");
        assert_eq!(md_code("`ab"), "`` `ab ``");
        assert_eq!(md_code("a\nb\r"), "`a b `");
    }

    #[test]
    fn a_multipart_form_lists_its_fields_and_no_value() {
        let body = "--x\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nmy note\r\n--x\r\n\
            Content-Disposition: form-data; name=\"scan\"; filename=\"kim.pdf\"\r\n\
            Content-Type: application/pdf\r\n\r\n%PDF\r\n--x--\r\n";
        let fields = read_body(body, Some("multipart/form-data; boundary=x"));
        assert_eq!(
            fields,
            Some(vec![
                ("title".to_owned(), "string", Example::None),
                ("scan".to_owned(), "file", Example::None),
            ])
        );
    }

    #[test]
    fn a_form_and_a_download_show_their_fields_and_no_value() {
        let hosts = hosts(vec![structure("POST", "/desk"), structure("GET", "/list")]);
        let mut sent = StoredRequest {
            request_id: "1".to_owned(),
            method: "POST".to_owned(),
            url: format!("{BASE}/desk?step=first"),
            request_headers: Some(
                [(
                    "content-type".to_owned(),
                    "application/x-www-form-urlencoded".to_owned(),
                )]
                .into(),
            ),
            request_post_data: Some("size=4217".to_owned()),
            status: Some(200),
            ..StoredRequest::default()
        };
        let mut file = StoredRequest {
            request_id: "2".to_owned(),
            method: "GET".to_owned(),
            url: format!("{BASE}/list?kind=monthly"),
            mime_type: Some("text/csv".to_owned()),
            status: Some(200),
            ..StoredRequest::default()
        };
        let mut shown = |kind: &str| {
            (sent.resource_type, file.resource_type) = (kind.to_owned(), kind.to_owned());
            let tables = endpoint_tables(&hosts, &[sent.clone(), file.clone()], Lang::En);
            let rows: Vec<_> = tables.values().flatten().map(|table| &table.rows).collect();
            let text = format!("{rows:?}");
            for name in ["step", "size", "kind"] {
                assert!(text.contains(name), "{text}");
            }
            ["first", "4217", "monthly"].map(|value| text.contains(value))
        };
        assert_eq!(shown("Fetch"), [true; 3]);
        assert_eq!(shown("Document"), [false; 3]);
    }

    #[test]
    fn a_connection_shows_what_is_known_of_its_messages() {
        let open = |path: &str, kind: CallKind, messages: Option<Messages>| {
            let mut endpoint = structure("GET", path);
            (endpoint.command.kind, endpoint.command.messages) = (kind, messages);
            endpoint
        };
        let mut said = Messages {
            sent: 1,
            received: 7,
            ..Messages::default()
        };
        said.read(true, r#"{"join":"north"}"#);
        said.read(false, r#"{"level":3}"#);
        let hosts = hosts(vec![
            open("/live", CallKind::WebSocket, Some(said)),
            open("/quiet", CallKind::WebSocket, Some(Messages::default())),
            open("/news", CallKind::EventStream, None),
        ]);
        let calls = ["/live", "/quiet", "/news"].map(|path| StoredRequest {
            request_id: path.to_owned(),
            url: format!("{}{path}", BASE.replacen("http", "ws", 1)),
            method: "GET".to_owned(),
            resource_type: "WebSocket".to_owned(),
            ..StoredRequest::default()
        });
        let tables = endpoint_tables(&hosts, &calls, Lang::En);
        let last = |path: &str| {
            let key = (
                hosts.full[0].site.title.clone(),
                "GET".to_owned(),
                path.to_owned(),
            );
            tables[&key].last().expect("a table").clone()
        };
        let live = last("/live");
        assert_eq!(live.caption, "Messages sent: 1. Messages received: 7.");
        assert_eq!(
            live.rows,
            [["join", "sent", "string"], ["level", "received", "int"]]
        );
        assert_eq!(last("/quiet").caption, "No messages were seen.");
        assert!(last("/news").caption.contains("still open"));
    }

    #[test]
    fn a_framework_row_gets_no_table() {
        let save = structure("POST", "/api/save");
        let hosts = hosts(vec![save.clone()]);
        let tables = endpoint_tables(&hosts, &[], Lang::En);
        let mut rows = vec![EndpointRow {
            framework: true,
            shelf: Some(save),
            ..EndpointRow::default()
        }];
        attach(&mut rows, &hosts, &tables);
        assert!(rows[0].params.is_empty());
    }
}
