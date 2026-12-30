//! The Client shelf: per origin, the API a site was seen to call and the requests the
//! user saved for it. The structure comes from [`compile_cli`](crate::cli_spec::compile_cli), so the shelf groups
//! captured calls exactly as a site CLI does (method, origin and path template).
//! Pure data: no GPUI and no file IO.

use std::collections::HashMap;

use rever_core::call_kind::{CallKind, http_address};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::{Url, form_urlencoded};

use crate::cli_spec::{
    BodyKind, CapturedCall, CliBody, CliCommand, CliEffect, CliParam, CliParamKind, CompileOptions,
    Record, compile_shaped, fetched_asset, fold_values, observed, path_params, saved_effect,
    slugify, template_of,
};
use crate::messages::Messages;

pub const SHELF_VERSION: u32 = 1;
/// Sites past this count are dropped, least recently updated first, but for a shelf
/// [without a cap](Shelf::uncapped).
pub const MAX_SITES: usize = 50;
/// Endpoints of one site past this count are dropped, least recently seen first, but for a
/// shelf [without a cap](Shelf::uncapped).
pub const MAX_ENDPOINTS: usize = 200;
/// The compiler keeps this many top-level response keys per command.
const MAX_POINTERS: usize = 12;

/// A request as the editor holds it. Only a saved request carries one, so header and
/// body values reach the disk only when the user saves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShelfRequest {
    pub url: String,
    pub method: String,
    pub headers: Record<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// `body` is the base64 of a body that is no text.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub body_base64: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedRequest {
    pub id: String,
    pub name: String,
    /// [`CliCommand::name`] of the endpoint it was saved from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub request: ShelfRequest,
    pub created_at: u64,
    pub updated_at: u64,
}

/// One endpoint of a site: the compiler's command, which holds names and kinds but no
/// values, and how often it was seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShelfEndpoint {
    /// A temporary table source, never an exportable command.
    #[serde(skip)]
    pub report_only: bool,
    pub command: CliCommand,
    /// The group it is listed under, e.g. "users".
    pub tag: String,
    pub calls: u32,
    pub last_status: u16,
    /// Epoch milliseconds.
    pub last_seen: u64,
    /// A hash of the shape of its newest JSON answer ([`fold_shape`](crate::cli_spec::fold_shape), never a field
    /// name): value siblings of one shape fold into one endpoint ([`fold_values`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<String>,
}

impl ShelfEndpoint {
    /// A report-only row for an observed path with no compiled command. It
    /// supplies the path flags but carries no captured fields or example. An id in
    /// `path` is written `:id`, with its ending (`:id.json`).
    pub fn report_only(method: &str, path: &str, kind: CallKind, last_seen: u64) -> Self {
        let mut index = 0;
        let path = path
            .split('/')
            .map(|part| match part.strip_prefix(":id") {
                Some(ending) if ending.is_empty() || ending.starts_with('.') => {
                    let slot = format!("{{id{index}}}{ending}");
                    index += 1;
                    slot
                }
                _ => part.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("/");
        Self {
            report_only: true,
            tag: tag_of(&path),
            calls: 0,
            last_seen,
            last_status: 0,
            shape: None,
            command: CliCommand {
                name: format!("{method} {path}"),
                method: method.to_owned(),
                kind,
                messages: None,
                also_called: false,
                multipart: false,
                upload_fields: Record::default(),
                body_types: Default::default(),
                params: path_params(&path),
                path,
                origin: None,
                effect: CliEffect::Unknown,
                desc: String::new(),
                evidence_request_ids: Vec::new(),
                fixed_headers: Record::default(),
                headers: Record::default(),
                session_headers: Vec::new(),
                query: Record::default(),
                body: None,
                response_pointers: Vec::new(),
                extract: None,
            },
        }
    }

    /// The newest captured call of this endpoint, by its id in this session's capture.
    /// The capture may have dropped it since.
    pub fn example_request_id(&self) -> Option<&str> {
        self.command.evidence_request_ids.last().map(String::as_str)
    }

    /// A request to start from when no captured call is at hand: the path template on
    /// the base URL, every known query field without a value, and a body holding every
    /// known field at the empty value of a type it was seen with, a text before a number.
    pub fn skeleton(&self, base_url: &str) -> ShelfRequest {
        let command = &self.command;
        let empty_pairs = |fields: &Record<CliParam>| {
            let mut pairs = form_urlencoded::Serializer::new(String::new());
            for name in fields.keys() {
                pairs.append_pair(name, "");
            }
            pairs.finish()
        };
        let mut url = format!("{base_url}{}", command.path);
        if !command.query.is_empty() {
            url.push('?');
            url.push_str(&empty_pairs(&command.query));
        }
        let filled = |fields: &Option<Record<CliParam>>| fields.clone().filter(|f| !f.is_empty());
        let json = command.body.as_ref().and_then(|body| filled(&body.json));
        let form = command.body.as_ref().and_then(|body| filled(&body.form));
        let (content_type, body) = if let Some(fields) = json {
            let object: Map<String, Value> = fields
                .iter()
                .map(|(name, param)| {
                    let empty = match param.seen().iter().next() {
                        Some(CliParamKind::String) | None => Value::from(""),
                        Some(CliParamKind::Int) => Value::from(0),
                        Some(CliParamKind::Bool) => Value::from(false),
                        Some(CliParamKind::Object) => Value::Object(Map::new()),
                        Some(CliParamKind::Array) => Value::Array(Vec::new()),
                        Some(CliParamKind::Null) => Value::Null,
                    };
                    (name.clone(), empty)
                })
                .collect();
            (
                Some(command.content_type(BodyKind::Json)),
                Some(Value::Object(object).to_string()),
            )
        } else if let Some(fields) = form {
            (
                Some(command.content_type(BodyKind::Form)),
                Some(empty_pairs(&fields)),
            )
        } else {
            (None, None)
        };
        ShelfRequest {
            url,
            method: command.method.clone(),
            headers: content_type
                .map(|value| ("Content-Type".to_owned(), value.to_owned()))
                .into_iter()
                .collect(),
            body,
            body_base64: false,
        }
    }

    /// Whether every word of `query` is in the method, the path or the tag.
    fn matches(&self, query: &str) -> bool {
        let text =
            format!("{} {} {}", self.command.method, self.command.path, self.tag).to_lowercase();
        query
            .to_lowercase()
            .split_whitespace()
            .all(|word| text.contains(word))
    }

    fn describe(&mut self) {
        self.command.desc = observed(&self.command.method, self.calls as usize, self.last_status);
    }

    /// Takes in what a later read of a connection knows of its messages. True when it
    /// is worth a write: a new field name, or a count that at least doubled.
    fn note_messages(&mut self, newer: Messages) -> bool {
        let size = |m: &Messages| {
            let fields = m.sent_fields.len() + m.received_fields.len();
            (fields, m.sent.checked_ilog2(), m.received.checked_ilog2())
        };
        let known = &mut self.command.messages;
        let before = known.as_ref().map(size);
        let known = known.get_or_insert_default();
        known.merge(newer);
        before != Some(size(known))
    }

    fn merge(&mut self, newer: CliCommand) {
        let answers = self.command.answers() || newer.answers();
        let mut body_types = self.command.sent_as();
        for (media, kinds) in newer.sent_as() {
            let known = body_types.entry(media).or_default();
            *known = known.with(kinds);
        }
        if let Some(messages) = newer.messages {
            self.note_messages(messages);
        }
        let command = &mut self.command;
        command.kind = command.kind.max(newer.kind);
        command.also_called = command.kind.is_open_ended() && answers;
        command.multipart |= newer.multipart;
        for (name, file) in newer.upload_fields {
            *command.upload_fields.entry(name).or_default() |= file;
        }
        union(&mut command.query, newer.query);
        union(&mut command.headers, newer.headers);
        for (name, value) in newer.fixed_headers {
            command.fixed_headers.entry(name).or_insert(value);
        }
        // Another value of the header seen on any capture keeps it a flag only.
        command
            .fixed_headers
            .retain(|name, _| !command.headers.contains_key(name));
        if let Some(body) = newer.body {
            let known = command.body.get_or_insert_with(CliBody::default);
            union_optional(&mut known.json, body.json);
            union_optional(&mut known.form, body.form);
        }
        command.set_body_types(body_types);
        for pointer in newer.response_pointers {
            if command.response_pointers.len() < MAX_POINTERS
                && !command.response_pointers.contains(&pointer)
            {
                command.response_pointers.push(pointer);
            }
        }
        for header in newer.session_headers {
            if !command.session_headers.contains(&header) {
                command.session_headers.push(header);
            }
        }
        command.session_headers.sort();
        // One observed write is enough: a later read-looking call never clears it. And one
        // that nobody could judge is no read.
        if newer.effect != CliEffect::Read && command.effect != CliEffect::Write {
            command.effect = newer.effect;
        }
        command.evidence_request_ids = newer.evidence_request_ids;
    }
}

/// Adds the fields `into` lacks, and the types a field of both was seen with in `from`.
fn union(into: &mut Record<CliParam>, from: Record<CliParam>) {
    for (name, param) in from {
        into.entry(name)
            .and_modify(|known| known.see(param))
            .or_insert(param);
    }
}

fn union_optional(into: &mut Option<Record<CliParam>>, from: Option<Record<CliParam>>) {
    if let Some(from) = from {
        union(into.get_or_insert_with(Record::new), from);
    }
}

/// The first path segment that names a resource: not a placeholder, and not `api`,
/// `rest`, `graphql` or a version such as `v2`.
fn tag_of(path: &str) -> String {
    let generic = |segment: &str| {
        let lower = segment.to_ascii_lowercase();
        let version = lower
            .strip_prefix('v')
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
        version || matches!(lower.as_str(), "api" | "rest" | "graphql")
    };
    path.split('/')
        .find(|segment| !segment.is_empty() && !segment.starts_with('{') && !generic(segment))
        .unwrap_or("root")
        .to_owned()
}

/// How many bytes of the address `path` the template `template` spells out, or `None` when
/// it is no address of it. A slot takes any value that has the slot's ending.
fn spelled_out(template: &str, path: &str) -> Option<usize> {
    let (slots, parts) = (template.split('/'), path.split('/'));
    if slots.clone().count() != parts.clone().count() {
        return None;
    }
    slots.zip(parts).try_fold(0, |bytes, (slot, part)| {
        let ending = slot.strip_prefix('{').and_then(|rest| rest.split_once('}'));
        let (text, fits) = match ending {
            Some((_, ending)) => (ending, part.ends_with(ending)),
            None => (slot, slot == part),
        };
        fits.then_some(bytes + text.len())
    })
}

/// `scheme://host[:port]` of an http or https URL.
fn http_origin(url: &str) -> Option<String> {
    let url = Url::parse(url).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.origin().ascii_serialization())
}

/// One collection: the API of one origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShelfSite {
    pub version: u32,
    /// The origin, e.g. `https://api.example.com`.
    pub base_url: String,
    /// `host[:port]`.
    pub title: String,
    pub endpoints: Vec<ShelfEndpoint>,
    /// Session-only proof that a numbered segment belonged to a particular
    /// command slot. No URLs or request bodies go into the saved site.
    #[serde(skip)]
    pub numbered_members: Vec<(String, usize, String)>,
    #[serde(default)]
    pub saved: Vec<SavedRequest>,
    /// Epoch milliseconds.
    pub updated_at: u64,
    /// How often an endpoint was dropped to stay within the cap of the shelf. One that was
    /// called again and dropped again counts twice: the shelf does not remember which.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dropped: u32,
}

fn is_zero(count: &u32) -> bool {
    *count == 0
}

impl ShelfSite {
    pub fn new(origin: &str, now: u64) -> Self {
        Self {
            version: SHELF_VERSION,
            base_url: origin.to_owned(),
            title: origin
                .split_once("://")
                .map_or(origin, |(_, host)| host)
                .to_owned(),
            endpoints: Vec::new(),
            numbered_members: Default::default(),
            saved: Vec::new(),
            updated_at: now,
            dropped: 0,
        }
    }

    /// Whether this site belongs to the page on `page_host`: the same host, or a
    /// subdomain of it.
    // shortcut: a host suffix test, so a page on `www.a.com` claims `api.a.com` but a page
    // on `app.a.com` does not. Use a public suffix list if sibling subdomains must match.
    fn serves(&self, page_host: &str) -> bool {
        let page = page_host.strip_prefix("www.").unwrap_or(page_host);
        let url = Url::parse(&self.base_url).ok();
        let host = url.as_ref().and_then(Url::host_str).unwrap_or_default();
        !page.is_empty()
            && (host == page
                || host
                    .strip_suffix(page)
                    .is_some_and(|rest| rest.ends_with('.')))
    }

    /// The endpoints `query` matches, grouped by tag in the order the tags first appear.
    /// An empty query keeps every endpoint.
    pub fn grouped(&self, query: &str) -> Vec<(&str, Vec<&ShelfEndpoint>)> {
        let mut groups: Vec<(&str, Vec<&ShelfEndpoint>)> = Vec::new();
        for endpoint in self.endpoints.iter().filter(|e| e.matches(query)) {
            match groups.iter_mut().find(|(tag, _)| *tag == endpoint.tag) {
                Some((_, group)) => group.push(endpoint),
                None => groups.push((&endpoint.tag, vec![endpoint])),
            }
        }
        groups
    }

    /// Takes one compiled command in: a new endpoint, or more evidence for a known one.
    fn absorb(
        &mut self,
        mut command: CliCommand,
        calls: &HashMap<&str, &CapturedCall>,
        shapes: &HashMap<String, String>,
        now: u64,
    ) {
        let shape = command
            .evidence_request_ids
            .iter()
            .rev()
            .find_map(|id| shapes.get(id.as_str()))
            .cloned();
        let seen = u32::try_from(command.evidence_request_ids.len()).unwrap_or(u32::MAX);
        // Ids are only good for this session, so one is enough: the newest call, and one that
        // the app held only when the site answered none.
        let evidence = std::mem::take(&mut command.evidence_request_ids);
        let answered = |id: &&String| calls.get(id.as_str()).is_none_or(|call| !call.held);
        let real = evidence.iter().rev().find(answered);
        let only_held = real.is_none();
        let newest = real.or(evidence.last()).cloned();
        let mut last_status = newest
            .as_deref()
            .and_then(|id| calls.get(id)?.status)
            .filter(|status| *status != 0);
        command.evidence_request_ids = newest.into_iter().collect();

        let known = self.endpoints.iter().position(|endpoint| {
            endpoint.command.method == command.method && endpoint.command.path == command.path
        });
        let endpoint = match known {
            Some(index) => {
                let endpoint = &mut self.endpoints[index];
                if only_held && endpoint.last_status != 0 {
                    last_status = None;
                    let known = &endpoint.command.evidence_request_ids;
                    // One of an earlier session has none left.
                    if !known.is_empty() {
                        command.evidence_request_ids.clone_from(known);
                    }
                }
                endpoint.merge(command);
                endpoint.calls = endpoint.calls.saturating_add(seen);
                endpoint
            }
            None => {
                // The compiler names commands apart within one compile only.
                while self
                    .endpoints
                    .iter()
                    .any(|endpoint| endpoint.command.name == command.name)
                {
                    command.name.push_str("-x");
                }
                self.endpoints.push(ShelfEndpoint {
                    report_only: false,
                    tag: tag_of(&command.path),
                    calls: seen,
                    last_status: 0,
                    last_seen: now,
                    shape: None,
                    command,
                });
                self.endpoints.last_mut().expect("just pushed")
            }
        };
        if shape.is_some() {
            endpoint.shape = shape;
        }
        endpoint.last_seen = now;
        endpoint.last_status = last_status.unwrap_or(endpoint.last_status);
        endpoint.describe();
        // Only the compiler can put a v-number into a slot. Keep its decision
        // before the shelf discards all but the newest evidence id.
        let command = &endpoint.command;
        if command.path.contains('{') {
            for id in evidence {
                let Some(call) = calls.get(id.as_str()).filter(|c| c.url.contains("/v")) else {
                    continue;
                };
                let Ok(url) = Url::parse(&call.url) else {
                    continue;
                };
                for (i, (slot, part)) in command
                    .path
                    .split('/')
                    .zip(url.path().split('/'))
                    .enumerate()
                {
                    if !slot.starts_with('{')
                        || command.name.len() + part.len() > 256
                        || !part
                            .strip_prefix('v')
                            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                    {
                        continue;
                    }
                    let proof = (command.name.clone(), i, part.to_owned());
                    if !self.numbered_members.contains(&proof) {
                        if self.numbered_members.len() == MAX_ENDPOINTS {
                            self.numbered_members.remove(0);
                        }
                        self.numbered_members.push(proof);
                    }
                }
            }
        }
    }

    /// Folds value siblings of one shape into one endpoint ([`fold_values`]): their
    /// paths take a slot and [`Self::tidy`] joins them, saved requests following.
    fn fold(&mut self) {
        let groups: Vec<&str> = self
            .endpoints
            .iter()
            .map(|e| e.command.method.as_str())
            .collect();
        let rows: Vec<(&str, &str, Option<&str>)> = self
            .endpoints
            .iter()
            .zip(&groups)
            .map(|(e, group)| (*group, e.command.path.as_str(), e.shape.as_deref()))
            .collect();
        let folds = fold_values(&rows);
        if folds.iter().all(Option::is_none) {
            return;
        }
        for (endpoint, fold) in self.endpoints.iter_mut().zip(folds) {
            if let Some(path) = fold {
                // `tidy` templates `{}` and renames the command.
                endpoint.command.path = path;
            }
        }
        self.tidy();
    }

    /// Folds the endpoints whose path `fold` gives another one for, with `:id` for each item:
    /// the site itself says where its paths have one.
    pub fn fold_by(&mut self, fold: impl Fn(&str, &str) -> Option<String>) {
        let mut folded = false;
        for endpoint in &mut self.endpoints {
            let command = &mut endpoint.command;
            if let Some(path) = fold(&command.method, &command.path) {
                // `tidy` templates `{}` and renames the command.
                command.path = path.replace(":id", "{}");
                folded = true;
            }
        }
        if folded {
            self.tidy();
        }
    }

    /// A site as this compiler would have made it: a record an older one wrote can
    /// hold a static file, or an id as a literal path (`/posts/<uuid>.json`). Such a
    /// route joins the one it belongs to, and a saved request follows it. The older one
    /// also read the parts of a multipart form as fields, whose names hold line breaks.
    /// The effect of a command stays what the record says: the record does not say what the
    /// calls were it was judged on, and a write that loads as a read runs unasked.
    pub fn tidy(&mut self) {
        let mut moved: Vec<(String, String, String)> = Vec::new();
        for mut endpoint in std::mem::take(&mut self.endpoints) {
            let original = endpoint.command.name.clone();
            let command = &mut endpoint.command;
            // A record has only the names of its query. The compiler took a file address
            // for the values it saw there, so one with a query is kept.
            let query = if command.query.is_empty() {
                ""
            } else {
                "?value"
            };
            if command.kind.is_call() && fetched_asset(&command.method, &command.path, query) {
                continue;
            }
            let form = command.body.as_mut().and_then(|body| body.form.as_mut());
            if let Some(form) = form {
                form.retain(|name, _| !name.contains('\n'));
                if form.is_empty() {
                    command.body = command.body.take().filter(|body| body.json.is_some());
                }
            }
            let path = template_of(&command.path);
            if path != command.path {
                command.name = slugify(&command.method, &path);
                command.params = path_params(&path);
                command.path = path;
                endpoint.tag = tag_of(&endpoint.command.path);
            }
            let (method, path) = (&endpoint.command.method, &endpoint.command.path);
            moved.push((original, method.clone(), path.clone()));
            match self
                .endpoints
                .iter_mut()
                .find(|e| (&e.command.method, &e.command.path) == (method, path))
            {
                Some(known) => {
                    known.calls = known.calls.saturating_add(endpoint.calls);
                    if endpoint.last_seen >= known.last_seen {
                        known.last_seen = endpoint.last_seen;
                        known.last_status = endpoint.last_status;
                    }
                    known.merge(endpoint.command);
                    known.describe();
                }
                None => {
                    while self
                        .endpoints
                        .iter()
                        .any(|e| e.command.name == endpoint.command.name)
                    {
                        endpoint.command.name.push_str("-x");
                    }
                    self.endpoints.push(endpoint);
                }
            }
        }
        for name in self
            .saved
            .iter_mut()
            .filter_map(|saved| saved.endpoint.as_mut())
        {
            if let Some((_, method, path)) = moved.iter().find(|(old, ..)| old == name)
                && let Some(known) = self
                    .endpoints
                    .iter()
                    .find(|e| (&e.command.method, &e.command.path) == (method, path))
            {
                name.clone_from(&known.command.name);
            }
        }
        // A saved request of a dropped record keeps its request, not the dead name.
        let endpoints = &self.endpoints;
        for saved in &mut self.saved {
            if saved
                .endpoint
                .as_ref()
                .is_some_and(|name| endpoints.iter().all(|e| e.command.name != *name))
            {
                saved.endpoint = None;
            }
        }
    }

    fn count_dropped(&mut self, more: usize) {
        let more = u32::try_from(more).unwrap_or(u32::MAX);
        self.dropped = self.dropped.saturating_add(more);
    }

    fn trim(&mut self, max: usize) {
        while self.endpoints.len() > max {
            let oldest = self
                .endpoints
                .iter()
                .enumerate()
                .min_by_key(|(_, endpoint)| endpoint.last_seen)
                .map_or(0, |(index, _)| index);
            let dropped = self.endpoints.remove(oldest);
            self.count_dropped(1);
            self.numbered_members
                .retain(|(name, ..)| *name != dropped.command.name);
        }
    }
}

/// What an [`Shelf::ingest`] did, for whoever keeps the shelf on disk.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ShelfChange {
    /// Base URLs of the sites that gained or updated an endpoint.
    pub changed: Vec<String>,
    /// Base URLs of the sites dropped to stay within the cap of the shelf.
    pub removed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shelf {
    sites: Vec<ShelfSite>,
    /// The most sites it keeps, and the most endpoints of one site.
    max_sites: usize,
    max_endpoints: usize,
}

/// The shelf the app keeps: [`MAX_SITES`] sites of [`MAX_ENDPOINTS`] endpoints.
impl Default for Shelf {
    fn default() -> Self {
        Self {
            sites: Vec::new(),
            max_sites: MAX_SITES,
            max_endpoints: MAX_ENDPOINTS,
        }
    }
}

impl Shelf {
    /// A shelf that keeps every site and every endpoint it takes in. It is for one capture
    /// file, which is as long as it is: the app's own shelf grows with every session.
    pub fn uncapped() -> Self {
        Self {
            sites: Vec::new(),
            max_sites: usize::MAX,
            max_endpoints: usize::MAX,
        }
    }

    /// A shelf read back from disk, each site [tidied](ShelfSite::tidy). A request id
    /// belongs to the session that captured it, so the ids of an earlier session are
    /// dropped. An older Rever knew fewer words of a write, so what it calls a read is judged
    /// again.
    pub fn from_saved(mut sites: Vec<ShelfSite>) -> Self {
        for site in &mut sites {
            site.tidy();
        }
        sites.retain(|site| !site.endpoints.is_empty() || !site.saved.is_empty());
        for endpoint in sites.iter_mut().flat_map(|site| &mut site.endpoints) {
            endpoint.command.evidence_request_ids.clear();
            if saved_effect(&endpoint.command) == CliEffect::Write {
                endpoint.command.effect = CliEffect::Write;
            }
        }
        Self {
            sites,
            ..Self::default()
        }
    }

    pub fn sites(&self) -> &[ShelfSite] {
        &self.sites
    }

    pub fn site(&self, base_url: &str) -> Option<&ShelfSite> {
        self.sites.iter().find(|site| site.base_url == base_url)
    }

    pub fn endpoint_count(&self) -> usize {
        self.sites.iter().map(|site| site.endpoints.len()).sum()
    }

    /// The sites in list order: the ones serving the page at `page_url` first, then by
    /// title.
    pub fn ordered(&self, page_url: &str) -> Vec<&ShelfSite> {
        let page = Url::parse(page_url).ok();
        let page_host = page.as_ref().and_then(Url::host_str).unwrap_or_default();
        let mut sites: Vec<&ShelfSite> = self.sites.iter().collect();
        sites.sort_by_key(|site| (!site.serves(page_host), site.title.as_str()));
        sites
    }

    /// Keeps `request`, with its header and body values, in the site of its URL's
    /// origin, making the site when the shelf has none yet. `endpoint` is the command
    /// name it was edited from. Answers the site's base URL and the new request's id.
    /// `Err` when the URL is not an http or https address.
    pub fn save_request(
        &mut self,
        request: ShelfRequest,
        endpoint: Option<&str>,
        now: u64,
    ) -> Result<(String, String), String> {
        const NOT_HTTP: &str = "the URL is not an http or https address";
        let url = Url::parse(&request.url).map_err(|_| NOT_HTTP)?;
        let origin = http_origin(&request.url).ok_or(NOT_HTTP)?;
        let index = match self.sites.iter().position(|site| site.base_url == origin) {
            Some(index) => index,
            None => {
                self.sites.push(ShelfSite::new(&origin, now));
                self.sites.len() - 1
            }
        };
        let site = &mut self.sites[index];
        let mut serial = site.saved.len();
        let id = loop {
            let id = format!("{now:x}-{serial}");
            if site.saved.iter().all(|saved| saved.id != id) {
                break id;
            }
            serial += 1;
        };
        site.saved.push(SavedRequest {
            id: id.clone(),
            // The path without its query: a query value can be a secret, and the name
            // is shown in the list.
            name: format!("{} {}", request.method, url.path()),
            endpoint: endpoint
                .filter(|name| site.endpoints.iter().any(|e| e.command.name == *name))
                .map(str::to_owned),
            request,
            created_at: now,
            updated_at: now,
        });
        site.updated_at = now;
        Ok((origin, id))
    }

    /// [`ShelfSite::fold_by`] for each site that has something to fold, by its base URL too. Answers
    /// the base URLs of these.
    pub fn fold_by(&mut self, fold: impl Fn(&str, &str, &str) -> Option<String>) -> Vec<String> {
        let mut changed = Vec::new();
        for site in &mut self.sites {
            let base_url = site.base_url.clone();
            let folds = |method: &str, path: &str| fold(&base_url, method, path);
            let any = |e: &ShelfEndpoint| folds(&e.command.method, &e.command.path).is_some();
            if site.endpoints.iter().any(any) {
                site.fold_by(folds);
                changed.push(base_url.clone());
            }
        }
        changed
    }

    /// Take out the endpoints that are `gone`, by their site and themselves. Answers the base URLs
    /// of the sites that changed.
    pub fn forget(&mut self, gone: impl Fn(&str, &ShelfEndpoint) -> bool) -> Vec<String> {
        let mut changed = Vec::new();
        for site in &mut self.sites {
            let before = site.endpoints.len();
            let base_url = site.base_url.clone();
            site.endpoints.retain(|endpoint| !gone(&base_url, endpoint));
            if site.endpoints.len() < before {
                changed.push(base_url);
            }
        }
        let empty = |site: &ShelfSite| site.saved.is_empty() && site.endpoints.is_empty();
        self.sites
            .retain(|site| !changed.contains(&site.base_url) || !empty(site));
        changed
    }

    /// Drops one saved request. A site left with no endpoint and no saved request goes
    /// with it. False when there was no such request.
    pub fn remove_saved(&mut self, base_url: &str, id: &str) -> bool {
        let Some(index) = self.sites.iter().position(|site| site.base_url == base_url) else {
            return false;
        };
        let site = &mut self.sites[index];
        let before = site.saved.len();
        site.saved.retain(|saved| saved.id != id);
        let removed = site.saved.len() != before;
        if site.saved.is_empty() && site.endpoints.is_empty() {
            self.sites.remove(index);
        }
        removed
    }

    /// Takes in what the capture knows of the messages of the socket or the stream
    /// `method` `url`, which was [ingested](Self::ingest) before, and its status once it
    /// has one.
    /// Answers the base URL of its site when that is worth a write.
    pub fn note_messages(
        &mut self,
        method: &str,
        url: &str,
        status: Option<u16>,
        messages: Messages,
    ) -> Option<&str> {
        let url = Url::parse(&http_address(url)).ok()?;
        let origin = url.origin().ascii_serialization();
        let site = self.sites.iter_mut().find(|site| site.base_url == origin)?;
        let method = if method.is_empty() { "GET" } else { method };
        // `/rooms/lobby` and `/rooms/{id0}.json` have rows of their own beside `/rooms/{id0}`.
        let (_, endpoint) = site
            .endpoints
            .iter_mut()
            .filter(|endpoint| {
                let command = &endpoint.command;
                command.kind.is_open_ended() && command.method.eq_ignore_ascii_case(method)
            })
            .filter_map(|endpoint| {
                Some((spelled_out(&endpoint.command.path, url.path())?, endpoint))
            })
            .max_by_key(|(bytes, _)| *bytes)?;
        let answered = status.is_some_and(|status| status != endpoint.last_status);
        if answered {
            endpoint.last_status = status.unwrap_or_default();
            endpoint.describe();
        }
        (endpoint.note_messages(messages) || answered).then_some(&site.base_url)
    }

    /// Takes in captured calls the shelf has not seen. The caller passes each call once,
    /// and API calls only: every http(s) origin among them gets a site.
    pub fn ingest(&mut self, calls: &[CapturedCall], now: u64) -> ShelfChange {
        let by_id: HashMap<&str, &CapturedCall> = calls
            .iter()
            .map(|call| (call.request_id.as_str(), call))
            .collect();
        let mut origins: Vec<String> = Vec::new();
        for origin in calls.iter().filter_map(|call| http_origin(&call.url)) {
            if !origins.contains(&origin) {
                origins.push(origin);
            }
        }

        let mut change = ShelfChange::default();
        for origin in origins {
            // The compiler keeps the calls of `base_url`'s origin and skips the rest.
            let options = CompileOptions {
                base_url: Some(origin.clone()),
                ..CompileOptions::default()
            };
            // The compiler gives each call's shape, so no answer is parsed twice.
            let Ok((data, shapes, left_out)) = compile_shaped(calls, &options, self.max_endpoints)
            else {
                continue;
            };
            if data.commands.is_empty() {
                continue;
            }
            let index = match self.sites.iter().position(|site| site.base_url == origin) {
                Some(index) => index,
                None => {
                    self.sites.push(ShelfSite::new(&origin, now));
                    self.sites.len() - 1
                }
            };
            let site = &mut self.sites[index];
            for command in data.commands {
                site.absorb(command, &by_id, &shapes, now);
            }
            site.fold();
            site.count_dropped(left_out.len());
            site.trim(self.max_endpoints);
            site.updated_at = now;
            change.changed.push(origin);
        }

        while self.sites.len() > self.max_sites {
            // A site with saved requests holds the user's work: it is never dropped.
            let oldest = self
                .sites
                .iter()
                .enumerate()
                .filter(|(_, site)| site.saved.is_empty())
                .min_by_key(|(_, site)| site.updated_at)
                .map(|(index, _)| index);
            let Some(oldest) = oldest else {
                break;
            };
            let site = self.sites.remove(oldest);
            change.changed.retain(|base_url| *base_url != site.base_url);
            change.removed.push(site.base_url);
        }
        change
    }
}

#[cfg(test)]
mod tests {
    use std::slice::from_ref;

    use super::*;
    use crate::cli_spec::CliParamKind;

    fn call(id: &str, method: &str, url: &str) -> CapturedCall {
        CapturedCall {
            request_id: id.to_owned(),
            method: method.to_owned(),
            url: url.to_owned(),
            resource_type: Some("XHR".to_owned()),
            status: Some(200),
            ..CapturedCall::default()
        }
    }

    /// The 204 of a call that the app held is no answer of the site.
    #[test]
    fn a_held_call_gives_status_and_example_only_when_the_site_answered_none() {
        let held = |id: &str, url: &str| CapturedCall {
            status: Some(204),
            held: true,
            ..call(id, "GET", url)
        };
        let (listed, deleted) = (
            "https://a.test/ajax.php?do=list",
            "https://a.test/ajax.php?do=delete",
        );
        let shown = |batches: &[&[CapturedCall]]| {
            let mut shelf = Shelf::default();
            for batch in batches {
                shelf.ingest(batch, 1);
            }
            let endpoint = &shelf.sites[0].endpoints[0];
            let example = endpoint.example_request_id().unwrap().to_owned();
            (endpoint.last_status, example, endpoint.calls)
        };
        let real = call("real", "GET", listed);
        let late = held("late", deleted);
        let of_the_site = (200, "real".to_owned(), 2);
        assert_eq!(shown(&[&[real.clone(), late.clone()]]), of_the_site);
        let (real, late) = (from_ref(&real), from_ref(&late));
        assert_eq!(shown(&[real, late]), of_the_site);
        assert_eq!(shown(&[late, real]), of_the_site);
        assert_eq!(shown(&[late]), (204, "late".to_owned(), 1));
        // The real call of an earlier session has left its status only.
        let mut shelf = Shelf::default();
        shelf.ingest(real, 1);
        let mut shelf = Shelf::from_saved(shelf.sites().to_vec());
        shelf.ingest(late, 2);
        let endpoint = &shelf.sites()[0].endpoints[0];
        assert_eq!(endpoint.last_status, 200);
        assert_eq!(endpoint.example_request_id(), Some("late"));
    }

    fn paths(site: &ShelfSite) -> Vec<String> {
        site.endpoints
            .iter()
            .map(|endpoint| format!("{} {}", endpoint.command.method, endpoint.command.path))
            .collect()
    }

    fn answered(id: &str, url: &str) -> CapturedCall {
        CapturedCall {
            mime_type: Some("application/json".to_owned()),
            response_body: Some(r#"{"tool":"a","result":{"ok":true}}"#.to_owned()),
            ..call(id, "GET", url)
        }
    }

    #[test]
    fn value_siblings_fold_across_ingests_and_a_saved_request_follows() {
        let mut shelf = Shelf::default();
        shelf.ingest(&[answered("1", "https://t.test/v1/tools/tool01/run")], 1);
        shelf.ingest(&[answered("2", "https://t.test/v1/tools/tool02/run")], 2);
        let site = shelf.site("https://t.test").unwrap();
        assert_eq!(paths(site).len(), 2);
        let first = site.endpoints[0].command.name.clone();
        shelf.sites[0].saved.push(SavedRequest {
            id: "s".to_owned(),
            name: "mine".to_owned(),
            endpoint: Some(first),
            request: ShelfRequest::default(),
            created_at: 1,
            updated_at: 1,
        });
        shelf.ingest(&[answered("3", "https://t.test/v1/tools/tool15/run")], 3);
        let site = shelf.site("https://t.test").unwrap();
        assert_eq!(paths(site), ["GET /v1/tools/{id0}/run"]);
        assert_eq!(site.endpoints[0].calls, 3);
        assert_eq!(
            site.saved[0].endpoint.as_deref(),
            Some(site.endpoints[0].command.name.as_str())
        );
        // A later value joins the slot.
        shelf.ingest(&[answered("4", "https://t.test/v1/tools/tool20/run")], 4);
        assert_eq!(
            paths(shelf.site("https://t.test").unwrap()),
            ["GET /v1/tools/{id0}/run"]
        );
    }

    #[test]
    fn what_a_scan_put_there_for_nothing_leaves_and_empty_sites_with_it() {
        let mut shelf = Shelf::default();
        shelf.ingest(&[answered("1", "https://t.test/v1/tools")], 1);
        shelf.ingest(&[answered("2", "https://t.test/static/a.json")], 2);
        shelf.ingest(&[answered("3", "https://u.test/static/a.json")], 3);
        let gone = |_: &str, one: &ShelfEndpoint| one.command.path.starts_with("/static/");
        let mut changed = shelf.forget(gone);
        changed.sort();
        assert_eq!(changed, ["https://t.test", "https://u.test"]);
        assert_eq!(
            paths(shelf.site("https://t.test").unwrap()),
            ["GET /v1/tools"]
        );
        assert!(shelf.site("https://u.test").is_none());
        assert!(shelf.forget(gone).is_empty());
    }

    #[test]
    fn a_body_over_the_cap_gives_the_shelf_no_shape_and_no_fold() {
        let big = format!(
            r#"{{"tool":"a","pad":"{}"}}"#,
            "x".repeat(crate::cli_spec::SHAPE_BODY_CAP)
        );
        let mut shelf = Shelf::default();
        let calls: Vec<CapturedCall> = ["tool01", "tool02", "tool15"]
            .iter()
            .map(|name| CapturedCall {
                response_body: Some(big.clone()),
                ..answered(name, &format!("https://t.test/v1/tools/{name}/run"))
            })
            .collect();
        shelf.ingest(&calls, 1);
        let site = shelf.site("https://t.test").unwrap();
        assert_eq!(paths(site).len(), 3);
        assert!(site.endpoints.iter().all(|e| e.shape.is_none()));
    }

    #[test]
    fn the_shelf_keeps_a_hash_of_the_shape_and_no_answer_key() {
        let mut shelf = Shelf::default();
        let mut answer = answered("1", "https://t.test/v1/items/item01");
        answer.response_body = Some(r#"{"zebra_field":"a","quokka_flag":true}"#.to_owned());
        let plain = CapturedCall {
            response_body: Some(r#"{"success":true}"#.to_owned()),
            ..answered("2", "https://t.test/v1/ping")
        };
        shelf.ingest(&[answer, plain], 1);
        let site = shelf.site("https://t.test").unwrap();
        // Response pointers name an answer's top-level fields already; nothing else may.
        let mut value = serde_json::to_value(site).unwrap();
        for endpoint in value["endpoints"].as_array_mut().unwrap() {
            endpoint["command"]["responsePointers"].take();
        }
        let json = value.to_string();
        assert!(!json.contains("zebra_field") && !json.contains("quokka_flag"));
        let shapes: Vec<Option<&str>> = site.endpoints.iter().map(|e| e.shape.as_deref()).collect();
        assert_eq!(shapes.len(), 2);
        let hash = shapes.iter().flatten().next().expect("one shape");
        assert!(hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
        // A shape too plain to count is stored as none.
        assert_eq!(shapes.iter().filter(|shape| shape.is_none()).count(), 1);
    }

    #[test]
    fn every_origin_becomes_a_site_with_its_templated_endpoints() {
        let mut shelf = Shelf::default();
        let change = shelf.ingest(
            &[
                call("1", "GET", "https://api.example.com/users/41"),
                call("2", "GET", "https://api.example.com/users/42"),
                call("3", "POST", "https://api.example.com/users"),
                call("4", "GET", "http://localhost:8099/health"),
            ],
            1_000,
        );
        assert_eq!(
            change.changed,
            ["https://api.example.com", "http://localhost:8099"]
        );
        let site = shelf.site("https://api.example.com").unwrap();
        assert_eq!(
            (site.title.as_str(), paths(site)),
            (
                "api.example.com",
                vec!["GET /users/{id0}".to_owned(), "POST /users".to_owned()]
            )
        );
        assert_eq!(
            shelf.site("http://localhost:8099").unwrap().title,
            "localhost:8099"
        );
    }

    #[test]
    fn repeated_calls_count_up_and_keep_the_newest_call_as_the_example() {
        let mut shelf = Shelf::default();
        shelf.ingest(
            &[
                call("1", "GET", "https://a.test/users/1"),
                call("2", "GET", "https://a.test/users/2"),
            ],
            1_000,
        );
        let mut failed = call("3", "GET", "https://a.test/users/3");
        failed.status = Some(404);
        shelf.ingest(&[failed], 2_000);
        let endpoint = &shelf.sites()[0].endpoints[0];
        assert_eq!(
            (
                endpoint.calls,
                endpoint.last_status,
                endpoint.last_seen,
                endpoint.example_request_id(),
            ),
            (3, 404, 2_000, Some("3"))
        );
        assert_eq!(
            endpoint.command.desc,
            "Observed GET 3 time(s), last status 404."
        );
    }

    #[test]
    fn later_calls_add_fields_and_a_known_field_keeps_its_kind() {
        let mut shelf = Shelf::default();
        shelf.ingest(&[call("1", "GET", "https://a.test/items?page=2")], 1_000);
        let mut post = call("2", "GET", "https://a.test/items?page=next&size=10");
        post.response_body = Some(r#"{"items":[],"total":3}"#.to_owned());
        shelf.ingest(&[post], 2_000);
        let command = &shelf.sites()[0].endpoints[0].command;
        let kinds: Vec<(&str, CliParamKind)> = command
            .query
            .iter()
            .map(|(name, param)| (name.as_str(), param.kind))
            .collect();
        assert_eq!(
            kinds,
            [("page", CliParamKind::Int), ("size", CliParamKind::Int)]
        );
        assert_eq!(command.response_pointers, ["/items", "/total"]);
    }

    #[test]
    fn another_value_of_the_xhr_header_on_a_later_capture_makes_it_a_flag() {
        let mut shelf = Shelf::default();
        let with = |id: &str, value: &str| CapturedCall {
            request_headers: Some(
                [("X-Requested-With".to_owned(), value.to_owned())]
                    .into_iter()
                    .collect(),
            ),
            ..call(id, "GET", "https://a.test/items")
        };
        shelf.ingest(&[with("1", "XMLHttpRequest")], 1_000);
        let command = |shelf: &Shelf| shelf.sites()[0].endpoints[0].command.clone();
        assert_eq!(command(&shelf).fixed_headers.len(), 1);
        shelf.ingest(&[with("2", "XMLHttpRequest")], 2_000);
        assert_eq!(command(&shelf).fixed_headers.len(), 1);
        shelf.ingest(&[with("3", "other")], 3_000);
        assert!(command(&shelf).fixed_headers.is_empty());
        assert!(command(&shelf).headers.contains_key("x-requested-with"));
    }

    #[test]
    fn json_body_fields_merge_across_calls() {
        let mut shelf = Shelf::default();
        let mut first = call("1", "POST", "https://a.test/todos");
        first.request_post_data = Some(r#"{"title":"a"}"#.to_owned());
        let mut second = call("2", "POST", "https://a.test/todos");
        second.request_post_data = Some(r#"{"title":"b","done":true}"#.to_owned());
        shelf.ingest(&[first], 1_000);
        shelf.ingest(&[second], 2_000);
        let body = shelf.sites()[0].endpoints[0].command.body.clone().unwrap();
        let fields: Vec<String> = body.json.unwrap().keys().cloned().collect();
        assert_eq!(fields, ["title", "done"]);
    }

    #[test]
    fn values_never_reach_the_structure() {
        let mut shelf = Shelf::default();
        let mut login = call("1", "POST", "https://a.test/login?next=%2Fhome");
        login.request_headers = Some(
            [
                ("Cookie", "sid=SECRET-COOKIE"),
                ("Authorization", "Bearer SECRET-TOKEN"),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect(),
        );
        login.request_post_data = Some(r#"{"user":"SECRET-USER","note":"SECRET-NOTE"}"#.to_owned());
        login.response_body = Some(r#"{"session":"SECRET-SESSION"}"#.to_owned());
        shelf.ingest(&[login], 1_000);
        let json = serde_json::to_string(&shelf.sites()[0]).unwrap();
        assert!(!json.contains("SECRET"), "{json}");
        assert!(!json.contains("home"), "{json}");
    }

    #[test]
    fn static_files_and_non_http_urls_make_no_site() {
        let mut shelf = Shelf::default();
        let change = shelf.ingest(
            &[
                call("1", "GET", "https://cdn.test/app.js"),
                call("2", "GET", "data:text/plain,hi"),
                call("3", "GET", "not a url"),
            ],
            1_000,
        );
        assert_eq!((change, shelf.sites().len()), (ShelfChange::default(), 0));
    }

    #[test]
    fn a_file_address_that_does_work_is_an_endpoint_and_stays_one() {
        let mut shelf = Shelf::default();
        shelf.ingest(
            &[
                call(
                    "1",
                    "GET",
                    "https://a.test/thumb.jpg?url=https://b.test/a.jpg",
                ),
                call("2", "DELETE", "https://a.test/files/7.png"),
                call("3", "GET", "https://a.test/logo.png?v=3"),
                call("4", "GET", "https://a.test/pic.png?v=https://b.test/a.png"),
            ],
            1_000,
        );
        let mut found = paths(&shelf.sites()[0]);
        found.sort();
        let kept = ["DELETE /files/{id0}.png", "GET /pic.png", "GET /thumb.jpg"];
        assert_eq!(found, kept);
        let mut reloaded = paths(&Shelf::from_saved(shelf.sites().to_vec()).sites()[0]);
        reloaded.sort();
        assert_eq!(reloaded, found);
    }

    #[test]
    fn json_endpoints_are_kept() {
        let mut shelf = Shelf::default();
        shelf.ingest(&[call("1", "GET", "https://a.test/data/list.json")], 1_000);
        assert_eq!(paths(&shelf.sites()[0]), ["GET /data/list.json"]);
    }

    #[test]
    fn tag_is_the_first_resource_segment() {
        let tags = [
            "/api/v2/users/{id0}",
            "/rest/orders",
            "/{id0}/photos",
            "/graphql",
            "/",
            "/V10/Cart",
        ]
        .map(tag_of);
        assert_eq!(tags, ["users", "orders", "photos", "root", "root", "Cart"]);
    }

    #[test]
    fn skeleton_of_a_json_endpoint_has_every_field_at_its_empty_value() {
        let mut shelf = Shelf::default();
        let mut post = call("1", "POST", "https://a.test/todos/7?draft=true&tag=a+b");
        post.request_post_data = Some(r#"{"title":"milk","done":true,"count":3}"#.to_owned());
        shelf.ingest(&[post], 1_000);
        let skeleton = shelf.sites()[0].endpoints[0].skeleton("https://a.test");
        let headers: Vec<(&str, &str)> = skeleton
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        assert_eq!(
            (
                skeleton.method.as_str(),
                skeleton.url.as_str(),
                headers,
                skeleton.body.as_deref(),
            ),
            (
                "POST",
                "https://a.test/todos/{id0}?draft=&tag=",
                vec![("Content-Type", "application/json")],
                Some(r#"{"title":"","done":false,"count":0}"#),
            )
        );
        let mut endpoint = shelf.sites()[0].endpoints[0].clone();
        let mut saved = serde_json::to_value(&endpoint.command).expect("serializes");
        saved["bodyTypes"] = serde_json::json!({ "application/vnd.api+json": ["object"] });
        endpoint.command = serde_json::from_value(saved).expect("reads");
        assert_eq!(
            endpoint.skeleton("https://a.test").headers["Content-Type"],
            "application/vnd.api+json"
        );
    }

    #[test]
    fn a_later_capture_adds_the_media_types_and_the_upload_fields_it_saw() {
        let mut shelf = Shelf::default();
        let mut send = |now: u64, content_type: &str, body: &str| {
            let mut post = call(&now.to_string(), "POST", "https://a.test/items");
            let header = ("Content-Type".to_owned(), content_type.to_owned());
            post.request_headers = Some([header].into_iter().collect());
            post.request_post_data = Some(body.to_owned());
            shelf.ingest(&[post], now);
            let command = &shelf.sites()[0].endpoints[0].command;
            let saved = serde_json::to_value(command).expect("serializes");
            ["bodyTypes", "uploadFields"].map(|key| saved[key].clone())
        };
        let nothing = Value::Null;
        let fields = r#"{"a":1}"#;
        assert_eq!(
            send(1_000, "application/json", fields),
            [nothing.clone(), nothing.clone()]
        );
        let both = serde_json::json!({ "application/json": ["object"], "text/plain": ["object"] });
        assert_eq!(
            send(2_000, "text/plain", fields),
            [both.clone(), nothing.clone()]
        );
        let part = |head: &str| {
            format!("--x\r\nContent-Disposition: form-data; {head}\r\n\r\n1\r\n--x--\r\n")
        };
        let form = "multipart/form-data; boundary=x";
        assert_eq!(
            send(3_000, form, &part("name=\"photo\"")),
            [both.clone(), serde_json::json!({ "photo": false })]
        );
        assert_eq!(
            send(4_000, form, &part("name=\"photo\"; filename=\"a.png\"")),
            [both, serde_json::json!({ "photo": true })]
        );
    }

    #[test]
    fn skeleton_of_a_form_endpoint_lists_its_fields_and_a_get_has_no_body() {
        let mut shelf = Shelf::default();
        let mut login = call("1", "POST", "https://a.test/session");
        login.request_headers = Some(
            [(
                "Content-Type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            )]
            .into_iter()
            .collect(),
        );
        login.request_post_data = Some("user=kim&remember=true".to_owned());
        shelf.ingest(&[login, call("2", "GET", "https://a.test/items")], 1_000);
        let site = &shelf.sites()[0];
        let form = site.endpoints[0].skeleton(&site.base_url);
        assert_eq!(
            (
                form.headers.get("Content-Type").map(String::as_str),
                form.body.as_deref()
            ),
            (
                Some("application/x-www-form-urlencoded"),
                Some("user=&remember=")
            )
        );
        let get = site.endpoints[1].skeleton(&site.base_url);
        assert_eq!(
            (get.url.as_str(), get.headers.len(), get.body),
            ("https://a.test/items", 0, None)
        );
    }

    #[test]
    fn endpoints_are_grouped_by_tag_and_filtered_by_every_query_word() {
        let mut shelf = Shelf::default();
        shelf.ingest(
            &[
                call("1", "GET", "https://a.test/api/users/7"),
                call("2", "GET", "https://a.test/api/orders"),
                call("3", "POST", "https://a.test/api/users"),
                call("4", "GET", "https://a.test/api/users/7/orders"),
            ],
            1_000,
        );
        let site = &shelf.sites()[0];
        let shape = |query: &str| -> Vec<(String, Vec<String>)> {
            site.grouped(query)
                .into_iter()
                .map(|(tag, group)| {
                    let rows = group
                        .iter()
                        .map(|e| format!("{} {}", e.command.method, e.command.path))
                        .collect();
                    (tag.to_owned(), rows)
                })
                .collect()
        };
        assert_eq!(
            shape(""),
            [
                (
                    "users".to_owned(),
                    vec![
                        "GET /api/users/{id0}".to_owned(),
                        "POST /api/users".to_owned(),
                        "GET /api/users/{id0}/orders".to_owned(),
                    ]
                ),
                ("orders".to_owned(), vec!["GET /api/orders".to_owned()]),
            ]
        );
        assert_eq!(
            shape("GET orders"),
            [
                ("orders".to_owned(), vec!["GET /api/orders".to_owned()]),
                (
                    "users".to_owned(),
                    vec!["GET /api/users/{id0}/orders".to_owned()]
                ),
            ]
        );
        assert!(shape("delete").is_empty());
    }

    fn request(method: &str, url: &str) -> ShelfRequest {
        ShelfRequest {
            url: url.to_owned(),
            method: method.to_owned(),
            headers: [("Cookie".to_owned(), "sid=abc".to_owned())]
                .into_iter()
                .collect(),
            body: None,
            body_base64: false,
        }
    }

    #[test]
    fn saved_request_keeps_its_values_and_is_named_without_its_query() {
        let mut shelf = Shelf::default();
        shelf.ingest(&[call("1", "GET", "https://a.test/users/7")], 1_000);
        let (base_url, id) = shelf
            .save_request(
                request("GET", "https://a.test/users/42?token=SECRET"),
                Some("get-users-id0"),
                2_000,
            )
            .unwrap();
        let site = shelf.site(&base_url).unwrap();
        let saved = &site.saved[0];
        assert_eq!(
            (
                base_url.as_str(),
                saved.id.as_str(),
                saved.name.as_str(),
                saved.endpoint.as_deref(),
                saved.request.headers.get("Cookie").map(String::as_str),
                saved.created_at,
                site.updated_at,
            ),
            (
                "https://a.test",
                id.as_str(),
                "GET /users/42",
                Some("get-users-id0"),
                Some("sid=abc"),
                2_000,
                2_000,
            )
        );
    }

    #[test]
    fn saving_twice_gives_two_requests_with_different_ids() {
        let mut shelf = Shelf::default();
        let first = shelf.save_request(request("GET", "https://a.test/x"), None, 2_000);
        let second = shelf.save_request(request("GET", "https://a.test/x"), None, 2_000);
        assert_ne!(first.unwrap().1, second.unwrap().1);
        assert_eq!(shelf.sites()[0].saved.len(), 2);
    }

    #[test]
    fn saving_for_an_unknown_origin_makes_its_site_and_drops_an_unknown_endpoint_name() {
        let mut shelf = Shelf::default();
        shelf
            .save_request(
                request("POST", "http://localhost:8099/login"),
                Some("gone"),
                2_000,
            )
            .unwrap();
        let site = &shelf.sites()[0];
        assert_eq!(
            (
                site.title.as_str(),
                site.endpoints.len(),
                &site.saved[0].endpoint
            ),
            ("localhost:8099", 0, &None)
        );
    }

    #[test]
    fn request_without_an_http_url_is_not_saved() {
        let mut shelf = Shelf::default();
        assert!(
            shelf
                .save_request(request("GET", "/users"), None, 2_000)
                .is_err()
        );
        assert!(
            shelf
                .save_request(request("GET", "file:///etc/hosts"), None, 2_000)
                .is_err()
        );
        assert!(shelf.sites().is_empty());
    }

    #[test]
    fn removing_the_last_saved_request_of_a_site_without_endpoints_removes_the_site() {
        let mut shelf = Shelf::default();
        shelf.ingest(&[call("1", "GET", "https://kept.test/x")], 1_000);
        let (kept, kept_id) = shelf
            .save_request(request("GET", "https://kept.test/x"), None, 2_000)
            .unwrap();
        let (bare, bare_id) = shelf
            .save_request(request("GET", "https://bare.test/x"), None, 2_000)
            .unwrap();
        assert!(!shelf.remove_saved(&bare, "no-such-id"));
        assert!(shelf.remove_saved(&bare, &bare_id));
        assert!(shelf.remove_saved(&kept, &kept_id));
        let left: Vec<(&str, usize)> = shelf
            .sites()
            .iter()
            .map(|site| (site.title.as_str(), site.saved.len()))
            .collect();
        assert_eq!(left, [("kept.test", 0)]);
    }

    #[test]
    fn shelf_with_150_endpoints_compiles_150_commands() {
        let mut shelf = Shelf::default();
        let calls: Vec<CapturedCall> = (0..150)
            .map(|n| call(&format!("a{n}"), "GET", &format!("https://a.test/row{n}")))
            .collect();
        shelf.ingest(&calls, 1_000);
        assert_eq!(shelf.sites()[0].endpoints.len(), 150);
    }

    #[test]
    fn endpoints_past_the_cap_drop_the_least_recently_seen() {
        let mut shelf = Shelf::default();
        let first: Vec<CapturedCall> = (0..MAX_ENDPOINTS)
            .map(|n| call(&format!("a{n}"), "GET", &format!("https://a.test/row{n}")))
            .collect();
        shelf.ingest(&first, 1_000);
        // The first one is seen again, so the second one is the oldest.
        shelf.ingest(&[call("again", "GET", "https://a.test/row0")], 2_000);
        shelf.ingest(&[call("b", "GET", "https://a.test/newest")], 9_000);
        let site = &shelf.sites()[0];
        assert_eq!(site.endpoints.len(), MAX_ENDPOINTS);
        assert!(!paths(site).contains(&"GET /row1".to_owned()));
        assert!(paths(site).contains(&"GET /row0".to_owned()));
        assert!(paths(site).contains(&"GET /newest".to_owned()));
    }

    #[test]
    fn sites_past_the_cap_drop_the_oldest_one_without_saved_requests() {
        let mut shelf = Shelf::default();
        for n in 0..MAX_SITES {
            shelf.ingest(
                &[call(&n.to_string(), "GET", &format!("https://s{n}.test/x"))],
                1_000 + n as u64,
            );
        }
        // The oldest site holds a saved request, so the next oldest goes.
        shelf.sites[0].saved.push(SavedRequest {
            id: "s1".to_owned(),
            name: "GET /x".to_owned(),
            endpoint: None,
            request: ShelfRequest::default(),
            created_at: 0,
            updated_at: 0,
        });
        let change = shelf.ingest(&[call("new", "GET", "https://new.test/x")], 9_000);
        assert_eq!(
            (change.changed, change.removed),
            (
                vec!["https://new.test".to_owned()],
                vec!["https://s1.test".to_owned()]
            )
        );
        assert_eq!(shelf.sites().len(), MAX_SITES);
        assert!(shelf.site("https://s0.test").is_some());
    }

    #[test]
    fn sites_of_the_current_page_are_listed_first_then_by_title() {
        let mut shelf = Shelf::default();
        shelf.ingest(
            &[
                call("1", "GET", "https://zeta.test/x"),
                call("2", "GET", "https://api.shop.test/x"),
                call("3", "GET", "https://alpha.test/x"),
                call("4", "GET", "https://shop.test/x"),
                call("5", "GET", "https://notshop.test/x"),
            ],
            1_000,
        );
        let titles = |page: &str| -> Vec<String> {
            shelf
                .ordered(page)
                .iter()
                .map(|site| site.title.clone())
                .collect()
        };
        assert_eq!(
            titles("https://www.shop.test/cart"),
            [
                "api.shop.test",
                "shop.test",
                "alpha.test",
                "notshop.test",
                "zeta.test"
            ]
        );
        assert_eq!(
            titles("about:blank"),
            [
                "alpha.test",
                "api.shop.test",
                "notshop.test",
                "shop.test",
                "zeta.test"
            ]
        );
    }

    #[test]
    fn a_site_round_trips_through_json_and_loses_only_its_session_ids() {
        let mut shelf = Shelf::default();
        let mut post = call("1", "POST", "https://a.test/todos/7?draft=true");
        post.request_post_data = Some(r#"{"title":"a"}"#.to_owned());
        shelf.ingest(&[post], 1_000);
        let json = serde_json::to_string(&shelf.sites()[0]).unwrap();
        let read: ShelfSite = serde_json::from_str(&json).unwrap();
        let reloaded = Shelf::from_saved(vec![read]);
        let endpoint = &reloaded.sites()[0].endpoints[0];
        assert_eq!(endpoint.example_request_id(), None);

        let mut expected = shelf.clone();
        expected.sites[0].endpoints[0]
            .command
            .evidence_request_ids
            .clear();
        assert_eq!(reloaded, expected);
    }

    /// A page first sends a field as null and later with a value, in two refreshes of the
    /// Client tab and in two sessions.
    #[test]
    fn a_field_that_was_null_first_takes_the_type_of_a_later_call() {
        let post = |id: &str, body: &str| CapturedCall {
            request_post_data: Some(body.to_owned()),
            ..call(id, "POST", "https://a.test/items")
        };
        let types = |shelf: &Shelf| -> Vec<String> {
            let body = shelf.sites()[0].endpoints[0].command.body.clone();
            let fields = body.and_then(|body| body.json).expect("a JSON body");
            let line = |(name, param): (&String, &CliParam)| format!("{name} {}", param.seen());
            fields.iter().map(line).collect()
        };
        let mut shelf = Shelf::default();
        shelf.ingest(&[post("1", r#"{"parent":null,"filter":null}"#)], 1_000);
        assert_eq!(types(&shelf), ["parent null", "filter null"]);
        let skeleton = shelf.sites()[0].endpoints[0].skeleton("https://a.test");
        assert_eq!(
            skeleton.body.as_deref(),
            Some(r#"{"parent":null,"filter":null}"#)
        );
        let file = serde_json::to_string(shelf.sites()).unwrap();
        let mut shelf = Shelf::from_saved(serde_json::from_str(&file).unwrap());
        shelf.ingest(&[post("2", r#"{"parent":12,"filter":{"tag":"a"}}"#)], 2_000);
        let known = ["parent int|null", "filter object|null"];
        assert_eq!(types(&shelf), known);
        shelf.ingest(&[post("3", r#"{"parent":13}"#)], 3_000);
        assert_eq!(types(&shelf), known);
    }

    /// A Rever before 0.3.9 does not know `types`. What is left of a file without them is a
    /// file it reads, with a type of its own for each field.
    #[test]
    fn an_older_rever_reads_a_file_with_the_types_of_a_field() {
        fn without_types(value: &mut Value) {
            match value {
                Value::Object(map) => {
                    map.shift_remove("types");
                    map.values_mut().for_each(without_types);
                }
                Value::Array(items) => items.iter_mut().for_each(without_types),
                _ => {}
            }
        }
        let mut shelf = Shelf::default();
        for (id, body) in [
            ("1", r#"{"parent":null,"n":1,"only":null}"#),
            ("2", r#"{"parent":12,"n":"a"}"#),
        ] {
            let mut post = call(id, "POST", &format!("https://a.test/items?page={id}"));
            post.request_post_data = Some(body.to_owned());
            shelf.ingest(&[post], 1_000);
        }
        let mut file = serde_json::to_value(&shelf.sites()[0]).unwrap();
        let body = |file: &Value| file["endpoints"][0]["command"]["body"]["json"].clone();
        let field = |kind: &str| serde_json::json!({ "kind": kind, "required": false });
        let mut parent = field("int");
        parent["types"] = serde_json::json!(["int", "null"]);
        assert_eq!(body(&file)["parent"], parent);
        // A field with one type is written as before.
        let query = file["endpoints"][0]["command"]["query"].clone();
        assert_eq!(query, serde_json::json!({ "page": field("int") }));

        without_types(&mut file);
        assert_eq!(
            body(&file),
            serde_json::json!({ "parent": field("int"), "n": field("int"), "only": field("string") })
        );
        let read: ShelfSite = serde_json::from_value(file).unwrap();
        assert_eq!(read.endpoints.len(), 1);
        assert_eq!(read.endpoints[0].calls, 2);
    }

    #[test]
    fn a_saved_shelf_drops_the_parts_of_a_multipart_form_read_as_fields() {
        let mut shelf = Shelf::default();
        let mut form = call("1", "POST", "https://a.test/files");
        form.request_post_data = Some("size=1".to_owned());
        shelf.ingest(&[form], 1_000);
        let mut site = shelf.sites()[0].clone();
        let form = |site: &mut ShelfSite| site.endpoints[0].command.body.as_mut()?.form.take();
        let mut fields = form(&mut site).expect("a form");
        let part = "--x\r\nContent-Disposition: form-data; name".to_owned();
        fields.insert(part, fields["size"]);
        let put = |site: &mut ShelfSite, fields: Record<CliParam>| {
            site.endpoints[0].command.body = Some(CliBody {
                form: Some(fields),
                json: None,
            });
        };
        put(&mut site, fields.clone());
        site.tidy();
        let left = form(&mut site).expect("the field of the form");
        assert_eq!(left.keys().collect::<Vec<_>>(), ["size"]);
        fields.shift_remove("size");
        put(&mut site, fields);
        site.tidy();
        assert_eq!(site.endpoints[0].command.body, None);
    }

    #[test]
    fn a_saved_shelf_drops_static_files_and_folds_literal_id_routes() {
        const ID_1: &str = "550e8400-e29b-41d4-a716-446655440000";
        const ID_2: &str = "550e8400-e29b-41d4-a716-446655440001";
        let mut shelf = Shelf::default();
        shelf.ingest(
            &[
                call("1", "GET", "https://a.test/posts/1.json"),
                call("2", "GET", "https://a.test/list"),
            ],
            1_000,
        );
        let mut site = shelf.sites()[0].clone();
        let (folded, list) = (site.endpoints[0].clone(), site.endpoints[1].clone());
        // A record an older compiler wrote: the id is part of the path.
        let literal = |id: &str, calls: u32, last_status: u16, last_seen: u64| {
            let mut endpoint = folded.clone();
            endpoint.command.path = format!("/posts/{id}.json");
            endpoint.command.name = format!("get-posts-{id}-json");
            endpoint.command.params.clear();
            ShelfEndpoint {
                calls,
                last_status,
                last_seen,
                ..endpoint
            }
        };
        let mut font = list.clone();
        font.command.path = "/font/pdf/a.otf".to_owned();
        font.command.name = "get-font-pdf-a-otf".to_owned();
        site.endpoints = vec![
            literal(ID_1, 1, 200, 10),
            list,
            font,
            literal(ID_2, 2, 404, 20),
            folded,
        ];
        site.saved = vec![SavedRequest {
            id: "s1".to_owned(),
            name: "GET /posts".to_owned(),
            endpoint: Some(format!("get-posts-{ID_2}-json")),
            request: ShelfRequest::default(),
            created_at: 0,
            updated_at: 0,
        }];

        let reloaded = Shelf::from_saved(vec![site]);
        let site = &reloaded.sites()[0];
        assert_eq!(paths(site), ["GET /posts/{id0}.json", "GET /list"]);
        let posts = &site.endpoints[0];
        assert_eq!(
            (
                posts.command.name.as_str(),
                posts.calls,
                posts.last_seen,
                posts.last_status
            ),
            ("get-posts-id0-json", 4, 1_000, 200)
        );
        assert!(posts.command.params["id0"].required);
        assert_eq!(
            posts.command.desc,
            "Observed GET 4 time(s), last status 200."
        );
        assert_eq!(
            site.saved[0].endpoint.as_deref(),
            Some("get-posts-id0-json")
        );
        let mut twice = site.clone();
        twice.tidy();
        assert_eq!(&twice, site);
    }

    #[test]
    fn a_saved_request_of_a_dropped_static_record_points_nowhere() {
        let mut shelf = Shelf::default();
        shelf.ingest(&[call("1", "GET", "https://a.test/list")], 1_000);
        let mut site = shelf.sites()[0].clone();
        let mut font = site.endpoints[0].clone();
        font.command.path = "/font/pdf/a.otf".to_owned();
        font.command.name = "get-font-pdf-a-otf".to_owned();
        site.endpoints.push(font);
        site.saved = ["get-font-pdf-a-otf", "get-list"]
            .into_iter()
            .enumerate()
            .map(|(i, name)| SavedRequest {
                id: format!("s{i}"),
                name: "GET /a".to_owned(),
                endpoint: Some(name.to_owned()),
                request: ShelfRequest::default(),
                created_at: 0,
                updated_at: 0,
            })
            .collect();
        let reloaded = Shelf::from_saved(vec![site]);
        let saved: Vec<Option<&str>> = reloaded.sites()[0]
            .saved
            .iter()
            .map(|saved| saved.endpoint.as_deref())
            .collect();
        assert_eq!(saved, [None, Some("get-list")]);
    }

    #[test]
    fn a_write_of_a_page_a_script_sent_too_is_a_write_after_a_reload() {
        let page = call("1", "GET", "https://a.test/login?_rsc=1a2b3");
        for own in ["https://a.test/login", "https://a.test/login?next=/home"] {
            let own = call("2", "GET", own);
            let (page, own) = (|| page.clone(), || own.clone());
            for captures in [
                vec![vec![page(), own()]],
                vec![vec![page()], vec![own()]],
                vec![vec![own()], vec![page()]],
                // The router comes back to the page later.
                vec![vec![page(), own()], vec![page()]],
            ] {
                let mut shelf = Shelf::default();
                for calls in &captures {
                    shelf.ingest(calls, 1_000);
                    // As the app writes the site and reads it at its next start.
                    let saved = serde_json::to_string(shelf.sites()).unwrap();
                    shelf = Shelf::from_saved(serde_json::from_str(&saved).unwrap());
                }
                let login = &shelf.sites()[0].endpoints[0].command;
                assert_eq!(login.effect, CliEffect::Write, "{captures:?}");
            }
        }
    }

    /// The file of 0.3.11 calls it a read, and an export copies the label of the shelf.
    #[test]
    fn a_joined_change_is_a_write_on_the_shelf_of_an_older_rever_too() {
        let seen = [call("1", "GET", "https://a.test/deleteuser?id=7")];
        let mut shelf = Shelf::default();
        shelf.ingest(&seen, 1_000);
        let mut old = shelf.sites()[0].clone();
        assert_eq!(old.endpoints[0].command.effect, CliEffect::Write);
        old.endpoints[0].command.effect = CliEffect::Read;
        let shelf = Shelf::from_saved(vec![old]);
        let effect = shelf.sites()[0].endpoints[0].command.effect;
        assert_eq!(effect, CliEffect::Write);
    }

    /// What the file of 0.3.7 says of a page of the router: a query made it a write, sent by
    /// the router or by a script. The file does not say which.
    #[test]
    fn a_command_keeps_the_effect_its_file_has() {
        let mut shelf = Shelf::default();
        shelf.ingest(
            &[
                call("1", "GET", "https://a.test/login?_rsc=1a2b3"),
                call(
                    "2",
                    "GET",
                    "https://a.test/checkout?_rsc=1a2b3&next=%2Fhome",
                ),
                call("3", "GET", "https://a.test/posts/create"),
                call("4", "GET", "https://a.test/cart/add/"),
                call("5", "GET", "https://a.test/_next/data/b1/login.json"),
                call("6", "HEAD", "https://a.test/files/7"),
                call("7", "TRACE", "https://a.test/files/7"),
            ],
            1_000,
        );
        for effect in [CliEffect::Write, CliEffect::Unknown, CliEffect::Read] {
            let mut site = shelf.sites()[0].clone();
            assert_eq!(site.endpoints.len(), 7);
            for endpoint in &mut site.endpoints {
                endpoint.command.effect = effect;
            }
            let file = serde_json::to_string(&site).unwrap();
            let mut loaded = Shelf::from_saved(vec![serde_json::from_str(&file).unwrap()]);
            let effects = |shelf: &Shelf| -> Vec<CliEffect> {
                let endpoints = shelf.sites()[0].endpoints.iter();
                endpoints.map(|endpoint| endpoint.command.effect).collect()
            };
            assert_eq!(effects(&loaded), [effect; 7]);
            // The router comes by again. That says nothing of what a script did before.
            if effect == CliEffect::Write {
                let again = call("8", "GET", "https://a.test/login?_rsc=9f8e7");
                loaded.ingest(&[again], 2_000);
                assert_eq!(effects(&loaded), [effect; 7]);
            }
        }
    }

    /// Two records of one route in a file: the stricter word of the two counts.
    #[test]
    fn joined_records_are_never_more_of_a_read_than_one_of_them() {
        use CliEffect::{Read, Unknown, Write};
        let mut shelf = Shelf::default();
        shelf.ingest(&[call("1", "GET", "https://a.test/posts/41")], 1_000);
        for (first, second, joined) in [
            (Read, Unknown, Unknown),
            (Unknown, Read, Unknown),
            (Unknown, Write, Write),
            (Write, Unknown, Write),
            (Write, Read, Write),
            (Read, Read, Read),
        ] {
            let mut site = shelf.sites()[0].clone();
            let mut other = site.endpoints[0].clone();
            site.endpoints[0].command.effect = first;
            other.command.effect = second;
            other.command.path = "/posts/42".to_owned();
            site.endpoints.push(other);
            site.tidy();
            assert_eq!(site.endpoints.len(), 1);
            assert_eq!(site.endpoints[0].command.effect, joined, "{first} {second}");
        }
    }
}
