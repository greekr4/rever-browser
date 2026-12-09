//! The Client shelf: per origin, the API a site was seen to call and the requests the
//! user saved for it. The structure comes from [`compile_cli`], so the shelf groups
//! captured calls exactly as a site CLI does (method, origin and path template).
//! Pure data: no GPUI and no file IO.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::cli_spec::{
    CapturedCall, CliBody, CliCommand, CliEffect, CliParam, CompileOptions, Record, compile_cli,
};

pub const SHELF_VERSION: u32 = 1;
/// Sites past this count are dropped, least recently updated first.
pub const MAX_SITES: usize = 50;
/// Endpoints of one site past this count are dropped, least recently seen first.
pub const MAX_ENDPOINTS: usize = 200;
/// The most commands one compile returns: the compiler's own ceiling.
const COMPILE_LIMIT: i64 = 100;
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
    pub command: CliCommand,
    /// The group it is listed under, e.g. "users".
    pub tag: String,
    pub calls: u32,
    pub last_status: u16,
    /// Epoch milliseconds.
    pub last_seen: u64,
}

impl ShelfEndpoint {
    /// The newest captured call of this endpoint, by its id in this session's capture.
    /// The capture may have dropped it since.
    pub fn example_request_id(&self) -> Option<&str> {
        self.command.evidence_request_ids.last().map(String::as_str)
    }

    fn merge(&mut self, newer: CliCommand) {
        let command = &mut self.command;
        union(&mut command.query, newer.query);
        if let Some(body) = newer.body {
            let known = command.body.get_or_insert_with(CliBody::default);
            union_optional(&mut known.json, body.json);
            union_optional(&mut known.form, body.form);
        }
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
        // One observed write is enough: a later read-looking call never clears it.
        if newer.effect == CliEffect::Write {
            command.effect = CliEffect::Write;
        }
        command.evidence_request_ids = newer.evidence_request_ids;
    }
}

/// Adds the fields `into` lacks. A field it has keeps its kind.
fn union(into: &mut Record<CliParam>, from: Record<CliParam>) {
    for (name, param) in from {
        into.entry(name).or_insert(param);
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
    #[serde(default)]
    pub saved: Vec<SavedRequest>,
    /// Epoch milliseconds.
    pub updated_at: u64,
}

impl ShelfSite {
    fn new(origin: &str, now: u64) -> Self {
        Self {
            version: SHELF_VERSION,
            base_url: origin.to_owned(),
            title: origin
                .split_once("://")
                .map_or(origin, |(_, host)| host)
                .to_owned(),
            endpoints: Vec::new(),
            saved: Vec::new(),
            updated_at: now,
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

    /// Takes one compiled command in: a new endpoint, or more evidence for a known one.
    fn absorb(&mut self, mut command: CliCommand, status: &HashMap<&str, u16>, now: u64) {
        let seen = u32::try_from(command.evidence_request_ids.len()).unwrap_or(u32::MAX);
        // Ids are only good for this session, so one is enough: the newest call.
        let newest = command.evidence_request_ids.pop();
        let last_status = newest
            .as_deref()
            .and_then(|id| status.get(id))
            .copied()
            .filter(|status| *status != 0);
        command.evidence_request_ids = newest.into_iter().collect();

        let known = self.endpoints.iter().position(|endpoint| {
            endpoint.command.method == command.method && endpoint.command.path == command.path
        });
        let endpoint = match known {
            Some(index) => {
                let endpoint = &mut self.endpoints[index];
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
                    tag: tag_of(&command.path),
                    calls: seen,
                    last_status: 0,
                    last_seen: now,
                    command,
                });
                self.endpoints.last_mut().expect("just pushed")
            }
        };
        endpoint.last_seen = now;
        endpoint.last_status = last_status.unwrap_or(endpoint.last_status);
        endpoint.command.desc = format!(
            "Observed {} {} time(s), last status {}.",
            endpoint.command.method, endpoint.calls, endpoint.last_status
        );
    }

    fn trim(&mut self) {
        while self.endpoints.len() > MAX_ENDPOINTS {
            let oldest = self
                .endpoints
                .iter()
                .enumerate()
                .min_by_key(|(_, endpoint)| endpoint.last_seen)
                .map_or(0, |(index, _)| index);
            self.endpoints.remove(oldest);
        }
    }
}

/// What an [`Shelf::ingest`] did, for whoever keeps the shelf on disk.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ShelfChange {
    /// Base URLs of the sites that gained or updated an endpoint.
    pub changed: Vec<String>,
    /// Base URLs of the sites dropped to stay within [`MAX_SITES`].
    pub removed: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Shelf {
    sites: Vec<ShelfSite>,
}

impl Shelf {
    /// A shelf read back from disk. A request id belongs to the session that captured
    /// it, so the ids of an earlier session are dropped.
    pub fn from_saved(mut sites: Vec<ShelfSite>) -> Self {
        for endpoint in sites.iter_mut().flat_map(|site| &mut site.endpoints) {
            endpoint.command.evidence_request_ids.clear();
        }
        Self { sites }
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

    /// Takes in captured calls the shelf has not seen. The caller passes each call once,
    /// and XHR and fetch calls only: every http(s) origin among them gets a site.
    pub fn ingest(&mut self, calls: &[CapturedCall], now: u64) -> ShelfChange {
        let status: HashMap<&str, u16> = calls
            .iter()
            .filter_map(|call| Some((call.request_id.as_str(), call.status?)))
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
                limit: Some(COMPILE_LIMIT),
                ..CompileOptions::default()
            };
            let Ok(data) = compile_cli(calls, &options) else {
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
                site.absorb(command, &status, now);
            }
            site.trim();
            site.updated_at = now;
            change.changed.push(origin);
        }

        while self.sites.len() > MAX_SITES {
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

    fn paths(site: &ShelfSite) -> Vec<String> {
        site.endpoints
            .iter()
            .map(|endpoint| format!("{} {}", endpoint.command.method, endpoint.command.path))
            .collect()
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
    fn endpoints_past_the_cap_drop_the_least_recently_seen() {
        let mut shelf = Shelf::default();
        let first: Vec<CapturedCall> = (0..MAX_ENDPOINTS)
            .map(|n| call(&format!("a{n}"), "GET", &format!("https://a.test/r{n}")))
            .collect();
        // The compiler returns at most 100 commands for one compile.
        for (round, batch) in first.chunks(100).enumerate() {
            shelf.ingest(batch, 1_000 + round as u64);
        }
        shelf.ingest(&[call("b", "GET", "https://a.test/newest")], 9_000);
        let site = &shelf.sites()[0];
        assert_eq!(site.endpoints.len(), MAX_ENDPOINTS);
        assert!(!paths(site).contains(&"GET /r0".to_owned()));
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
}
