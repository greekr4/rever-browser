use std::sync::LazyLock;

use rever_analysis::endpoint_template::{is_id, template_path};
use rever_core::traffic::{is_plain_mark, only_missing, site_call};
use rever_scope::fence::is_loopback_host;
use rever_scope::scope::{open_to_scan, port_key, scope_key};
use serde_json::Value;

use super::checks::has_id_param;

// ── Parsers (pure) ───────────────────────────────────────────────────────────

/// Static, non-navigable assets never become page tabs (`NON_PAGE_ASSET`).
fn is_non_page_asset(url: &str) -> bool {
    let bare = url.split(['?', '#']).next().unwrap_or(url);
    let Some(dot) = bare.rfind('.') else {
        return false;
    };
    matches!(
        &bare[dot + 1..],
        "ttf"
            | "otf"
            | "woff"
            | "woff2"
            | "eot"
            | "css"
            | "js"
            | "mjs"
            | "cjs"
            | "map"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "svg"
            | "webp"
            | "avif"
            | "ico"
            | "bmp"
            | "mp4"
            | "webm"
            | "mp3"
            | "wav"
            | "ogg"
            | "m4a"
            | "mov"
            | "pdf"
            | "zip"
            | "gz"
            | "wasm"
    )
}

/// The first JSON array in the text (the discovery/collector turns print one).
fn json_array(text: &str) -> Option<Vec<Value>> {
    let start = text.find('[')?;
    let end = text.rfind(']')?;
    // The last `]` can stand before the first `[`.
    let array: Vec<Value> = serde_json::from_str(text.get(start..=end)?).ok()?;
    Some(array)
}

/// `url` without a plain in-page anchor: `/#archive` is the page `/` scrolled. A hash
/// route (`#/cart`, `#!/cart`) names another screen of a single-page app and stays.
pub(super) fn without_anchor(url: &str) -> &str {
    match url.split_once('#') {
        Some((page, fragment)) if !fragment.starts_with('/') && !fragment.starts_with('!') => page,
        _ => url,
    }
}

/// What makes two addresses the same page: the parsed URL without a plain anchor, so
/// `127.0.0.1:8120`, `http://127.0.0.1:8120` and `http://127.0.0.1:8120/#top` match.
pub(super) fn page_key(address: &str) -> String {
    let address = rever_core::address::normalize_address(address);
    let page = without_anchor(&address);
    url::Url::parse(page).map_or_else(|_| page.to_owned(), String::from)
}

/// Same-site absolute page URLs from the discovery turn's JSON array, each without a
/// plain anchor ([`without_anchor`]). One that a rule of the Scope editor keeps out is no
/// page of the scan.
pub fn parse_links(text: &str, site: &str, cap: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in json_array(text).unwrap_or_default() {
        let Some(url) = item.as_str().map(without_anchor) else {
            continue;
        };
        if !url.starts_with("http://") && !url.starts_with("https://") {
            continue;
        }
        if port_key(url).as_deref() != Some(site)
            || !open_to_scan(url)
            || !seen.insert(url.to_owned())
        {
            continue;
        }
        if is_non_page_asset(url) {
            continue;
        }
        out.push(url.to_owned());
        if out.len() >= cap {
            break;
        }
    }
    out
}

/// "METHOD URL" endpoint strings from the collector turn, same-site, deduped
/// Names of the query parameters that only bust a cache ([`busts_cache`]).
const CACHE_BUSTERS: [&str; 9] = [
    "v",
    "ver",
    "version",
    "t",
    "ts",
    "_",
    "cb",
    "cachebuster",
    "bust",
];

/// Whether a query parameter only busts a cache: two requests that differ in it are the
/// same endpoint, and there is nothing to test in the value.
pub(super) fn busts_cache(name: &str, value: &str) -> bool {
    CACHE_BUSTERS.contains(&name) && is_plain_mark(value)
}

/// `url` without the parameters that only bust a cache, and without the query
/// altogether when nothing else is left.
fn without_cache_busters(url: &str) -> String {
    let (rest, fragment) = match url.split_once('#') {
        Some((rest, fragment)) => (rest, Some(fragment)),
        None => (url, None),
    };
    let Some((base, query)) = rest.split_once('?') else {
        return url.to_owned();
    };
    let pairs: Vec<&str> = query.split('&').collect();
    let kept: Vec<&str> = pairs
        .iter()
        .copied()
        .filter(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            !busts_cache(name, value)
        })
        .collect();
    if kept.len() == pairs.len() {
        return url.to_owned();
    }
    let mut out = base.to_owned();
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

type EndpointKey = (String, String, Vec<String>);

/// What makes two requests the same thing to probe: the method, the host and
/// path, and the names of the query parameters. The host keeps a front end's
/// `/api/x` on :8080 apart from its API's `/api/x` on :3000.
fn endpoint_key(method: &str, url: &str) -> EndpointKey {
    let url = without_cache_busters(url);
    let query = url
        .split_once('?')
        .map(|(_, query)| query)
        .unwrap_or_default();
    let mut names: Vec<String> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split('=').next().unwrap_or(pair).to_owned())
        .collect();
    names.sort();
    let host = url::Url::parse(&url)
        .ok()
        .and_then(|parsed| {
            parsed
                .host_str()
                .map(|host| format!("{host}:{}", parsed.port_or_known_default().unwrap_or(0)))
        })
        .unwrap_or_default();
    (
        method.to_ascii_uppercase(),
        format!("{host}{}", path_of(&url)),
        names,
    )
}

/// Whether a probe has something to work on in a `METHOD URL`: a query, an id, a write
/// or a socket. A plain read has only its address.
fn takes_input(endpoint: &str) -> bool {
    let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
    !matches!(method, "GET" | "HEAD" | "OPTIONS")
        || url.contains('?')
        || rever_tools_probe::is_websocket_handshake(url)
        || has_id_param(url)
}

/// How well a capture stands for its endpoint, the best first: one that succeeded, one
/// with any other answer or none, and a 404, which was about something else.
fn capture_rank(request: &CapturedRequest) -> u8 {
    match request.status {
        Some(200..300) => 0,
        Some(404) => 2,
        _ => 1,
    }
}

/// The requests of `site` a scan looks for endpoints in, newest first as captured: its
/// calls as API Scan counts them ([`site_call`]) and page loads that carry a query.
fn site_calls<'a>(
    captured: &'a [CapturedRequest],
    site: &'a str,
) -> impl DoubleEndedIterator<Item = &'a CapturedRequest> {
    captured
        .iter()
        .filter(move |request| is_probed(request) && on_site(request, site))
}

/// Whether a scan looks for an endpoint in `request`. A page with a query is no call, but
/// the query is something to test.
fn is_probed(request: &CapturedRequest) -> bool {
    request.is_call || (request.resource_type == "Document" && request.url.contains('?'))
}

/// What a scan's pages called and the traffic store dropped since, the best call of each
/// endpoint and without its body.
#[derive(Default)]
pub(crate) struct GoneCalls(std::collections::HashMap<EndpointKey, CapturedRequest>);

impl GoneCalls {
    pub(crate) fn add(&mut self, row: &rever_core::traffic::StoredRequest) {
        let mut call = CapturedRequest::from(row);
        call.body = None;
        if !is_probed(&call) {
            return;
        }
        let key = endpoint_key(&call.method, &call.url);
        let better = |held: &CapturedRequest| capture_rank(&call) < capture_rank(held);
        if self.0.get(&key).is_none_or(better) {
            self.0.insert(key, call);
        }
    }

    /// How many of their endpoints are none of `endpoints`, the ones a scan of `site` checks.
    pub(super) fn not_in(&self, endpoints: &[String], site: &str) -> usize {
        let key = |endpoint: &String| {
            let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
            endpoint_key(method, url)
        };
        let checked: std::collections::HashSet<EndpointKey> = endpoints.iter().map(key).collect();
        let calls: Vec<CapturedRequest> = self.0.values().cloned().collect();
        api_endpoints(&calls, site, usize::MAX)
            .iter()
            .filter(|endpoint| !checked.contains(&key(endpoint)))
            .count()
    }
}

/// The [`site_calls`] of `endpoints` (`METHOD URL`), whatever their query says.
pub(super) fn calls_of<'a>(
    endpoints: &[String],
    captured: &'a [CapturedRequest],
    site: &'a str,
) -> impl DoubleEndedIterator<Item = &'a CapturedRequest> {
    let address = |method: &str, url: &str| {
        let (method, path, _) = endpoint_key(method, url);
        (method, path)
    };
    let of: std::collections::HashSet<(String, String)> = endpoints
        .iter()
        .filter_map(|endpoint| endpoint.split_once(' '))
        .map(|(method, url)| address(method, url))
        .collect();
    site_calls(captured, site).filter(move |call| of.contains(&address(&call.method, &call.url)))
}

/// The API endpoints to probe, as `METHOD URL`: the [`site_calls`], one per method, path
/// and set of query parameters.
/// The representative is the best capture ([`capture_rank`]). Static files
/// are left out: a probe of an image finds nothing and costs a session.
/// So are addresses that only answered 404 ([`only_missing`]). The endpoints that take
/// input come first, so a cap cuts plain reads before them.
pub fn api_endpoints(captured: &[CapturedRequest], site: &str, cap: usize) -> Vec<String> {
    let mut by_key: std::collections::HashMap<EndpointKey, &CapturedRequest> = Default::default();
    let mut order: Vec<EndpointKey> = Vec::new();
    for request in site_calls(captured, site) {
        let key = endpoint_key(&request.method, &request.url);
        if !by_key.contains_key(&key) {
            order.push(key.clone());
        }
        match by_key.get_mut(&key) {
            Some(held) => {
                if capture_rank(request) < capture_rank(held) {
                    *held = request;
                }
            }
            None => {
                by_key.insert(key, request);
            }
        }
    }
    let mut endpoints: Vec<String> = order
        .into_iter()
        .filter_map(|key| {
            let request = by_key.get(&key)?;
            // The best of its captures is a 404, so they all are.
            if only_missing(request.status.as_slice()) {
                return None;
            }
            Some(format!("{} {}", key.0, without_cache_busters(&request.url)))
        })
        .collect();
    endpoints.sort_by_key(|endpoint| !takes_input(endpoint));
    endpoints.truncate(cap);
    endpoints
}

/// WebSocket endpoints the crawl should open so the servo-net tap captures the
/// handshake that feeds `websocket_probe`. A normal page load never opens a
/// socket the scan did not ask for, so this pulls `ws://`/`wss://` literals out
/// of the landed page's html/scripts and the captured requests, adds the
/// same-origin default the app knows (`ws[s]://host[:port]/ws`), de-dupes, and
/// keeps ONLY candidates on a loopback or lab host. A non-loopback/lab target
/// returns empty: the crawl never auto-opens a socket against an external host.
///
/// shortcut: scans inline html/scripts, not external bundle bodies. Upgrade by
/// fetching script srcs if a target hides its endpoint in a bundle.
pub fn ws_candidates(target: &str, page_html: &str, captured: &[&str], cap: usize) -> Vec<String> {
    use rever_scope::fence::is_lab_host;
    let safe = |url: &str| is_loopback_host(url) || is_lab_host(url);
    if !safe(target) {
        return Vec::new();
    }
    static WS_URL: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r#"wss?://[^\s"'`<>()\\]+"#).expect("pattern compiles"));
    let mut out: Vec<String> = Vec::new();
    let push = |raw: &str, out: &mut Vec<String>| {
        let url = raw.trim_end_matches(['.', ',', ';', ':', '!', '?']);
        if url.is_empty() || out.len() >= cap || !safe(url) || out.iter().any(|u| u == url) {
            return;
        }
        out.push(url.to_owned());
    };
    // The same-origin default first (`ws[s]://host[:port]/ws`), then whatever the
    // page and the captured traffic point at.
    if let Some(def) = same_origin_ws(target) {
        push(&def, &mut out);
    }
    for hay in std::iter::once(page_html).chain(captured.iter().copied()) {
        for m in WS_URL.find_iter(hay) {
            push(m.as_str(), &mut out);
        }
    }
    out
}

/// `ws://host[:port]/ws` (or `wss` for an https target), the default endpoint the
/// lab and most same-origin apps expose. `None` when the target has no host.
fn same_origin_ws(target: &str) -> Option<String> {
    let url = url::Url::parse(target).ok()?;
    let host = url.host_str()?;
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    match url.port() {
        Some(port) => Some(format!("{scheme}://{host}:{port}/ws")),
        None => Some(format!("{scheme}://{host}/ws")),
    }
}

/// Siblings it takes for pages under one parent to be one template.
const TEMPLATE_SIBLINGS: usize = 3;

/// The page template of each of `pages`, keyed by page: pages under one parent
/// that differ in one id segment, three or more of them, are one template
/// (`/product/101` and `/product/202`). Pages that differ in a name
/// (`/settings/profile` and `/settings/billing`) are different screens and never one
/// template. The key is `<segment>:<mask>`, with a `*` where the siblings differ. A
/// page without two such siblings is a template of its own.
pub fn page_templates<'a>(pages: &'a [&'a str]) -> std::collections::HashMap<&'a str, String> {
    let paths: Vec<(&'a str, String)> = pages.iter().map(|page| (*page, path_of(page))).collect();
    let mut counts: std::collections::HashMap<String, usize> = Default::default();
    for (_, path) in &paths {
        for (key, _) in template_masks(path) {
            *counts.entry(key).or_default() += 1;
        }
    }
    paths
        .into_iter()
        .map(|(page, path)| {
            // The largest family wins. Of two as large, the one whose segment
            // comes first.
            let family = template_masks(&path)
                .into_iter()
                .filter(|(key, _)| counts[key] >= TEMPLATE_SIBLINGS)
                .max_by_key(|(key, at)| (counts[key], std::cmp::Reverse(*at)));
            let template = family.map_or_else(|| format!("-:{path}"), |(key, _)| key);
            (page, template)
        })
        .collect()
}

/// The template keys a page can belong to, each with the position of its varying
/// segment: one for each id segment ([`is_id`], the rule the explore ledger keys pages by:
/// digits, a long hex run, a UUID) that follows a non-empty one. A name with a digit
/// in it (`q1`, `s3`) is not an id, so its page is explored.
/// Top level routes (`/cart`, `/42`) share no parent, so they are never one template.
pub(super) fn template_masks(path: &str) -> Vec<(String, usize)> {
    let segments: Vec<&str> = path.split('/').collect();
    let mut parent = false;
    (0..segments.len())
        .filter(|at| {
            let under_parent = parent && !segments[*at].is_empty();
            parent |= !segments[*at].is_empty();
            under_parent && is_id(segments[*at])
        })
        .map(|at| {
            let mask = segments
                .iter()
                .enumerate()
                .map(|(n, segment)| if n == at { "*" } else { segment })
                .collect::<Vec<_>>()
                .join("/");
            (format!("{at}:{mask}"), at)
        })
        .collect()
}

/// The path of `url` with its ids folded: `/orders/:id` for `/orders/7`.
pub(super) fn folded_path(url: &str) -> String {
    template_path(&path_of(url))
}

pub(super) fn path_of(url: &str) -> String {
    url::Url::parse(url)
        .map(|parsed| parsed.path().to_owned())
        .unwrap_or_else(|_| url.split(['?', '#']).next().unwrap_or(url).to_owned())
}

/// A discovered page URL carrying a query supersedes its bare GET — a query
/// endpoint generates the reflection/injection checklist, a bare one does not.
pub fn merge_query_endpoints(endpoints: Vec<String>, links: &[String], cap: usize) -> Vec<String> {
    let mut by_path: std::collections::HashMap<String, Vec<String>> = Default::default();
    let mut order: Vec<String> = Vec::new();
    for entry in endpoints {
        let url = entry.split(' ').nth(1).unwrap_or(&entry).to_owned();
        let key = path_of(&url);
        if !by_path.contains_key(&key) {
            order.push(key.clone());
        }
        by_path.entry(key).or_default().push(entry);
    }
    for url in links {
        if !url.contains('?') {
            continue;
        }
        let key = path_of(url);
        let list = by_path.entry(key.clone()).or_default();
        if list
            .iter()
            .any(|entry| entry.starts_with("GET ") && entry.contains('?'))
        {
            continue;
        }
        let replacement = format!("GET {url}");
        if let Some(at) = list
            .iter()
            .position(|entry| entry.starts_with("GET ") && !entry.contains('?'))
        {
            list[at] = replacement;
        } else {
            list.push(replacement);
        }
    }
    let mut merged: Vec<String> = order.iter().flat_map(|key| by_path[key].clone()).collect();
    // Grouping by path put a plain read next to the write of the same path.
    merged.sort_by_key(|endpoint| !takes_input(endpoint));
    merged.truncate(cap);
    merged
}

/// What the scan needs to know about one request in the traffic store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedRequest {
    pub url: String,
    pub method: String,
    pub status: Option<u16>,
    pub request_id: String,
    /// What the page used the request for: `XHR`, `Fetch`, `Document`, `Image`, …
    pub resource_type: String,
    /// Whether it is a call of the site ([`site_call`]).
    pub is_call: bool,
    /// The request body as it was sent, for the names of its parameters.
    pub body: Option<String>,
    /// The captured response's `Access-Control-Allow-Origin`, when it returned
    /// one: the narrow signal that the endpoint participates in CORS, so
    /// `cors_probe` attaches only where a cross-origin grant is in play.
    pub response_acao: Option<String>,
    /// The `Authorization` header value, for spotting a Bearer JWT the URL and
    /// body cannot show.
    pub authorization: Option<String>,
    /// Whether the request carried a `Cookie` header — the ambient session that
    /// makes a state-changing request forgeable, so `csrf_probe` attaches only
    /// where there is a session to ride.
    pub has_cookie: bool,
    /// The request's `Content-Type`, for telling a browser form (CSRF-prone) from
    /// a JSON API (CSRF-resistant by its preflight), and the narrow signal (with
    /// the body) that an endpoint accepts XML so `xxe_probe` attaches only to
    /// XML / SOAP endpoints.
    pub content_type: Option<String>,
    /// The request's `Content-Type`, the narrow signal (with the body) that an
    /// endpoint accepts XML, so `xxe_probe` attaches only to XML / SOAP endpoints.
    pub request_content_type: Option<String>,
    /// Whether this capture is a web-cache-poisoning candidate (a cacheable GET
    /// response, or one that reflects an unkeyed request header): the narrow
    /// signal that attaches `cache_poison_probe` and nothing else.
    pub cache_poison_relevant: bool,
    /// Whether the captured response carried proxy / CDN signals (Via, X-Cache,
    /// fronting Server): the narrow signal that a desync is even possible, so
    /// `http_smuggling_probe` attaches only where a proxy chain fronts the origin.
    pub response_proxy: bool,
    /// The site key of the page that sent the request, from its `Origin` header or
    /// else its `Referer`: what tells a dev front end's call to its own API on
    /// another loopback port from an unrelated loopback app.
    pub initiator: Option<String>,
    /// Where its answer redirects to.
    pub moved_to: Option<String>,
    /// The tab that sent it, as the engine names it.
    pub tab_id: Option<u64>,
    /// Whether it is a Next.js Server Action: its address is the page's, and the id in its
    /// header names nothing.
    pub server_action: bool,
}

/// How much of a binary body is read for its fields: a scan does this for every row at
/// every look.
const BINARY_READ: usize = 64 * 1024;

fn readable_body(request: &rever_core::traffic::StoredRequest) -> Option<String> {
    let body = request.request_post_data.as_deref()?;
    let binary = request.request_post_data_base64 == Some(true);
    let end = if binary { BINARY_READ } else { body.len() };
    let start = &body[..body.floor_char_boundary(end)];
    Some(rever_core::traffic::body_text(start, binary).into_owned())
}

impl From<&rever_core::traffic::StoredRequest> for CapturedRequest {
    fn from(request: &rever_core::traffic::StoredRequest) -> Self {
        Self {
            url: request.url.clone(),
            method: request.method.clone(),
            status: request.status,
            request_id: request.request_id.clone(),
            resource_type: request.resource_type.clone(),
            is_call: site_call(request).is_some(),
            body: readable_body(request),
            response_acao: request.response_headers.as_ref().and_then(|headers| {
                headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("access-control-allow-origin"))
                    .map(|(_, value)| value.clone())
            }),
            authorization: request.request_headers.as_ref().and_then(|headers| {
                headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                    .map(|(_, value)| value.clone())
            }),
            has_cookie: request.request_headers.as_ref().is_some_and(|headers| {
                headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("cookie"))
            }),
            content_type: request.request_headers.as_ref().and_then(|headers| {
                headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                    .map(|(_, value)| value.clone())
            }),
            request_content_type: request.request_headers.as_ref().and_then(|headers| {
                headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                    .map(|(_, value)| value.clone())
            }),
            cache_poison_relevant: {
                let to_pairs = |headers: Option<&rever_core::traffic::Headers>| {
                    headers.map_or_else(Vec::new, |headers| {
                        headers
                            .iter()
                            .map(|(name, value)| (name.clone(), value.clone()))
                            .collect::<Vec<_>>()
                    })
                };
                rever_tools_probe::is_cache_poison_candidate(
                    &request.method,
                    &to_pairs(request.response_headers.as_ref()),
                    &to_pairs(request.request_headers.as_ref()),
                    request.response_body.as_deref().unwrap_or_default(),
                )
            },
            response_proxy: request.response_headers.as_ref().is_some_and(|headers| {
                let pairs: Vec<(String, String)> = headers
                    .iter()
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect();
                rever_tools_probe::is_smuggling_candidate(&pairs)
            }),
            initiator: request.request_headers.as_ref().and_then(|headers| {
                ["origin", "referer"].iter().find_map(|wanted| {
                    headers
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                        .and_then(|(_, value)| port_key(value))
                })
            }),
            moved_to: request
                .status
                .filter(|status| matches!(status, 301..=303 | 307 | 308))
                .and(request.response_headers.as_ref())
                .and_then(|headers| {
                    let (_, to) = headers
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case("location"))?;
                    let to = url::Url::parse(&request.url).ok()?.join(to).ok()?;
                    Some(to.into())
                }),
            tab_id: request.tab_id,
            server_action: request.request_headers.as_ref().is_some_and(|headers| {
                headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("next-action"))
            }),
        }
    }
}

/// Whether `request` belongs to the scanned `site` ([`port_key`]): a request to the site
/// itself, or, when the site is a loopback app, a request its own pages sent to another
/// loopback port (a dev front end on :8080 calling its API on :3000). Only loopback
/// widens: the fence sends active probes to loopback and lab hosts only, and a public site
/// keeps its registrable-domain scope.
fn on_site(request: &CapturedRequest, site: &str) -> bool {
    let is_loopback_site = site == "localhost" || site.starts_with("localhost:");
    port_key(&request.url).as_deref() == Some(site)
        || (is_loopback_site
            && is_loopback_host(&request.url)
            && request.initiator.as_deref() == Some(site))
}

/// Hosts the app actually talked to on this site's connections — the store
/// opens the follow-up scope for them deterministically. For a loopback site that
/// includes the other loopback ports its pages called ([`on_site`]).
pub fn connected_hosts(captured: &[CapturedRequest], site: &str) -> Vec<String> {
    captured
        .iter()
        .filter(|request| on_site(request, site))
        .filter_map(|request| {
            let url = request.url.as_str();
            let host = url.split("://").nth(1)?.split('/').next()?;
            let key = port_key(url)?;
            // A loopback or IP address without its port would open all of them.
            Some(if scope_key(host).as_ref() == Some(&key) {
                host.to_owned()
            } else {
                key
            })
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The captured requests that are an endpoint: the same URL, or else the same path
/// and method. The best come first ([`capture_rank`]); at most four.
pub fn captures_of<'a>(
    method: &str,
    url: &str,
    captured: &'a [CapturedRequest],
) -> Vec<&'a CapturedRequest> {
    let of_method = captured
        .iter()
        .filter(|request| request.method.eq_ignore_ascii_case(method));
    let mut found: Vec<&CapturedRequest> = if of_method.clone().any(|request| request.url == url) {
        of_method.filter(|request| request.url == url).collect()
    } else {
        of_method
            .filter(|request| path_of(&request.url) == path_of(url))
            .collect()
    };
    // A stable sort: the store's order stays within each group.
    found.sort_by_key(|request| capture_rank(request));
    found.truncate(4);
    found
}

/// The line of a probe prompt that names the captured requests of its endpoint. A
/// probe works from a `requestId`, and in the 2026-11-30 run every probe spent its
/// whole time looking for one.
pub(super) fn capture_note(method: &str, url: &str, captured: &[CapturedRequest]) -> String {
    let found = captures_of(method, url, captured);
    if found.is_empty() {
        return "이 요청은 아직 캡처되지 않았다. 프로브 도구에 넘길 requestId 가 없으니 list_requests 로 같은 경로의 요청을 찾는다. 없으면 하는 수 없이 넘어간다.".to_owned();
    }
    let ids = found
        .iter()
        .map(|request| {
            format!(
                "{} (HTTP {})",
                request.request_id,
                request
                    .status
                    .map_or_else(|| "…".to_owned(), |status| status.to_string())
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "이 요청의 캡처다. 프로브 도구의 requestId 에는 이 중 하나를 그대로 쓴다(다시 찾지 않는다): {ids}"
    )
}

#[cfg(test)]
mod tests {
    use rever_core::traffic::StoredRequest;

    use super::*;

    #[test]
    fn json_array_with_brackets_in_the_wrong_order_is_none() {
        assert_eq!(json_array("see the list] pages: ["), None);
        assert_eq!(json_array("pages: [1] end"), Some(vec![Value::from(1)]));
    }

    #[test]
    fn every_kind_of_call_is_probed_and_no_static_file() {
        let row = |method: &str, path: &str, kind: &str, mime: &str| {
            let scheme = if kind == "WebSocket" { "wss" } else { "https" };
            CapturedRequest::from(&StoredRequest {
                method: method.to_owned(),
                url: format!("{scheme}://shop.test{path}"),
                resource_type: kind.to_owned(),
                status: Some(200),
                mime_type: Some(mime.to_owned()),
                ..StoredRequest::default()
            })
        };
        let json = "application/json";
        let captured = [
            row("POST", "/contact", "Document", "text/html"),
            row("GET", "/search?q=x", "Document", "text/html"),
            row("GET", "/bill", "Document", "application/pdf"),
            row("GET", "/live", "WebSocket", ""),
            row("GET", "/news", "Other", "text/event-stream"),
            row("GET", "/products.json", "XHR", json),
            row("GET", "/thumb.jpg?url=/a.jpg", "Fetch", "image/jpeg"),
            row("GET", "/pic.jpg?v=https://a.test/a.jpg&t=17", "Fetch", ""),
            row("GET", "/photo.png?file=/a.png", "Document", "image/png"),
            // A page without a query, its files and the browser's question before a call.
            row("GET", "/about", "Document", "text/html"),
            row("GET", "/locales/ko.json", "XHR", json),
            row("GET", "/_next/data/b/home.json", "XHR", json),
            row("GET", "/icons/cart.svg", "XHR", "image/svg+xml"),
            row("GET", "/icons/bag.svg?v=2", "XHR", "image/svg+xml"),
            row("GET", "/logo.png", "Image", "image/png"),
            row("OPTIONS", "/thumb.jpg?url=/a.jpg", "Fetch", ""),
            row("OPTIONS", "/contact", "XHR", ""),
        ];
        let site = scope_key("https://shop.test/").unwrap();
        let mut found = api_endpoints(&captured, &site, usize::MAX);
        found.sort();
        assert_eq!(
            found,
            [
                "GET https://shop.test/bill",
                "GET https://shop.test/news",
                "GET https://shop.test/photo.png?file=/a.png",
                "GET https://shop.test/pic.jpg?v=https://a.test/a.jpg",
                "GET https://shop.test/products.json",
                "GET https://shop.test/search?q=x",
                "GET https://shop.test/thumb.jpg?url=/a.jpg",
                "GET wss://shop.test/live",
                "POST https://shop.test/contact",
            ]
        );
    }
}
