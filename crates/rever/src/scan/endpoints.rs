use std::borrow::Cow;
use std::sync::LazyLock;

use rever_analysis::endpoint_template::{fold_items, is_file_address, is_id};
use rever_core::traffic::{is_plain_mark, only_missing, site_call};
use rever_scope::fence::{self, is_loopback_host};
use rever_scope::scope::{open_to_scan, port_key, scope_key};
use serde_json::Value;

use super::checks::{has_id_param, query_pairs};

// ── Parsers (pure) ───────────────────────────────────────────────────────────

/// Static, non-navigable assets never become page tabs (`NON_PAGE_ASSET`).
pub(super) fn is_non_page_asset(url: &str) -> bool {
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
pub(super) fn json_array(text: &str) -> Option<Vec<Value>> {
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
/// page of the scan. An entry is an address, or an address and the text of the row it stands
/// in: of a list, rows that differ come first ([`varied`]). `wide` is that of [`takes_away`], and
/// what a closed link opens instead is said by [`page_of_link`].
pub fn parse_links(text: &str, site: &str, cap: usize, wide: bool) -> Vec<String> {
    parse_varied_links(text, site, cap, wide).0
}

/// [`parse_links`], and those of them that stand for a kind of row of their list.
pub(super) fn parse_varied_links(
    text: &str,
    site: &str,
    cap: usize,
    wide: bool,
) -> (Vec<String>, Vec<String>) {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in json_array(text).unwrap_or_default() {
        let part = |at: usize| item.get(at).and_then(Value::as_str);
        let Some(url) = item.as_str().or_else(|| part(0)).map(without_anchor) else {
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
        if is_non_page_asset(url) || ends_session(url, part(2)) {
            continue;
        }
        let Some(page) = page_of_link(url, wide) else {
            continue;
        };
        // The page can have a link of its own.
        if page != url && !seen.insert(page.to_string()) {
            continue;
        }
        out.push((page.into_owned(), part(1).unwrap_or_default().to_owned()));
    }
    let (mut links, others) = varied(out);
    links.truncate(cap);
    (links, others)
}

/// Whether a link to `url` that says `text` ends the session, also by its route behind a `#`
/// ([`fence::route_of`]). No scan opens such a link by itself.
pub(super) fn ends_session(url: &str, text: Option<&str>) -> bool {
    fence::signs_out(url)
        || fence::route_of(url).is_some_and(|route| fence::signs_out(route.as_str()))
        || text.is_some_and(fence::says_sign_out)
}

/// Whether the address `url` reads like it takes something away, so that no scan opens a link to
/// it: by the `wide` rule when the request hook goes by that (`ScanRun::holds_wide`), or else by
/// the narrow one. A route behind a `#` always goes by the narrow one, since the hook never sees
/// it. Not on loopback and a lab host: the checks need such pages, and nothing there has to stay.
pub(super) fn takes_away(url: &str, wide: bool) -> bool {
    let rule = match wide {
        true => fence::names_a_deletion,
        false => fence::takes_away,
    };
    let route = || fence::route_of(url).is_some_and(|route| fence::takes_away(route.as_str()));
    !fence::is_disposable(url) && (rule(url) || route())
}

/// The page that a link to `url` opens: `url`, or when [`takes_away`] keeps that closed by the
/// `wide` rule only, the page without what names a deletion. `None` when it opens none. A file is
/// asked for and never opened in a tab, so a link to one stays closed.
pub(super) fn page_of_link(url: &str, wide: bool) -> Option<Cow<'_, str>> {
    if !takes_away(url, wide) {
        return Some(url.into());
    }
    let page = fence::page_without_names(url)?;
    // Its route can still take something away.
    let opens = !takes_away(&page, wide) && open_to_scan(&page) && !is_file_address(&page);
    opens.then(|| page.into())
}

/// Whether `url` would be a page of the scan if [`takes_away`] did not keep it closed.
pub(super) fn stays_closed(url: &str, wide: bool) -> bool {
    takes_away(url, wide) && !is_non_page_asset(url) && open_to_scan(url)
}

/// The links of the site among those of `text` ([`parse_links`]) that end the session.
pub(super) fn parse_ends(text: &str, site: &str) -> Vec<String> {
    links_that(text, site, ends_session)
}

/// The links of the site among those of `text` that only [`stays_closed`] keeps from being pages.
/// One that ends the session is told as that: `/logout?cancel_url=/home`.
pub(super) fn parse_takes(text: &str, site: &str, wide: bool) -> Vec<String> {
    links_that(text, site, |url, text| {
        stays_closed(url, wide) && !ends_session(url, text)
    })
}

/// The links of the site among those of `text` of which `so` is true, by address and text.
fn links_that(text: &str, site: &str, so: impl Fn(&str, Option<&str>) -> bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in json_array(text).unwrap_or_default() {
        let part = |at: usize| item.get(at).and_then(Value::as_str);
        let Some(url) = item.as_str().or_else(|| part(0)).map(without_anchor) else {
            continue;
        };
        if port_key(url).as_deref() == Some(site) && so(url, part(2)) && seen.insert(url.to_owned())
        {
            out.push(url.to_owned());
        }
    }
    out
}

/// Rows of a list that are opened for what is different in them, at most.
pub(super) const KINDS_OF_ROWS: usize = 3;
/// A list has this many rows or more.
const ROWS: usize = 4;

/// The `links`, each with the text of its row, in their order, but of the items of a list
/// first those whose rows have words that other rows share and not all: `paid` and `open` in
/// a list of orders. A page can offer something in one state only. Also the ones after the
/// first of each list, which stand for the other kinds.
fn varied(links: Vec<(String, String)>) -> (Vec<String>, Vec<String>) {
    let folder = |url: &str| {
        let page = url.split('?').next().unwrap_or(url).trim_end_matches('/');
        page.rsplit_once('/').map(|(folder, _)| folder.to_owned())
    };
    let words = |text: &str| -> std::collections::HashSet<String> {
        let words = text.split(|c: char| !c.is_alphanumeric());
        let words = words.filter(|word| word.chars().count() > 1 && word.len() <= 40);
        let words = words.filter(|word| !word.contains(|c: char| c.is_ascii_digit()));
        words.map(str::to_lowercase).collect()
    };
    let mut lists: std::collections::BTreeMap<String, Vec<usize>> = Default::default();
    for (at, (url, text)) in links.iter().enumerate() {
        if let Some(folder) = folder(url).filter(|_| !text.is_empty()) {
            lists.entry(folder).or_default().push(at);
        }
    }
    let mut order: Vec<usize> = (0..links.len()).collect();
    let mut kinds: Vec<usize> = Vec::new();
    for rows in lists.values().filter(|rows| rows.len() >= ROWS) {
        let texts: Vec<_> = rows.iter().map(|at| words(&links[*at].1)).collect();
        let mut shared: std::collections::HashMap<&str, usize> = Default::default();
        for word in texts.iter().flatten() {
            *shared.entry(word).or_default() += 1;
        }
        shared.retain(|_, rows_with| (2..rows.len()).contains(rows_with));
        let mut first: Vec<usize> = Vec::new();
        while first.len() < KINDS_OF_ROWS {
            let new = |row: &usize| -> usize {
                let new = texts[*row]
                    .iter()
                    .filter_map(|word| shared.get(word.as_str()));
                new.sum()
            };
            // The first of those that say the most.
            let best = (0..rows.len()).max_by_key(|row| (new(row), std::cmp::Reverse(*row)));
            let Some(row) = best.filter(|row| new(row) > 0) else {
                break;
            };
            first.push(row);
            shared.retain(|word, _| !texts[row].contains(*word));
        }
        kinds.extend(first.iter().skip(1).map(|row| rows[*row]));
        let rest = (0..rows.len()).filter(|row| !first.contains(row));
        let sorted: Vec<usize> = first.iter().copied().chain(rest).collect();
        for (place, row) in rows.iter().zip(sorted) {
            order[*place] = rows[row];
        }
    }
    let url = |at: usize| links[at].0.clone();
    (
        order.into_iter().map(url).collect(),
        kinds.into_iter().map(url).collect(),
    )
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

pub(super) type EndpointKey = (String, String, Vec<String>);

/// What makes two requests the same thing to probe: the method, the host and
/// path, and the names of the query parameters. The host keeps a front end's
/// `/api/x` on :8080 apart from its API's `/api/x` on :3000. One item of many stands for
/// all of them: each booking a scan makes would be an endpoint with all its checks.
pub(super) fn endpoint_key(method: &str, url: &str) -> EndpointKey {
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
        format!("{host}{}", folded_path(&url)),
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

/// How well a capture stands for its endpoint, the best first: one that succeeded for
/// somebody who is signed in, one that succeeded without a login, one of these that a session
/// of the scan sent to attack it, one with any other answer or none, and a 404, which was
/// about something else.
fn capture_rank(request: &CapturedRequest) -> u8 {
    match request.status {
        Some(200..300) if is_attack(&request.url) => 2,
        Some(200..300) => u8::from(!is_signed_in(request)),
        Some(404) => 4,
        _ => 3,
    }
}

/// Whether the request carries what a login leaves. The checks of a login and of an owner
/// start from it.
pub(super) fn is_signed_in(request: &CapturedRequest) -> bool {
    request.has_cookie || request.authorization.is_some()
}

/// Whether the query of `url` has what an attack is written with. A check that starts from
/// such a request compares its answers with those of the attack.
pub(super) fn is_attack(url: &str) -> bool {
    const MARKS: [&str; 9] = ["'", "\"", "<", "../", "..\\", "{{", "${", "/etc/", "\n"];
    let values = query_pairs(url);
    let marked = |value: &str| MARKS.iter().any(|mark| value.contains(mark));
    values.iter().any(|(_, value)| marked(value))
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

/// The path of `url` with its ids and keys folded: `/orders/:id` for `/orders/7` and for
/// `/orders/SclMCpTqYU8RQiVr`.
pub(super) fn folded_path(url: &str) -> String {
    fold_items(&path_of(url))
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
    /// Its answer never ends: an event stream, or one that was open when its page was left.
    pub endless: bool,
    /// Whether it is a Next.js Server Action: its address is the page's, and the id in its
    /// header names nothing.
    pub server_action: bool,
    /// What became of it when a rule held it.
    pub let_go: rever_core::traffic::LetGo,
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
            endless: request
                .mime_type
                .as_deref()
                .is_some_and(|kind| kind.starts_with("text/event-stream"))
                || request.started_at > 0
                    && request.response_headers.is_some()
                    && request.completed_at.is_none(),
            tab_id: request.tab_id,
            let_go: request.let_go,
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
    fn a_link_that_ends_the_session_is_no_page() {
        let text = serde_json::json!([
            ["https://a.test/orders", "", "Orders"],
            ["https://a.test/account/leave.aspx", "", "Sign out"],
            ["https://a.test/logoff", "", ""],
            "https://a.test/logout?to=/",
            ["https://b.test/logout", "", "Log out"],
        ])
        .to_string();
        let site = port_key("https://a.test").unwrap();
        assert_eq!(
            parse_links(&text, &site, 9, false),
            ["https://a.test/orders"]
        );
        let ends = [
            "https://a.test/account/leave.aspx",
            "https://a.test/logoff",
            "https://a.test/logout?to=/",
        ];
        assert_eq!(parse_ends(&text, &site), ends);
    }

    /// Links that read like they take something away, by the path and by the query.
    const TAKES: [&str; 8] = [
        "/account/delete",
        "/cart/clear",
        "/clear-cart",
        "/orders/7/cancel",
        "/newsletter/unsubscribe?of=7",
        "/list.php?action=delete&id=7",
        "/list.php?mode=del&id=7",
        "/ajax.php?do=clear_cart",
    ];

    #[test]
    fn a_route_behind_a_hash_is_judged_like_a_path_and_an_anchor_is_not() {
        let host = "https://a.test";
        let on = |paths: &[&str]| -> Vec<String> {
            paths.iter().map(|path| format!("{host}{path}")).collect()
        };
        let takes = [
            "/#/account/delete",
            "/#!/cart/clear",
            "/app?x=1#/list?mode=del&id=7",
            "/#/item/del/7",
            // The page without the filter has the route too.
            "/orders?status=cancelled#/account/delete",
        ];
        let ends = ["/#/logout", "/#!/me/sign-out", "/app#/?do=logout"];
        let pages = [
            "/#/orders",
            // No request says it, so no hook holds it.
            "/#/orders?status=cancelled",
            "/#!/weather/clear",
        ];
        let anchors = ["/help#delete-account", "/faq#logout", "/faq2#!delete"];
        let links = [&takes[..], &ends, &pages, &anchors].concat();
        let text = Value::from(on(&links)).to_string();
        let site = port_key(host).unwrap();
        for wide in [false, true] {
            let mut opened = on(&pages);
            opened.extend(on(&["/help", "/faq", "/faq2#!delete"]));
            assert_eq!(parse_links(&text, &site, 99, wide), opened, "{wide}");
            assert_eq!(parse_takes(&text, &site, wide), on(&takes), "{wide}");
        }
        assert_eq!(parse_ends(&text, &site), on(&ends));
        // Nothing on this computer has to stay, but the session.
        let here = |path: &str| format!("http://127.0.0.1:8099{path}");
        assert!(!takes_away(&here("/#/account/delete"), true));
        assert!(ends_session(&here("/#/logout"), None));
    }

    /// A list that names what was taken away.
    const FILTER: &str = "/orders?status=cancelled";

    /// The pages and the links left out of a page of `host` that has [`TAKES`] among others.
    fn read_beside_takes(host: &str, wide: bool) -> (Vec<String>, Vec<String>) {
        let others = [
            "/cart",
            "/weather/clear",
            FILTER,
            "/logout",
            "/logout?cancel_url=/home",
            "/img/delete.png",
            "/help",
        ];
        let links = others.iter().chain(&TAKES);
        let links: Vec<String> = links.map(|path| format!("{host}{path}")).collect();
        let text = Value::from(links).to_string();
        let site = port_key(host).unwrap();
        let pages = parse_links(&text, &site, 99, wide);
        (pages, parse_takes(&text, &site, wide))
    }

    #[test]
    fn a_link_that_reads_like_it_takes_something_away_is_no_page() {
        let host = "https://a.test";
        let on = |paths: &[&str]| paths.iter().map(|path| format!("{host}{path}")).collect();
        let mut pages: Vec<String> = on(&["/cart", "/weather/clear", FILTER, "/help"]);
        let mut left_out: Vec<String> = on(TAKES.as_slice());
        assert_eq!(
            read_beside_takes(host, false),
            (pages.clone(), left_out.clone())
        );
        // The request hook of an exploring scan would hold the page of the filter, so the page
        // without it comes in its place.
        pages[2] = format!("{host}/orders");
        left_out.insert(0, format!("{host}{FILTER}"));
        assert_eq!(read_beside_takes(host, true), (pages, left_out));
    }

    #[test]
    fn a_link_that_only_names_a_deletion_opens_its_page_once() {
        let host = "https://a.test";
        let links = [
            "/index.php?page=orders&status=cancelled",
            "/search?q=cancel",
            "/orders?status=cancelled",
            "/orders",
            "/me",
            "/me?tab=cancel",
            // A file, and one whose path says it too.
            "/orders/export?status=cancelled",
            "/orders/7/cancel?status=cancelled",
        ];
        let links = links.map(|path| format!("{host}{path}"));
        let text = Value::from(links.to_vec()).to_string();
        let read = |wide| parse_links(&text, &port_key(host).unwrap(), 99, wide);
        let pages = ["/index.php?page=orders", "/search", "/orders", "/me"];
        assert_eq!(read(true), pages.map(|path| format!("{host}{path}")));
        assert_eq!(read(false), links[..7]);
    }

    /// The Scope editor can keep a page out by its query, and then the link to it says more.
    #[test]
    fn a_link_that_only_names_a_deletion_opens_no_page_that_the_user_excluded() {
        use rever_scope::scope::set_scan_target;
        use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};
        let _serial = crate::intercept::fence_serial();
        set_scan_target(Some("https://a.test"));
        set_rules(ScopeRules {
            include: Vec::new(),
            exclude: vec!["/ruled-out.php?page=orders".to_owned()],
        });
        let host = "https://a.test/ruled-out.php";
        let of = |page: &str| {
            let link = format!("{host}?status=cancelled&page={page}");
            page_of_link(&link, true).map(Cow::into_owned)
        };
        let pages = [of("orders"), of("team")];
        set_scan_target(None);
        clear_rules();
        assert_eq!(pages, [None, Some(format!("{host}?page=team"))]);
    }

    #[test]
    fn on_loopback_and_a_lab_host_such_a_link_is_a_page() {
        let _lab = crate::scan::lab_hosts_for_test(&["takes.lab-site.test"]);
        for host in ["http://127.0.0.1:8099", "https://takes.lab-site.test"] {
            let (pages, left_out) = read_beside_takes(host, true);
            assert_eq!(pages.len(), 4 + TAKES.len(), "{pages:?}");
            assert!(left_out.is_empty(), "{left_out:?}");
        }
    }

    #[test]
    fn of_a_list_the_rows_that_differ_come_first() {
        let row = |n: usize| match n {
            4 => "Kim 12 refused open order",
            6 => "Lee 40 refused open order",
            7 | 8 => "Roh waiting open order",
            _ => "Park paid order",
        };
        let entry = |n: usize| serde_json::json!([format!("https://a.test/orders/no-{n}"), row(n)]);
        let mut entries: Vec<Value> = vec!["https://a.test/about".into()];
        entries.extend((1..=9).map(entry));
        entries.push("https://a.test/help".into());
        let text = Value::from(entries).to_string();
        let site = port_key("https://a.test").unwrap();
        let (links, kinds) = parse_varied_links(&text, &site, 5, false);
        let page = |name: &str| format!("https://a.test/{name}");
        // Most were paid, then comes one that waits and then one that was refused.
        let first = [
            "about",
            "orders/no-1",
            "orders/no-7",
            "orders/no-4",
            "orders/no-2",
        ];
        assert_eq!(links, first.map(page));
        assert_eq!(kinds, ["orders/no-7", "orders/no-4"].map(page));
        // A few links, or some without a row, stay as they are.
        let plain: Vec<String> = (1..=9).map(|n| page(&format!("orders/no-{n}"))).collect();
        let text = Value::from(plain.clone()).to_string();
        assert_eq!(
            parse_links(&text, &port_key("https://a.test").unwrap(), 20, false),
            plain
        );
    }

    #[test]
    fn json_array_with_brackets_in_the_wrong_order_is_none() {
        assert_eq!(json_array("see the list] pages: ["), None);
        assert_eq!(json_array("pages: [1] end"), Some(vec![Value::from(1)]));
    }

    #[test]
    fn one_item_of_many_stands_for_their_endpoint() {
        let row = |url: &str, status| {
            CapturedRequest::from(&StoredRequest {
                method: "GET".to_owned(),
                url: format!("https://shop.test/api{url}"),
                resource_type: "Fetch".to_owned(),
                status: Some(status),
                mime_type: Some("application/json".to_owned()),
                ..StoredRequest::default()
            })
        };
        // Newest first, as captured. The attacks of a session come after the page's calls.
        let captured = [
            row("/bed/Tq7LmZ0xVb3KdR9w/soil?near=%27%20OR%201=1--", 200),
            row("/bed/x4_NcP-8sHfW2jYv/soil?near=a", 500),
            row("/bed/x4_NcP-8sHfW2jYv/soil?near=b", 200),
            row("/bed/-mE6gU1tQzB5oXrK/soil?near=c", 200),
            row("/hives/7", 200),
            row("/hives/8", 200),
            row("/open-beds", 200),
            row("/open-bugs", 200),
        ];
        let site = scope_key("https://shop.test/").unwrap();
        let found = api_endpoints(&captured, &site, usize::MAX);
        assert_eq!(
            found,
            [
                "GET https://shop.test/api/bed/x4_NcP-8sHfW2jYv/soil?near=b",
                "GET https://shop.test/api/hives/7",
                "GET https://shop.test/api/open-beds",
                "GET https://shop.test/api/open-bugs",
            ]
        );
        assert_eq!(
            folded_path("https://shop.test/api/bed/Tq7LmZ0xVb3KdR9w/soil"),
            "/api/bed/:id/soil"
        );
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
