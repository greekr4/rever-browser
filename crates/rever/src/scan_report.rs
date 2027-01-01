//! The scan's HTML report: the endpoints the scan saw, joined with the Client shelf's
//! structure and handed to `rever_scan_report`. An API scan's endpoints carry the
//! summaries of [`crate::scan_summary`]; a card without one shows the compiler's
//! description in its place.
//!
//! An API scan's report and its export come from the same hosts, [`api_hosts`], one
//! section and one bundle each, so the report's tool names are the ones the exported
//! servers serve.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::panic::{UnwindSafe, catch_unwind};
use std::sync::LazyLock;

use regex::{Captures, Regex};
use rever_analysis::endpoint_template::{fold_items, fold_placeholders, template_path};
use rever_analysis::endpoints::site_of;
use rever_analysis::operation::Operations;
use rever_analysis::source_scan::{
    CommentParam, ID, Pages, SeenCall, SourceEndpoint, SourceFindings, SourceSecret,
    UNKNOWN_METHOD, client_calls, declared_routes, joined_calls, markup_calls, named_operations,
    opened_files, pair_calls, scan_sources, sister_calls, table_calls, worded_calls, wrapped_calls,
};
use rever_api_export::bundle::{ApiBundle, Auth, SentWith, credentials_sent, swept};
use rever_cli_spec::cli_spec::{CliData, Record, describe_cli, looks_like_value};
use rever_cli_spec::shelf::{MAX_ENDPOINTS, ShelfEndpoint, ShelfSite};
use rever_core::address::normalize_address;
use rever_core::call_kind::{CallKind, call_kind};
use rever_core::secret_scan::{
    PII_PATTERNS, SECRET_PATTERNS, is_sensitive_field, scan_request, without_key_bodies,
};
use rever_core::sweep::{ABSENT_MARKER, is_sweep_path};
pub(crate) use rever_core::traffic::hidden_report_endpoint as hidden_endpoint;
#[cfg(test)]
use rever_core::traffic::{ListFilter, TrafficStore};
use rever_core::traffic::{StoredRequest, only_missing};
use rever_scan_report::{EndpointRow, ReportInput, ReportKind, ReportMeta, SOURCE_MAP};
use rever_scope::fence;
use rever_tools_browser::explore_ledger::Unpressed;
use rever_tools_redteam::findings::Finding;
use rever_ui_apimap::api_map_panel::{ApiEndpoint, host_of};

use crate::scan::originals::Originals;
use crate::scan_summary::Summaries;
use rever_ui_kit::i18n::Lang;

/// The header of the report. `target` is what was typed into the dialog.
pub(crate) fn report_meta(
    target: &str,
    intensity: &str,
    pages: u32,
    duration_secs: u32,
    fenced: bool,
    now_ms: u64,
) -> ReportMeta {
    // `2026-12-09T06:42:30.000Z` as `2026-12-09 06:42 UTC`.
    let generated_at = rever_core::time::to_iso_string(now_ms)
        .and_then(|iso| iso.get(..16).map(|minutes| minutes.replace('T', " ")))
        .map_or_else(String::new, |minutes| format!("{minutes} UTC"));
    ReportMeta {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        target: target_host(target),
        generated_at,
        // The dialog's labels for the scan's levels.
        intensity: match intensity {
            "readonly" => "Recon",
            "probe" => "Access",
            "full" => "Red Team",
            other => other,
        }
        .to_owned(),
        pages: pages as usize,
        duration_secs: duration_secs.into(),
        fenced,
        model: None,
        summary_model: None,
    }
}

/// The host and port of what was typed into the dialog, or the text as it is.
fn target_host(target: &str) -> String {
    let url = url::Url::parse(&normalize_address(target)).ok();
    let host = url.as_ref().and_then(|url| {
        let host = url.host_str()?;
        Some(match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        })
    });
    host.unwrap_or_else(|| target.to_owned())
}

/// The report's input. `seen` is the scan's map: what its pages called, and what the
/// checks ran on. Only endpoints of the target's site are kept (a scanned page can call
/// third parties). When the scan saw none, which happens when the capture
/// was cleared while it ran, the shelf's entry for the target's origin stands in.
/// An address that only answered 404 is left out, unless `captured`, the calls of every
/// tab, has another answer: the scan guessed `/orders/1` and `/orders/7` is there.
pub(crate) fn report_input(
    meta: ReportMeta,
    target: &str,
    seen: &[ApiEndpoint],
    captured: &[ApiEndpoint],
    shelf: &[ShelfSite],
    findings: Vec<Finding>,
    findings_markdown: String,
) -> ReportInput {
    let target = normalize_address(target);
    let site = site_of(&target).filter(|site| !site.is_empty());
    let of_site: Vec<&ApiEndpoint> = seen
        .iter()
        .filter(|ep| site.is_some() && site_of(&ep.origin) == site)
        .collect();
    let there = |ep: &ApiEndpoint| {
        !only_missing(&ep.statuses)
            || captured
                .iter()
                .any(|known| known.key == ep.key && !only_missing(&known.statuses))
    };
    let mut endpoints: Vec<EndpointRow> = of_site
        .iter()
        .filter(|ep| there(ep))
        .map(|ep| {
            let shelf = joined(shelf, ep).cloned();
            // The scan can know a call by its address only, and not that it streams.
            let known = shelf.as_ref().map(|it| it.command.kind).unwrap_or_default();
            EndpointRow {
                host: host_of(ep),
                method: ep.method.clone(),
                path: ep.path.clone(),
                kind: ep.kind.max(known),
                calls: ep.count,
                statuses: ep.statuses.clone(),
                shelf,
                summary: None,
                named_in: None,
                earlier_session: false,
                framework: false,
                params: Vec::new(),
            }
        })
        .collect();
    if of_site.is_empty() {
        endpoints = shelf_rows(shelf, &target);
    }
    endpoints.retain(|ep| !hidden_endpoint(ep.kind, &ep.method, &ep.path));
    ReportInput {
        meta,
        endpoints,
        findings,
        findings_markdown,
        summary_missing: None,
        kind: ReportKind::RedTeam,
        source: None,
        notes: Vec::new(),
        framework_label: String::new(),
        sent: None,
        credentials: None,
        notice: None,
        analysis: Default::default(),
    }
}

/// The kind of a row that is an API call. A JSONP script is a plain call.
pub(crate) fn kind_of(row: &StoredRequest) -> CallKind {
    call_kind(row).unwrap_or_default()
}

/// Resolve each raw call or map path to one command. An exact path wins,
/// followed by the most specific matching template (including its suffix).
pub(crate) fn command_for<'a>(
    site: &'a ShelfSite,
    method: &str,
    path: &str,
) -> Option<&'a ShelfEndpoint> {
    let methods = site
        .endpoints
        .iter()
        .filter(|e| e.command.method.eq_ignore_ascii_case(method));
    if let Some(exact) = methods.clone().find(|e| e.command.path == path) {
        return Some(exact);
    }
    methods
        .filter(|e| {
            let mut actual = path.split('/');
            e.command.path.split('/').enumerate().all(|(i, t)| {
                actual.next().is_some_and(|p| {
                    t == p
                        || slot(t).is_some_and(|(_, suffix)| {
                            p.strip_suffix(suffix).is_some_and(|value| {
                                value == ":id"
                                    || looks_like_value(value)
                                    || site.numbered_members.iter().any(|(name, at, member)| {
                                        name == &e.command.name && *at == i && member == p
                                    })
                            })
                        })
                })
            }) && actual.next().is_none()
        })
        .max_by_key(|e| {
            e.command
                .path
                .split('/')
                .fold((0, 0), |(fixed, bytes), segment| match slot(segment) {
                    None => (fixed + 1, bytes),
                    Some((_, suffix)) => (fixed, bytes + suffix.len()),
                })
        })
}

/// A path slot's name and its required suffix, e.g. {id0}.json.
pub(crate) fn slot(segment: &str) -> Option<(&str, &str)> {
    let (name, suffix) = segment.strip_prefix('{')?.split_once('}')?;
    Some((name, suffix))
}

fn joined<'a>(shelf: &'a [ShelfSite], ep: &ApiEndpoint) -> Option<&'a ShelfEndpoint> {
    let site = shelf.iter().find(|site| site.base_url == ep.origin)?;
    command_for(site, &ep.method, &ep.path)
}

fn shelf_rows(shelf: &[ShelfSite], target: &str) -> Vec<EndpointRow> {
    let Some(origin) = url::Url::parse(target)
        .ok()
        .map(|url| url.origin().ascii_serialization())
    else {
        return Vec::new();
    };
    let Some(site) = shelf.iter().find(|site| site.base_url == origin) else {
        return Vec::new();
    };
    let rows = site.endpoints.iter().map(|e| EndpointRow {
        host: site.title.clone(),
        method: e.command.method.clone(),
        path: e.command.path.clone(),
        kind: e.command.kind,
        calls: e.calls as usize,
        statuses: Some(e.last_status).filter(|s| *s > 0).into_iter().collect(),
        shelf: Some(e.clone()),
        summary: None,
        named_in: None,
        earlier_session: false,
        framework: false,
        params: Vec::new(),
    });
    rows.collect()
}

/// Why a host has a section of its own in an API scan's map, report and export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// A host of the scan target's site ([`same_site`]): the only hosts whose export
    /// carries the user's sign-in.
    SameSite,
    /// A host of another domain whose calls carried the site's own credential
    /// ([`SiteCalls::carries_site_key`]): the site's API on a host of its own.
    CalledAsApi,
}

/// A host with a section: its shelf site as an API scan reads it ([`api_shelf`]).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ApiHost {
    pub(crate) site: ShelfSite,
    pub(crate) why: Why,
    /// Commands observed in the scan's own tabs when building the two reports.
    pub(crate) observed: Option<HashSet<String>>,
    /// Endpoints seen on this host without an exportable command, including
    /// those added only to build report tables.
    pub(crate) uncommanded: usize,
}

impl ApiHost {
    fn earlier(&self, endpoint: &ShelfEndpoint, since: u64) -> bool {
        self.observed.as_ref().map_or_else(
            || earlier_session(endpoint, since),
            |called| !called.contains(&endpoint.command.name),
        )
    }
}

/// The hosts an API scan's pages called.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ApiHosts {
    /// The hosts with a section, the most endpoints first.
    pub(crate) full: Vec<ApiHost>,
    /// Every other host, by name, with its endpoint count, the most first.
    pub(crate) others: Vec<(String, usize)>,
}

/// Complete only the report's copy of the shelf. The Client may not have
/// refreshed at all before a call left the live capture.
pub(crate) fn report_hosts(
    mut shelf: Vec<ShelfSite>,
    seen: &[ApiEndpoint],
    calls: &SiteCalls,
    target: &str,
    captured: &[StoredRequest],
) -> ApiHosts {
    let samples: HashSet<_> = captured
        .iter()
        .filter(|r| {
            rever_api_export::capture::is_api_call(r)
                && !hidden_endpoint(kind_of(r), &r.method, &r.url)
        })
        .filter_map(rever_analysis::endpoints::endpoint_key)
        .collect();
    for ep in seen {
        if !samples.contains(&ep.key)
            || joined(&shelf, ep).is_some()
            || (!same_site(target, &ep.origin) && !calls.carries_site_key(&ep.origin))
        {
            continue;
        }
        let site = match shelf.iter_mut().find(|s| s.base_url == ep.origin) {
            Some(site) => site,
            None => {
                shelf.push(ShelfSite::new(&ep.origin, ep.last_seen));
                shelf.last_mut().unwrap()
            }
        };
        site.endpoints.push(ShelfEndpoint::report_only(
            &ep.method,
            &ep.path,
            ep.kind,
            ep.last_seen,
        ));
    }
    api_hosts(&shelf, seen, calls, target)
}

/// The hosts of an API scan of `target`, only those the pages of the target's site
/// called (`calls`). A shelf site (`shelf` as [`api_shelf`] reads it) of the target's
/// site gets a section. A host of another domain gets one only when its calls carried
/// the site's own credential ([`SiteCalls::carries_site_key`]) and then with only the
/// endpoints the pages called. Every other host the pages called is listed by name. A
/// host the pages never called (the user's other browsing, which the shelf and the
/// capture hold too) is not in it at all.
pub(crate) fn api_hosts(
    shelf: &[ShelfSite],
    seen: &[ApiEndpoint],
    calls: &SiteCalls,
    target: &str,
) -> ApiHosts {
    let used: Vec<&ShelfSite> = shelf.iter().filter(|s| !s.endpoints.is_empty()).collect();
    let mut hosts = ApiHosts::default();
    let unjoined = |site: &ShelfSite, ep: &ApiEndpoint| {
        ep.origin == site.base_url
            && joined(std::slice::from_ref(site), ep).is_none_or(|e| e.report_only)
    };
    for site in &used {
        let called = calls.origin_called(&site.base_url);
        if same_site(target, &site.base_url) {
            // A host of the site the pages never called is the user's older browsing,
            // or on the user's own machine another project.
            if !own_origin(target, &site.base_url) && !called {
                continue;
            }
            hosts.full.push(ApiHost {
                site: (*site).clone(),
                observed: None,
                why: Why::SameSite,
                uncommanded: seen.iter().filter(|ep| unjoined(site, ep)).count(),
            });
            continue;
        }
        if !called {
            continue;
        }
        let site = ShelfSite {
            endpoints: site
                .endpoints
                .iter()
                .filter(|e| calls.shelf_called(site, e))
                .cloned()
                .collect(),
            ..(*site).clone()
        };
        if site.endpoints.is_empty() {
            // Called, but by none of the shelf's endpoints: listed by what was called.
            continue;
        }
        if calls.carries_site_key(&site.base_url) {
            let uncommanded = seen
                .iter()
                .filter(|ep| unjoined(&site, ep) && calls.called(&ep.method, &ep.origin, &ep.path))
                .count();
            hosts.full.push(ApiHost {
                site,
                observed: None,
                why: Why::CalledAsApi,
                uncommanded,
            });
        } else {
            hosts
                .others
                .push((site.title.clone(), site.endpoints.len()));
        }
    }
    // What the map saw of a host of the site the shelf holds nothing of.
    let listed = |origin: &str| {
        hosts.full.iter().any(|host| host.site.base_url == origin)
            || used
                .iter()
                .any(|site| site.base_url == origin && same_site(target, origin))
    };
    let mut others: Vec<(String, usize)> = Vec::new();
    let mut count =
        |host: String, n: usize| match others.iter_mut().find(|(known, _)| *known == host) {
            Some((_, count)) => *count += n,
            None => others.push((host, n)),
        };
    for ep in seen.iter().filter(|ep| {
        same_site(target, &ep.origin)
            && (own_origin(target, &ep.origin) || calls.origin_called(&ep.origin))
            && !listed(&ep.origin)
    }) {
        count(host_of(ep), 1);
    }
    // What the pages called of another domain that has no section and no line yet.
    let named: Vec<String> = hosts.others.iter().map(|(host, _)| host.clone()).collect();
    for (origin, n) in calls.other_origins() {
        let host = origin
            .split_once("://")
            .map_or(origin, |(_, host)| host)
            .to_owned();
        if !listed(origin) && !named.contains(&host) {
            count(host, n);
        }
    }
    hosts.others.extend(others);
    // Stable: equals keep the shelf's order.
    hosts
        .full
        .sort_by_key(|host| Reverse(host.site.endpoints.len()));
    hosts.others.sort_by_key(|(_, count)| Reverse(*count));
    hosts
}

/// What the pages of an API scan's target site called, read from the capture while the
/// scan runs ([`Self::read`]): the capture keeps only its newest rows, so the report
/// cannot read them at the end. A call is the site's ([`site_call`]) when it went to a
/// host of the site, came from one of the scan's tabs during the scan, or carried an
/// Origin or Referer of the site. Credential values are kept as hashes, only to tell
/// whether another domain got the site's own key, and never shown.
#[derive(Clone, Debug, Default)]
pub(crate) struct SiteCalls {
    /// Request ids already read.
    read: HashSet<String>,
    /// Per origin, each `METHOD path` called, the path as the map writes it.
    called: std::collections::BTreeMap<String, HashSet<String>>,
    /// Hashes of the credential values the pages sent to hosts of the site.
    site_keys: HashSet<u64>,
    /// Per origin of another domain, hashes of the credential values its calls carried.
    other_keys: std::collections::HashMap<String, HashSet<u64>>,
    /// What the answered calls did at an address that takes many operations.
    pub(crate) operations: Operations,
    /// The answered requests that [`Self::note_file`] had.
    files_read: HashSet<String>,
    /// The folders that scripts came from, each with its origin.
    script_folders: HashSet<(String, String)>,
    /// The queries that scripts were asked for with, each with its origin: the version of a build.
    script_queries: HashSet<(String, String)>,
    /// The files with data that were asked for as a file is and served as one ([`served_as_file`]),
    /// by origin and path, with the hash of what they hold and the query that a script has to have
    /// too. `None` for one that had parameters, changed or came like the answer of a program.
    data_files: std::collections::HashMap<(String, String), Option<(u64, String)>>,
    /// What the scan fetched itself, by origin and path, and how often ([`Self::fetched`]).
    fetched: std::collections::HashMap<(String, String), usize>,
    /// How often scripts asked for each address, those of the scan among them.
    asked: std::collections::HashMap<(String, String), usize>,
    /// The scripts that a page loaded as such, by origin and path.
    page_scripts: HashSet<(String, String)>,
    /// The calls of the site that an earlier session saw: method, origin and path. A sign in is
    /// often one.
    pub(crate) earlier: Vec<(String, String, String)>,
    /// What the source maps of the site's scripts gave.
    pub(crate) originals: Originals,
}

/// The endings of files that a page offers to take home.
const OFFERED: [&str; 5] = [".csv", ".pdf", ".tsv", ".xlsx", ".zip"];

/// The folder of a path: `/ui/screens/` of `/ui/screens/a.js`.
fn folder_of(path: &str) -> &str {
    path.rsplit_once('/')
        .map_or("", |(folder, _)| &path[..=folder.len()])
}

/// Whether the server sent the answer of `row` the way it sends a file: with the time the file was
/// changed, or for a cache to keep. A program that writes an answer for somebody says neither, or
/// it says that nobody else may have it.
///
/// Markup that a cache may keep for a while can be either. It is a file of the build when a script
/// was asked for with the same version, so `Some` has the query that a script needs too, and
/// nothing where the answer says enough. Data with a version stays an answer.
fn served_as_file(row: &StoredRequest) -> Option<&str> {
    let header = |wanted: &str| {
        let mut headers = row.response_headers.iter().flatten();
        let found = headers.find(|(name, _)| name.eq_ignore_ascii_case(wanted));
        found.map(|(_, value)| value.to_ascii_lowercase())
    };
    let cache = header("cache-control").unwrap_or_default();
    let own = ["private", "no-store", "no-cache"];
    if header("set-cookie").is_some() || own.iter().any(|word| cache.contains(word)) {
        return None;
    }
    if header("last-modified").is_some() || cache.contains("immutable") {
        return Some("");
    }
    let kept = cache.contains("max-age=") && !cache.contains("max-age=0");
    let markup = row.response_body.as_deref()?.trim_start().starts_with('<');
    let (_, query) = row.url.split_once('?')?;
    (kept && markup && !query.is_empty()).then_some(query)
}

impl SiteCalls {
    /// Keep what the answered `row` says about the files of the site ([`Self::is_file`]).
    fn note_file(&mut self, row: &StoredRequest) {
        if is_script_file(row) {
            if let Ok(url) = url::Url::parse(&row.url) {
                let origin = url.origin().ascii_serialization();
                let query = url.query().unwrap_or_default().to_owned();
                self.script_queries.insert((origin.clone(), query));
                if row.resource_type == "Script" {
                    let file = (origin.clone(), url.path().to_owned());
                    self.page_scripts.insert(file);
                }
                self.script_folders
                    .insert((origin, folder_of(url.path()).to_owned()));
            }
            return;
        }
        let Some((origin, path)) = rever_analysis::endpoints::endpoint_parts(row) else {
            return;
        };
        let name = path.to_ascii_lowercase();
        let data = [".json", ".txt", ".xml", ".html", ".htm"];
        let mut data = data.iter().chain(&OFFERED);
        // The browser has what a 304 stands for.
        if !data.any(|ending| name.ends_with(ending)) || row.status == Some(304) {
            return;
        }
        // A number or a time behind it only keeps the browser from taking an old one.
        let fresh = |value: &str| value.len() > 3 && value.bytes().all(|b| b.is_ascii_digit());
        let query = url::Url::parse(&row.url).ok();
        let query = query.is_some_and(|url| url.query_pairs().any(|(_, value)| !fresh(&value)));
        let plain = row.method.eq_ignore_ascii_case("GET")
            && !query
            && row.status.is_none_or(|status| status == 200);
        let body = Some(row.response_body.as_deref().unwrap_or_default());
        let holds = body.map(|body| {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            body.hash(&mut hasher);
            hasher.finish()
        });
        let file = (origin, path);
        let proof = served_as_file(row).filter(|_| plain).map(str::to_owned);
        let now = holds.zip(proof);
        let known = self.data_files.get(&file);
        let same = known.is_none_or(|known| known.is_some() && *known == now);
        self.data_files.insert(file, now.filter(|_| same));
    }

    /// Whether `file` (its origin and its path) held the same each time and came as a file.
    fn is_data_file(&self, file: &(String, String)) -> bool {
        let known = self.data_files.get(file).and_then(Option::as_ref);
        known.is_some_and(|(_, query)| {
            let of_script = (file.0.clone(), query.clone());
            query.is_empty() || self.script_queries.contains(&of_script)
        })
    }

    /// The scan fetched `urls` itself, to read them: no page of the site asked for them.
    pub(crate) fn fetched(&mut self, urls: &[String]) {
        let places = urls.iter().filter_map(|url| {
            let url = url::Url::parse(url).ok()?;
            Some((url.origin().ascii_serialization(), url.path().to_owned()))
        });
        for place in places {
            *self.fetched.entry(place).or_default() += 1;
        }
    }

    /// Whether the scan alone fetched `file` (its origin and its path). A page that asked for it as
    /// well made a call.
    fn only_fetched(&self, file: &(String, String)) -> bool {
        let own = self.fetched.get(file).copied().unwrap_or_default();
        own > 0 && self.asked.get(file).copied().unwrap_or_default() <= own
    }

    /// Whether the scan alone fetched the script at `url`: no page loaded it.
    pub(crate) fn unloaded(&self, url: &str) -> bool {
        // An inline script has the address of its page.
        let file = url::Url::parse(url).ok();
        let file = file.filter(|url| url.fragment().is_none());
        file.is_some_and(|url| {
            let file = (url.origin().ascii_serialization(), url.path().to_owned());
            self.only_fetched(&file) && !self.page_scripts.contains(&file)
        })
    }

    /// Whether the call is no call and only fetched a file of the site: one with data beside
    /// its scripts, or above them, that holds the same each time and takes no parameters: the
    /// `default_typedef.xml` of Nexacro, `/locales/en/translation.json` of i18next. Where the
    /// scripts have a top folder with no call in it, all of it is theirs. A name and a folder prove
    /// nothing, `/admin/users.json` above `/admin/js/app.js` is a call: the server has to send it as
    /// it sends files ([`served_as_file`]).
    pub(crate) fn is_file(&self, method: &str, origin: &str, path: &str) -> bool {
        let file = (origin.to_owned(), path.to_owned());
        if method.eq_ignore_ascii_case("GET") && self.only_fetched(&file) {
            return true;
        }
        let folder = folder_of(path);
        let top = |path: &str| path.split('/').nth(1).unwrap_or_default().to_owned();
        let calls = || {
            let called = self.called.get(origin).into_iter().flatten();
            let mut called = called.filter_map(|call| call.split_once(' '));
            called.any(|(_, other)| {
                let file = (origin.to_owned(), other.to_owned());
                top(other) == top(path) && !self.is_data_file(&file)
            })
        };
        // One to take home is made by a call elsewhere.
        let name = path.to_ascii_lowercase();
        let offered = OFFERED.iter().any(|ending| name.ends_with(ending));
        let beside = |scripts: &str| {
            scripts.starts_with(folder) || !offered && top(scripts) == top(folder) && !calls()
        };
        // `row.4f9a01c2.html`: the build of the scripts made it.
        let of_build = |part: &str| {
            let has = |is: fn(&char) -> bool| part.chars().any(|c| is(&c));
            part.len() > 5 && has(char::is_ascii_digit) && has(char::is_ascii_alphabetic)
        };
        let last = name.rsplit('/').next().unwrap_or(&name);
        let parts: Vec<&str> = last.split('.').collect();
        let built = parts.len() > 2 && parts[1..parts.len() - 1].iter().any(|part| of_build(part));
        // `prices-295c4f7b.csv`.
        let stem = parts.first().copied().unwrap_or_default();
        let hash = stem.rsplit(['-', '_']).next();
        let hashed = hash.is_some_and(|hash| {
            let long = hash.len() > 7 && hash.len() < stem.len();
            long && of_build(hash) && hash.bytes().all(|b| b.is_ascii_hexdigit())
        });
        method.eq_ignore_ascii_case("GET")
            && folder.len() > 1
            && self.is_data_file(&file)
            && (built && !offered
                || hashed
                || self
                    .script_folders
                    .iter()
                    .any(|(of, scripts)| of == origin && beside(scripts)))
    }

    /// [`Self::is_file`] for a path of the shelf, which has `{id0}` for the names of several files:
    /// `/static/parts/{id0}.html`.
    pub(crate) fn is_file_on_shelf(&self, method: &str, base_url: &str, path: &str) -> bool {
        self.is_file(method, base_url, path)
            || self.has_only_files(method, &format!("{base_url}{}", fold_placeholders(path)))
    }

    /// Whether all that was fetched at `url`, where `{id}` stands for any part, are files of the
    /// site: `/static/parts/{id}`.
    fn has_only_files(&self, method: &str, url: &str) -> bool {
        let Ok(parsed) = url::Url::parse(&url.replace(ID, "%7Bid%7D")) else {
            return false;
        };
        let origin = parsed.origin().ascii_serialization();
        let path = parsed.path().replace("%7Bid%7D", ID);
        let fits = |other: &str| {
            let (a, b) = (path.split('/'), other.split('/'));
            let ends = |a: &str, b: &str| a.strip_prefix(ID).is_some_and(|end| b.ends_with(end));
            a.clone().count() == b.clone().count() && a.zip(b).all(|(a, b)| a == b || ends(a, b))
        };
        let of_it = self
            .data_files
            .keys()
            .filter(|(of, other)| *of == origin && fits(other));
        let mut of_it = of_it.peekable();
        path.contains(ID)
            && of_it.peek().is_some()
            && of_it.all(|(_, other)| self.is_file(method, &origin, other))
    }

    /// Reads the rows of the capture not read before: what the pages of `target`'s
    /// site called, for a scan that started at `since` in the tabs `tabs`.
    /// Returns whether another path or origin entered the scope.
    pub(crate) fn read<'a>(
        &mut self,
        rows: impl IntoIterator<Item = &'a StoredRequest>,
        target: &str,
        since: u64,
        tabs: &HashSet<u64>,
    ) -> bool {
        let mut scope_changed = false;
        let rows: Vec<&StoredRequest> = rows.into_iter().collect();
        // The capture's ring holds every row it will ever hand back: an id that left it
        // never comes again.
        let present: HashSet<&str> = rows.iter().map(|row| row.request_id.as_str()).collect();
        self.read.retain(|id| present.contains(id.as_str()));
        self.files_read.retain(|id| present.contains(id.as_str()));
        for row in rows {
            // Also one that the site asked for before the scan began.
            if row.completed_at.is_some() && self.files_read.insert(row.request_id.clone()) {
                self.note_file(row);
                if row.method.eq_ignore_ascii_case("GET")
                    && row.resource_type != "Document"
                    && let Ok(url) = url::Url::parse(&row.url)
                {
                    let place = (url.origin().ascii_serialization(), url.path().to_owned());
                    *self.asked.entry(place).or_default() += 1;
                }
            }
            if !self.read.insert(row.request_id.clone()) || !site_call(row, target, since, tabs) {
                continue;
            }
            let Some((origin, path)) = rever_analysis::endpoints::endpoint_parts(row) else {
                continue;
            };
            let method = row.method.to_ascii_uppercase();
            scope_changed |= self
                .called
                .entry(origin.clone())
                .or_default()
                .insert(format!("{method} {path}"));
            let keys = credential_hashes(row);
            if same_site(target, &origin) {
                self.site_keys.extend(keys);
            } else {
                self.other_keys.entry(origin).or_default().extend(keys);
            }
        }
        scope_changed
    }

    /// Even a call too large to retain proves that a scan tab used its origin.
    pub(crate) fn include_scan_map(&mut self, endpoints: &[ApiEndpoint]) {
        for ep in endpoints {
            self.called
                .entry(ep.origin.clone())
                .or_default()
                .insert(format!("{} {}", ep.method.to_ascii_uppercase(), ep.path));
        }
    }

    /// Whether the pages called `origin`.
    pub(crate) fn origin_called(&self, origin: &str) -> bool {
        self.called.contains_key(origin)
    }

    /// Whether the pages called `method` `path` on `origin`, the path as the map writes it.
    fn called(&self, method: &str, origin: &str, path: &str) -> bool {
        self.called.get(origin).is_some_and(|called| {
            called.contains(&format!("{} {path}", method.to_ascii_uppercase()))
        })
    }

    fn shelf_called(&self, site: &ShelfSite, endpoint: &ShelfEndpoint) -> bool {
        self.called.get(&site.base_url).is_some_and(|called| {
            called.iter().any(|key| {
                key.split_once(' ').is_some_and(|(method, path)| {
                    command_for(site, method, path).is_some_and(|e| std::ptr::eq(e, endpoint))
                })
            })
        })
    }

    /// Whether a call to `origin` carried a credential value the pages also sent to a
    /// host of the site: the site's API on another domain, and not a third party with a
    /// key of its own.
    fn carries_site_key(&self, origin: &str) -> bool {
        self.other_keys
            .get(origin)
            .is_some_and(|keys| !keys.is_disjoint(&self.site_keys))
    }

    /// Each origin of another domain the pages called, with its `METHOD path` count.
    fn other_origins(&self) -> impl Iterator<Item = (&str, usize)> {
        self.called
            .iter()
            .filter(|(origin, _)| self.other_keys.contains_key(*origin))
            .map(|(origin, called)| (origin.as_str(), called.len()))
    }
}

/// Whether `row` is a call of the pages of `target`'s site, for an API scan that started
/// at `since` in the tabs `tabs` (the capture's tab ids): it went to a host of the site
/// ([`of_site`]), it came from one of the scan's tabs during the scan, or its Origin or
/// Referer is of the site. A call the capture still holds from before the scan counts by
/// the same rule. The user's other tabs call other sites, and those calls are not the
/// scan's.
pub(crate) fn site_call(
    row: &StoredRequest,
    target: &str,
    since: u64,
    tabs: &HashSet<u64>,
) -> bool {
    of_site(target, &row.url)
        || (row.started_at >= since && row.tab_id.is_some_and(|tab| tabs.contains(&tab)))
        || ["origin", "referer"]
            .iter()
            .any(|name| header(row, name).is_some_and(|value| of_site(target, value)))
}

/// The origin of the scan target `target` (what was typed into the dialog).
fn target_origin(target: &str) -> Option<String> {
    url::Url::parse(&normalize_address(target))
        .ok()
        .map(|url| url.origin().ascii_serialization())
}

/// Whether `url` is of the scan target's own origin.
fn own_origin(target: &str, url: &str) -> bool {
    let origin = url::Url::parse(url)
        .ok()
        .map(|url| url.origin().ascii_serialization());
    origin.is_some() && origin == target_origin(target)
}

/// Whether `url` is of an origin of the scan: the target's own, or one its pages called
/// ([`SiteCalls`]). A host of the site the pages never called (an old subdomain, or on a
/// local target another project's port) is not.
fn scan_origin(target: &str, calls: &SiteCalls, url: &str) -> bool {
    own_origin(target, url)
        || url::Url::parse(url)
            .is_ok_and(|url| calls.origin_called(&url.origin().ascii_serialization()))
}

/// Whether `url` is of the target's site as [`site_call`] reads it: [`same_site`], but
/// for a target on the user's own machine only its own origin, because [`same_site`]
/// folds every local port into one site and the other ports are the user's other
/// projects. A page on one port and its API on another stay together through the tab
/// clause of [`site_call`].
fn of_site(target: &str, url: &str) -> bool {
    let local = url::Url::parse(&normalize_address(target))
        .ok()
        .and_then(|url| url.host_str().map(site_of_host))
        .is_some_and(|site| site == "localhost");
    if local {
        own_origin(target, url)
    } else {
        same_site(target, url)
    }
}

/// Which seen endpoints (`seen`, the scan's map of the whole capture) an API scan of
/// `target` reports: those of the target's own origin, of another host of its site the
/// pages called, and of another domain only the paths the pages called.
pub(crate) fn scope_seen(
    seen: Vec<ApiEndpoint>,
    calls: &SiteCalls,
    target: &str,
) -> Vec<ApiEndpoint> {
    seen.into_iter()
        .filter(|ep| in_scope(ep, calls, target))
        .collect()
}

pub(crate) fn in_scope(ep: &ApiEndpoint, calls: &SiteCalls, target: &str) -> bool {
    !calls.is_file(&ep.method, &ep.origin, &ep.path)
        && (own_origin(target, &ep.origin)
            || (same_site(target, &ep.origin) && calls.origin_called(&ep.origin))
            || calls.called(&ep.method, &ep.origin, &ep.path))
}

/// Hashes of the credential values `row` sent: an Authorization header, or an API key
/// header (`x-api-key`, `apikey` and the like). A cookie is not one: a browser sends a
/// cookie to any host that set it.
fn credential_hashes(row: &StoredRequest) -> Vec<u64> {
    use std::hash::{Hash, Hasher};
    row.request_headers
        .iter()
        .flatten()
        .filter(|(name, value)| {
            let name = name.to_ascii_lowercase();
            // A logged-out page sends "Bearer null" and the like to any host.
            let token = value.rsplit(' ').next().unwrap_or_default();
            crate::scan_credentials::real_value(token)
                && (name == "authorization"
                    || name.contains("api-key")
                    || name.contains("apikey")
                    || name.contains("api_key"))
        })
        .map(|(_, value)| {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            value.hash(&mut hasher);
            hasher.finish()
        })
        .collect()
}

/// Shared hosting suffixes the public suffix list Servo 0.9.0 bakes in lacks: each name
/// under one is another customer's site, as under the list's own github.io or
/// herokuapp.com. The longest suffix a host ends with counts, so a Railway tenant of
/// up.railway.app is not the site up.railway.app.
const SHARED_HOSTING: [&str; 13] = [
    "amplifyapp.com",
    "deno.dev",
    "fly.dev",
    "myshopify.com",
    "netlify.app",
    "ngrok-free.app",
    "ngrok.app",
    "pages.dev",
    "railway.app",
    "replit.app",
    "surge.sh",
    "up.railway.app",
    "vercel.app",
];

/// The site of `host`: its registrable domain by Servo's public suffix list and
/// [`SHARED_HOSTING`], so a tenant of myapp.vercel.app or of user.github.io is a site of
/// its own. The user's own machine (localhost, 127.0.0.0/8 and [::1]) is one site.
/// Another IP address, a one label host and a public suffix are their own site. A port
/// never counts.
fn site_of_host(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let ip = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>();
    if host == "localhost" || ip.as_ref().is_ok_and(std::net::IpAddr::is_loopback) {
        return "localhost".to_owned();
    }
    if ip.is_ok() || !host.contains('.') {
        return host;
    }
    if let Some(suffix) = SHARED_HOSTING
        .iter()
        .filter(|suffix| host.ends_with(&format!(".{suffix}")))
        .max_by_key(|suffix| suffix.len())
    {
        let tenant = host[..host.len() - suffix.len() - 1]
            .rsplit('.')
            .next()
            .unwrap_or_default();
        return format!("{tenant}.{suffix}");
    }
    let mut rest = host.as_str();
    loop {
        if servo::is_reg_domain(rest) {
            return rest.to_owned();
        }
        match rest.split_once('.') {
            Some((_, next)) if next.contains('.') => rest = next,
            _ => return host,
        }
    }
}

/// Whether the origin `origin` is of the site of the scan target `target` (what was
/// typed into the dialog), by [`site_of_host`]: a host of a section labelled as the
/// target's site, and the only hosts an export gives the user's sign-in.
pub(crate) fn same_site(target: &str, origin: &str) -> bool {
    let host = |url: &str| {
        url::Url::parse(url)
            .ok()
            .and_then(|url| url.host_str().map(site_of_host))
            .filter(|site| !site.is_empty())
    };
    let target = host(&normalize_address(target));
    target.is_some() && host(origin) == target
}

/// The user's sign-in for the export of `host`, with `cookie` from the tab's cookie jar:
/// [`sign_in_headers`] for a host of the target's site ([`Why::SameSite`]), and none for
/// a host of another domain, so the cookies and tokens of a partner or a tracker the
/// pages called never go into a folder.
pub(crate) fn export_sign_in(
    host: &ApiHost,
    captured: &[StoredRequest],
    cookie: Option<String>,
) -> Option<Record<String>> {
    if host.why != Why::SameSite {
        return None;
    }
    let mut session: Vec<String> = host
        .site
        .endpoints
        .iter()
        .flat_map(|endpoint| endpoint.command.session_headers.iter().cloned())
        .collect();
    session.sort();
    session.dedup();
    Some(sign_in_headers(
        captured,
        &host.site.base_url,
        &session,
        cookie,
    ))
}

/// The sentence an export with Include my sign-in adds for the hosts of another domain
/// (`unsigned`, by name) that it wrote without `secrets.json`, in `lang` as the notice
/// it follows is.
pub(crate) fn unsigned_note(unsigned: &[String], lang: Lang) -> Option<String> {
    match unsigned {
        [] => None,
        [host] => Some(lang.t("apiScan.export.unsignedOne").replace("{host}", host)),
        hosts => Some(
            lang.t("apiScan.export.unsignedMany")
                .replace("{n}", &hosts.len().to_string()),
        ),
    }
}

/// Gives each bundle of one export its own folder. A bundle whose
/// site slug an earlier one of `bundles` has already (two hosts or two schemes that slug
/// alike) gets `-2`, `-3` and on, so it does not overwrite the earlier folder.
pub(crate) fn unique_sites(bundles: &mut [ApiBundle]) {
    let mut taken: HashSet<String> = HashSet::new();
    for bundle in bundles {
        let base = bundle.site.clone();
        let mut n = 1;
        while !taken.insert(bundle.site.clone()) {
            n += 1;
            bundle.site = format!("{base}-{n}");
        }
    }
}

/// Whether a record an API scan reads is a call a page made. The Client shelf keeps
/// every fetch a page sent, and rever's path sweep (a Red Team tool) fetches inside
/// the page, so the shelf of a site a Red Team scan swept holds the sweep's paths
/// too. The sweep's absent baseline is never a page call. A path the sweep sends
/// (`swept`) is one only when a page called it during this scan, that is at or after
/// `since`: an API scan sends nothing of its own. The status does not count: a real
/// API answers 404 or 405 too.
fn page_call(path: &str, swept: bool, last_seen: u64, since: u64) -> bool {
    !path.contains(ABSENT_MARKER) && (!swept || last_seen >= since)
}

/// Page calls visible in the scan map, regardless of the panel's switch.
pub(crate) fn api_shelf(shelf: &[ShelfSite], since: u64) -> Vec<ShelfSite> {
    let mut sites = page_calls(shelf, since);
    for site in &mut sites {
        site.endpoints
            .retain(|e| !hidden_endpoint(e.command.kind, &e.command.method, &e.command.path));
    }
    sites
}

/// Each site of `shelf` with only the endpoints the pages called during the API scan
/// that started at `since` ([`page_call`]), framework files included.
fn page_calls(shelf: &[ShelfSite], since: u64) -> Vec<ShelfSite> {
    shelf
        .iter()
        .map(|site| ShelfSite {
            endpoints: site
                .endpoints
                .iter()
                .filter(|e| page_call(&e.command.path, swept(&e.command), e.last_seen, since))
                .cloned()
                .collect(),
            title: site.title.clone(),
            base_url: site.base_url.clone(),
            updated_at: site.updated_at,
            numbered_members: site.numbered_members.clone(),
            version: site.version,
            saved: Vec::new(),
            dropped: site.dropped,
        })
        .collect()
}

/// What an API scan that started at `since` saw of the capture, without what the
/// pages did not call ([`page_call`]) or a report leaves out ([`hidden_endpoint`]).
pub(crate) fn api_seen(seen: Vec<ApiEndpoint>, since: u64) -> Vec<ApiEndpoint> {
    seen.into_iter()
        .filter(|ep| api_endpoint(ep, since))
        .collect()
}

pub(crate) fn api_endpoint(ep: &ApiEndpoint, since: u64) -> bool {
    page_endpoint(ep, since) && !hidden_endpoint(ep.kind, &ep.method, &ep.path)
}

/// What the pages called of `seen` during the API scan that started at `since`
/// ([`page_call`]), framework files included.
fn page_seen(seen: Vec<ApiEndpoint>, since: u64) -> Vec<ApiEndpoint> {
    seen.into_iter()
        .filter(|ep| page_endpoint(ep, since))
        .collect()
}

fn page_endpoint(ep: &ApiEndpoint, since: u64) -> bool {
    let swept = ep.method.eq_ignore_ascii_case("GET") && is_sweep_path(&ep.path);
    page_call(&ep.path, swept, ep.last_seen, since)
}

/// An API scan's report input. Its rows are the endpoints of each host of `hosts` with
/// a section, host by host in shelf order, which is the order of the exported bundles,
/// with what the scan saw of each. The scan's other endpoints of those hosts and of the
/// target's site follow, without a command.
pub(crate) fn api_report_input(
    meta: ReportMeta,
    target: &str,
    seen: &[ApiEndpoint],
    hosts: &ApiHosts,
    since: u64,
) -> ReportInput {
    let mut endpoints: Vec<EndpointRow> = hosts
        .full
        .iter()
        .flat_map(|host| {
            let site = &host.site;
            // Resolve each call just once, even when the shelf has many siblings.
            let mut by_command = std::collections::HashMap::<_, Vec<_>>::new();
            for ep in seen.iter().filter(|ep| ep.origin == site.base_url) {
                if let Some(e) = command_for(site, &ep.method, &ep.path) {
                    by_command
                        .entry((&e.command.method, &e.command.path))
                        .or_default()
                        .push(ep);
                }
            }
            site.endpoints.iter().map(move |e| {
                let saw = by_command
                    .remove(&(&e.command.method, &e.command.path))
                    .unwrap_or_default();
                let mut statuses: Vec<u16> = Vec::new();
                for status in saw.iter().flat_map(|ep| &ep.statuses) {
                    if !statuses.contains(status) {
                        statuses.push(*status);
                    }
                }
                if saw.is_empty() {
                    statuses.extend(Some(e.last_status).filter(|s| *s > 0));
                }
                EndpointRow {
                    host: saw
                        .first()
                        .map_or_else(|| site.title.clone(), |ep| host_of(ep)),
                    method: e.command.method.clone(),
                    path: e.command.path.clone(),
                    kind: e.command.kind,
                    calls: if saw.is_empty() {
                        e.calls as usize
                    } else {
                        saw.iter().map(|ep| ep.count).sum()
                    },
                    statuses,
                    shelf: Some(e.clone()),
                    summary: None,
                    named_in: None,
                    earlier_session: host.earlier(e, since),
                    framework: false,
                    params: Vec::new(),
                }
            })
        })
        .collect();
    let unjoined = seen.iter().filter(|ep| {
        match hosts
            .full
            .iter()
            .find(|host| host.site.base_url == ep.origin)
        {
            Some(host) => joined(std::slice::from_ref(&host.site), ep).is_none(),
            None => same_site(target, &ep.origin),
        }
    });
    endpoints.extend(unjoined.map(|ep| EndpointRow {
        host: host_of(ep),
        method: ep.method.clone(),
        path: ep.path.clone(),
        kind: ep.kind,
        calls: ep.count,
        statuses: ep.statuses.clone(),
        shelf: None,
        summary: None,
        named_in: None,
        earlier_session: false,
        framework: false,
        params: Vec::new(),
    }));
    ReportInput {
        meta,
        endpoints,
        findings: Vec::new(),
        findings_markdown: String::new(),
        summary_missing: None,
        kind: ReportKind::ApiScan,
        source: None,
        notes: Vec::new(),
        framework_label: String::new(),
        sent: None,
        credentials: None,
        notice: None,
        analysis: Default::default(),
    }
}

/// Bytes of one body the static pass reads. A larger bundle is read up to here.
pub(crate) const SOURCE_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Bytes of all bodies the static pass reads, so a report stays quick to build.
const SOURCE_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// The scripts of the target site in the snapshot, each whole: what names its map stands at the end.
pub(crate) fn script_rows(
    target: &str,
    snapshot: &[std::sync::Arc<StoredRequest>],
    calls: &SiteCalls,
) -> Vec<std::sync::Arc<StoredRequest>> {
    let of_site = |url: &str| same_site(target, url) && scan_origin(target, calls, url);
    let rows = snapshot.iter().filter(|row| is_script_file(row));
    rows.filter(|row| of_site(&row.url)).cloned().collect()
}

/// The target site's captured rows the static pass reads, copied from the snapshot with
/// each body cut to [`SOURCE_BODY_BYTES`] and all of them to [`SOURCE_TOTAL_BYTES`], so
/// the traffic lock is not held while the pass scans.
pub(crate) fn source_rows(
    target: &str,
    snapshot: &[std::sync::Arc<StoredRequest>],
    calls: &SiteCalls,
) -> Vec<StoredRequest> {
    let mut budget = SOURCE_TOTAL_BYTES;
    let mut cut = |text: &Option<String>| {
        let text = text.as_deref()?;
        let mut end = text.len().min(SOURCE_BODY_BYTES).min(budget);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        budget -= end;
        Some(text[..end].to_owned())
    };
    let of_site = |url: &str| same_site(target, url) && scan_origin(target, calls, url);
    let mut rows: Vec<_> = snapshot.iter().filter(|row| of_site(&row.url)).collect();
    // What the scan fetched itself takes no room from what the pages loaded.
    rows.sort_by_cached_key(|row| is_script_file(row) && calls.unloaded(&row.url));
    rows.into_iter()
        .map(|row| {
            let request_post_data = cut(&row.request_post_data);
            let response_body = cut(&row.response_body);
            let size = |body: &Option<String>| body.as_ref().map(String::len);
            let whole = size(&response_body) == size(&row.response_body);
            StoredRequest {
                url: row.url.clone(),
                resource_type: match is_script_file(row) {
                    true => "Script".to_owned(),
                    false => row.resource_type.clone(),
                },
                started_at: row.started_at,
                request_headers: row.request_headers.clone(),
                request_post_data,
                request_post_data_base64: row.request_post_data_base64,
                response_body,
                response_body_base64: row.response_body_base64,
                response_body_truncated: if whole {
                    row.response_body_truncated
                } else {
                    Some(true)
                },
                ..StoredRequest::default()
            }
        })
        .collect()
}

/// Whether `row` is a script of the site, also one that the scan fetched itself: a piece of
/// another one that no page needed.
pub(crate) fn is_script_file(row: &StoredRequest) -> bool {
    let path = row.url.split(['?', '#']).next().unwrap_or_default();
    let code = row.mime_type.as_deref();
    row.resource_type == "Script"
        || (path.ends_with(".js") || path.ends_with(".mjs"))
            && code.is_some_and(|mime| mime.contains("javascript"))
}

/// The static pass of an API scan over [`source_rows`]: what the target site's
/// scripts (fetched and inline) name, and the masked secrets in the bodies of its
/// captured requests. A credential header (the browser's own session cookie) is not in
/// the file it was sent for: the Credentials part lists those. No model. A row is `seen`
/// when the scan saw the call in traffic. Nothing of another site is listed, and no text
/// leaves here with a secret whole: see [`scrub`] and [`report_mask`].
pub(crate) fn api_source(
    target: &str,
    rows: &[StoredRequest],
    seen: &[ApiEndpoint],
    calls: &SiteCalls,
) -> SourceFindings {
    let on_site = |url: &str| {
        // A URL is read as http(s): a socket's host is read the same way.
        let url = url.replacen("ws", "http", usize::from(url.starts_with("ws")));
        same_site(target, &url) && scan_origin(target, calls, &url)
    };
    let mut scripts: Vec<&StoredRequest> = rows
        .iter()
        .filter(|row| row.resource_type == "Script" && row.response_body_base64 != Some(true))
        .collect();
    let unloaded: HashSet<&str> = scripts
        .iter()
        .map(|row| row.url.as_str())
        .filter(|url| calls.unloaded(url))
        .collect();
    // Page order, so the report lists what comes first in the page first. A call is known by the
    // first script that names it, so the ones that no page loaded are last.
    let place = |row: &StoredRequest| (unloaded.contains(row.url.as_str()), row.started_at);
    scripts.sort_by(|a, b| (place(a), &a.url).cmp(&(place(b), &b.url)));
    let bodies: Vec<(&str, &str)> = scripts
        .iter()
        .filter_map(|row| Some((row.url.as_str(), row.response_body.as_deref()?)))
        .collect();
    let mut found = guarded(|| scan_sources(&bodies));
    // What another file completes stands here with its whole address.
    let mut sent = sent_calls(seen);
    sent.extend(calls.earlier.iter().map(|(method, origin, path)| SeenCall {
        method,
        origin,
        path,
    }));
    let opened = rows.iter().filter(|row| row.resource_type == "Document");
    let opened = opened.map(|row| row.url.as_str());
    let mut pages = guarded(|| Pages::of(&bodies, opened));
    let wrapped = guarded(|| wrapped_calls(&bodies, &sent, &pages));
    wrapped.moves.iter().for_each(|page| pages.add(page));
    found
        .endpoints
        .retain(|e| !wrapped.written.contains(&e.url));
    found.endpoints.extend(wrapped.unseen);
    found.written = wrapped.written;
    let clients = guarded(|| client_calls(&bodies, &sent));
    found
        .endpoints
        .retain(|e| !clients.written.contains(&e.url));
    found.written.extend(clients.written);
    // The routes that the site tells its pages in an answer.
    let texts: Vec<(&str, &str)> = rows
        .iter()
        .filter(|row| row.response_body_base64 != Some(true))
        .filter_map(|row| Some((row.url.as_str(), row.response_body.as_deref()?)))
        .filter(|(_, body)| !body.trim_start().starts_with('<'))
        .collect();
    // What the markup of the pages names, also in parts that nobody ever sees.
    let markup: Vec<(&str, &str)> = rows
        .iter()
        .filter(|row| row.resource_type != "Script" && row.response_body_base64 != Some(true))
        .filter_map(|row| Some((row.url.as_str(), row.response_body.as_deref()?)))
        .filter(|(_, body)| body.trim_start().starts_with('<'))
        .collect();
    found.markup = guarded(|| markup_calls(&markup));
    found.markup.retain(|e| on_site(&e.url));
    for route in guarded(|| declared_routes(&texts, &sent)) {
        let known = |e: &SourceEndpoint| (&e.method, &e.url) == (&route.method, &route.url);
        // Such a table has the addresses of the pages too.
        let page = route.method == "GET" && pages.has(url_path(&route.url));
        if !page && !found.endpoints.iter().any(known) {
            found.endpoints.push(route);
        }
    }
    // The original files last, so that a list with a limit keeps what the scripts say.
    let mut more = calls.originals.found();
    more.endpoints.retain(|e| !found.written.contains(&e.url));
    add_new(&mut found, more);
    found.pages = pages;
    found.operations = guarded(|| named_operations(&bodies, &calls.operations.called()));
    found.operations.retain(|e| on_site(&e.url));
    for e in &mut found.operations {
        e.url = scrub(&e.url);
    }
    // The API map's static rule (#217) holds here too: a font, a bundle or a Next.js
    // build path named in a script is no API call.
    found.endpoints.retain(|e| {
        let path = url_path(&e.url);
        (e.url.starts_with('/') || on_site(&e.url))
            && !rever_cli_spec::cli_spec::static_asset(
                path.split(['?', '#']).next().unwrap_or(path),
            )
    });
    found
        .constants
        .retain(|c| c.value.starts_with('/') || on_site(&c.value));
    found.sockets.retain(|s| on_site(&s.url));
    // `/users/me` that a script spells out is not the `/users/{id}` next to it.
    let spelled: HashSet<&str> = found.endpoints.iter().map(|e| bare_path(&e.url)).collect();
    let rest: Vec<ApiEndpoint> = seen
        .iter()
        .filter(|ep| !spelled.contains(bare_path(&ep.path)))
        .cloned()
        .collect();
    // What a script puts together from names, by what was called: the methods of a generated
    // client, the lines of a table, the parts that a helper joins.
    let named = [sister_calls, table_calls, pair_calls, joined_calls];
    let named = named
        .iter()
        .flat_map(|read| guarded(|| read(&bodies, &sent)));
    let named = named.chain(clients.unseen);
    // What a word in front of an address stands for can be in any file of the site.
    let files: Vec<(&str, &str)> = texts.iter().chain(&markup).copied().collect();
    for call in named.chain(guarded(|| worded_calls(&bodies, &files, &sent))) {
        let known = |e: &SourceEndpoint| (&e.method, &e.url) == (&call.method, &call.url);
        if on_site(&call.url) && !found.markup.iter().any(known) {
            found.markup.push(call);
        }
    }
    let files = guarded(|| opened_files(&bodies)).into_iter();
    found.markup.extend(files.filter(|file| on_site(&file.url)));
    // `fetch("/x/list.json?" + query)`: data that is asked for with a query is a call and no file.
    let asked = |e: &SourceEndpoint| e.url.contains('?') && bare_path(&e.url).ends_with(".json");
    let asked: Vec<SourceEndpoint> = found.endpoints.extract_if(.., |e| asked(e)).collect();
    let base = url::Url::parse(&normalize_address(target)).ok();
    for mut e in asked {
        let whole = base
            .as_ref()
            .and_then(|base| base.join(bare_path(&e.url)).ok());
        if let Some(whole) = whole {
            e.url = whole.to_string().replace("%7Bid%7D", ID);
            found.markup.push(e);
        }
    }
    let base = url::Url::parse(&normalize_address(target)).ok();
    let base = base.map(|base| base.origin().ascii_serialization());
    found.endpoints.retain(|e| {
        let whole = match e.url.starts_with('/') {
            true => format!("{}{}", base.as_deref().unwrap_or_default(), e.url),
            false => e.url.clone(),
        };
        let whole = whole.split(['?', '#']).next().unwrap_or(&whole);
        !calls.has_only_files(&e.method, whole)
    });
    for e in &mut found.endpoints {
        e.url = without_bare_query(&fold_placeholders(&e.url)).to_owned();
        let seen = if e.url.contains(ID) { &rest } else { seen };
        e.seen = seen_in(seen, &e.method, &e.url);
        e.url = scrub(&e.url);
    }
    for e in &mut found.markup {
        e.url = without_bare_query(&e.url).to_owned();
        e.seen = seen_in(seen, &e.method, &e.url);
        e.url = scrub(&e.url);
    }
    let named = found.endpoints.iter_mut().chain(&mut found.markup);
    for e in named.chain(&mut found.operations) {
        e.unloaded = unloaded.contains(shipped_script(&e.script));
        let place = e.at.and_then(|at| calls.originals.place(&e.script, at));
        if let Some((file, line)) = place {
            (e.script, e.line) = (format!("{}{SOURCE_MAP}{file}", e.script), line);
        }
    }
    for c in &mut found.constants {
        c.value = scrub(&c.value);
    }
    for s in &mut found.sockets {
        s.url = scrub(&s.url);
    }
    for p in &mut found.comment_params {
        p.param = scrub(&p.param);
        p.path = p.path.as_deref().map(scrub);
    }
    let mut rows: Vec<&StoredRequest> = rows.iter().collect();
    // Oldest first: a secret is listed where the page first carries it.
    rows.sort_by_key(|row| row.started_at);
    let mut known = HashSet::new();
    for row in rows {
        for hit in scan_request(row) {
            // One value can be in more than one body.
            if hit.location != "request-header" && known.insert(hit.masked.clone()) {
                found.secrets.push(SourceSecret {
                    kind: hit.kind,
                    location: format!("{} {}", page_path(&row.url), hit.location),
                    masked: tighten(&hit.masked),
                });
            }
        }
    }
    found
}

/// The address of the script in the place of a call, which can name an original file behind it.
pub(crate) fn shipped_script(script: &str) -> &str {
    script.split(SOURCE_MAP).next().unwrap_or(script)
}

/// Adds to `found` what only `more` names, the findings in original files of the site.
pub(crate) fn add_new(found: &mut SourceFindings, more: SourceFindings) {
    for call in more.endpoints {
        let known = found.endpoints.iter_mut().find(|e| {
            let unknown = e.method == UNKNOWN_METHOD || call.method == UNKNOWN_METHOD;
            e.url == call.url && (unknown || e.method == call.method)
        });
        match known {
            // One mention in code is enough to call it live code.
            Some(e) => e.commented &= call.commented,
            None => found.endpoints.push(call),
        }
    }
    for constant in more.constants {
        if !found.constants.iter().any(|c| c.value == constant.value) {
            found.constants.push(constant);
        }
    }
    for socket in more.sockets {
        if !found.sockets.iter().any(|s| s.url == socket.url) {
            found.sockets.push(socket);
        }
    }
    for param in more.comment_params {
        let known = |p: &CommentParam| (&p.param, &p.path) == (&param.param, &param.path);
        if !found.comment_params.iter().any(known) {
            found.comment_params.push(param);
        }
    }
}

/// `url` without a query that says nothing: the whole of it is computed, `/list?${query}`, or its
/// last name has no value, `/list?size=` for `"/list?size=" + n`.
fn without_bare_query(url: &str) -> &str {
    let mut url = url;
    while let Some((before, last)) = url.rsplit_once(['?', '&']) {
        let bare = last.is_empty() || last == ID || last.ends_with('=');
        if !bare || !url.contains('?') {
            break;
        }
        url = before;
    }
    url
}

/// What the traffic has, for the rules that read a script by it.
pub(crate) fn sent_calls(seen: &[ApiEndpoint]) -> Vec<SeenCall<'_>> {
    seen.iter()
        .map(|ep| SeenCall {
            method: &ep.method,
            origin: &ep.origin,
            path: &ep.path,
        })
        .collect()
}

/// The calls that only the scripts of `target` name, for the list of endpoints beside the
/// rows `listed`: with their method, and below a path the pages `seen` called too, so that
/// the start of an address is not missing. In the markup of a page an address is whole. `read`
/// are the calls that the source analyst found in them.
#[cfg(test)]
fn named_rows(
    found: &SourceFindings,
    target: &str,
    seen: &[ApiEndpoint],
    read: &[SourceEndpoint],
    listed: &[EndpointRow],
) -> Vec<EndpointRow> {
    named_and_left_out(found, target, seen, read, listed).0
}

/// [`named_rows`], and how many names are not in it for each reason.
pub(crate) fn named_and_left_out(
    found: &SourceFindings,
    target: &str,
    seen: &[ApiEndpoint],
    read: &[SourceEndpoint],
    listed: &[EndpointRow],
) -> (Vec<EndpointRow>, BTreeMap<&'static str, usize>) {
    let mut left_out: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut leave = |why: &'static str| *left_out.entry(why).or_default() += 1;
    let plain = |path: &str| -> String {
        let slot = |part: &str| part.starts_with([':', '{']);
        let parts = path
            .split('/')
            .map(|part| if slot(part) { ":id" } else { part });
        parts.collect::<Vec<_>>().join("/")
    };
    let first = |path: &str| path.split('/').nth(1).unwrap_or_default().to_owned();
    let site = url::Url::parse(&normalize_address(target)).ok();
    let mut rows: Vec<EndpointRow> = Vec::new();
    let scripts = found.endpoints.iter().chain(read).map(|e| (e, false));
    let whole = found.markup.iter().chain(&found.operations);
    for (e, whole) in whole.map(|e| (e, true)).chain(scripts) {
        if e.seen || e.commented {
            continue;
        }
        let unknown = e.method == UNKNOWN_METHOD;
        if unknown && found.pages.has(url_path(&e.url)) {
            leave("are addresses of pages");
            continue;
        }
        let Some(url) = site.as_ref().and_then(|site| site.join(&e.url).ok()) else {
            continue;
        };
        let origin = url.origin().ascii_serialization();
        let path = plain(bare_path(&e.url));
        // `/gql/${a}/${b}`: nothing of it says what is called.
        let (holes, words): (Vec<&str>, Vec<&str>) = path
            .split('/')
            .filter(|part| !part.is_empty())
            .partition(|part| *part == ":id");
        if holes.len() > 1 && words.len() < 2 {
            leave("say too little of their address");
            continue;
        }
        // `/api/trpc/` of a client that puts the name of a procedure behind it, as tRPC does.
        let bare = path.len() > 1 && path.ends_with('/');
        if bare
            && seen
                .iter()
                .any(|ep| ep.origin == origin && ep.path.starts_with(&path))
        {
            leave("are the beginning of other calls");
            continue;
        }
        let mut there = seen.iter().filter(|ep| ep.origin == origin);
        // `POST /old/list.do` with its method is no part of another address.
        let program = |part: &&str| rever_core::endpoint_path::names_a_program(part);
        let whole = whole || !unknown && words.last().is_some_and(program);
        if !whole && !there.any(|ep| first(&ep.path) == first(&path)) {
            leave("begin where no page called anything");
            continue;
        }
        let host = host_of(&ApiEndpoint {
            origin,
            ..ApiEndpoint::default()
        });
        // One whose method the script does not say is listed when nothing has its path.
        let same = |row: &EndpointRow| {
            (unknown || row.method.eq_ignore_ascii_case(&e.method))
                && row.host == host
                && plain(&row.path) == path
        };
        if listed.iter().chain(&rows).any(same) {
            continue;
        }
        rows.push(EndpointRow {
            host,
            method: e.method.clone(),
            path,
            named_in: Some(rever_scan_report::place_of(e)),
            ..EndpointRow::default()
        });
    }
    (rows, left_out)
}

/// Take out of `found` the actions of forms that a script took over (`taken`, their method and
/// their action): it calls something else in their place.
pub(crate) fn leave_out_taken_forms(found: &mut SourceFindings, taken: &HashSet<(String, String)>) {
    let place = |url: &str| {
        let url = url::Url::parse(url).ok()?;
        let path = template_path(&url.path().replace("%7Bid%7D", ":id"));
        Some((url.origin().ascii_serialization(), path))
    };
    let taken: Vec<_> = taken
        .iter()
        .map(|(method, url)| (method, place(url)))
        .collect();
    // The line of what only the markup names is 0.
    found.markup.retain(|e| {
        let own = (&e.method, place(&e.url));
        e.line > 0 || e.method == "GET" || !taken.contains(&own)
    });
}

/// The addresses that elements of the pages loaded and that are calls of the site: they begin
/// like the calls `seen` of its scripts, and end like no file. For the list of endpoints beside
/// the rows `listed`.
pub(crate) fn load_rows(
    loads: &std::collections::BTreeMap<(String, String), crate::scan::Loads>,
    seen: &[ApiEndpoint],
    listed: &[EndpointRow],
) -> Vec<EndpointRow> {
    let first = |path: &str| path.split('/').nth(1).unwrap_or_default().to_owned();
    let mut rows = Vec::new();
    for ((origin, path), load) in loads {
        let host = host_of(&ApiEndpoint {
            origin: origin.clone(),
            ..ApiEndpoint::default()
        });
        let of_calls = seen
            .iter()
            .any(|ep| ep.origin == *origin && first(&ep.path) == first(path));
        let known = listed
            .iter()
            .any(|row| row.host == host && row.method == "GET" && row.path == *path);
        if of_calls && !known {
            rows.push(EndpointRow {
                host,
                method: "GET".to_owned(),
                path: path.clone(),
                calls: load.requests.len(),
                statuses: load.statuses.iter().copied().collect(),
                ..EndpointRow::default()
            });
        }
    }
    rows
}

/// The `links` (each with its page) that no tab of the scan opened, for the list of endpoints
/// beside the rows `listed`. `place` says what a link is, with `{page}` for its page, and `shown`
/// gives its path there. One that `captured` has was asked for, unless the app held it.
pub(crate) fn link_rows(
    links: &[(&str, &str)],
    place: &str,
    shown: fn(&url::Url) -> String,
    captured: &[StoredRequest],
    listed: &[EndpointRow],
) -> Vec<EndpointRow> {
    if links.is_empty() {
        return Vec::new();
    }
    let asked = |row: &StoredRequest| {
        let status = row
            .status
            .filter(|_| row.method == "GET" && !row.kept_back())?;
        let url = url::Url::parse(&row.url).ok()?;
        Some((url.origin(), shown(&url), status))
    };
    let asked: Vec<_> = captured.iter().filter_map(asked).collect();
    // The rows have `:id` or `{id0}` where the address has the name of an item.
    let slotted = |path: &str| -> String {
        let slot = |part: &str| part.starts_with([':', '{']);
        let parts = path
            .split('/')
            .map(|part| if slot(part) { ":id" } else { part });
        parts.collect::<Vec<_>>().join("/")
    };
    let masked = |path: &str| scrub(&path.replace("%40", "@"));
    let mut rows: Vec<EndpointRow> = Vec::new();
    let mut known = HashSet::new();
    for (link, page) in links {
        let Ok(url) = url::Url::parse(link) else {
            continue;
        };
        let host = host_of(&ApiEndpoint {
            origin: url.origin().ascii_serialization(),
            ..ApiEndpoint::default()
        });
        let path = shown(&url);
        let same = |row: &EndpointRow| {
            row.host == host && row.method == "GET" && slotted(&row.path) == path
        };
        if listed.iter().any(same) || !known.insert((host.clone(), path.clone())) {
            continue;
        }
        let asked = asked
            .iter()
            .filter(|(origin, asked, _)| *origin == url.origin() && *asked == path);
        let statuses: Vec<u16> = asked.map(|(.., status)| *status).collect();
        let named_in = place.replace("{page}", &page_path(page));
        rows.push(EndpointRow {
            host,
            method: "GET".to_owned(),
            // The address of a person can be a part of it. What `takes_row` adds is masked.
            path: match path.split_once('?') {
                Some((path, pair)) => format!("{}?{pair}", masked(path)),
                None => masked(&path),
            },
            calls: statuses.len(),
            named_in: statuses.is_empty().then_some(named_in),
            statuses: BTreeSet::from_iter(statuses).into_iter().collect(),
            ..EndpointRow::default()
        });
    }
    rows
}

/// The path of `url` in the list of endpoints, with `:id` for the name of an item.
pub(crate) fn path_row(url: &url::Url) -> String {
    fold_items(url.path())
}

/// [`path_row`] of a link that reads like it takes something away, with what says so in its query:
/// `/list.php?mode=del`, `/cart?remove_item`. Without that the row would be the page itself. Of a
/// value that the report masks only the word is shown: `/login?return=…delete`.
pub(crate) fn takes_row(url: &url::Url) -> String {
    said_row(url, fence::taken_by, fence::takes_away)
}

/// [`takes_row`] of a link that ends the session: `/?do=logout`.
pub(crate) fn ends_row(url: &url::Url) -> String {
    said_row(url, fence::signed_out_by, fence::signs_out)
}

/// [`path_row`] with the pair of the query that says what the link does (`said_by`), or with its
/// route behind a `#` when nothing before that `says` it: `/#/account/delete`.
fn said_row(
    url: &url::Url,
    said_by: fn(&url::Url) -> Option<(&str, String)>,
    says: fn(&str) -> bool,
) -> String {
    let path = path_row(url);
    let Some((pair, word)) = said_by(url) else {
        let route = fence::route_of(url.as_str());
        return match route.filter(|_| !says(url.as_str())) {
            Some(route) => {
                let bang = url.fragment().is_some_and(|route| route.starts_with('!'));
                let mark = if bang { "#!" } else { "#" };
                format!("{path}{mark}{}", said_row(&route, said_by, says))
            }
            None => path,
        };
    };
    let name = pair.split('=').next().unwrap_or(pair);
    if name.to_lowercase().contains(&word) {
        format!("{path}?{}", scrub(name))
    } else if scrub(pair) == pair {
        format!("{path}?{pair}")
    } else {
        format!("{path}?{}=…{word}", scrub(name))
    }
}

/// What `pass` finds, or nothing when it panics: it reads scripts nobody trusts, and it
/// runs on the UI thread. That can cost the table of the report, not the app.
pub(crate) fn guarded<T: Default>(pass: impl FnOnce() -> T + UnwindSafe) -> T {
    catch_unwind(pass).unwrap_or_default()
}

/// The shared mask (`rever_core::secret_scan::mask`) made stricter for a report that
/// is meant to be passed on: a value of 16 characters or fewer shows none of them,
/// one under 32 shows 2 at each end, a longer one 4 at each end.
fn tighten(masked: &str) -> String {
    let Some((ends, length)) = masked.rsplit_once(" (") else {
        return masked.to_owned();
    };
    let Some((head, tail)) = ends.split_once('…') else {
        return masked.to_owned();
    };
    let chars: usize = length.trim_end_matches(" chars)").parse().unwrap_or(0);
    let keep = match chars {
        0..=16 => return format!("**** ({length}"),
        17..=31 => 2,
        _ => 4,
    };
    let head: String = head.chars().take(keep).collect();
    let tail: String = tail
        .chars()
        .skip(tail.chars().count().saturating_sub(keep))
        .collect();
    format!("{head}…{tail} ({length}")
}

/// [`tighten`] over the shared mask of a whole value.
pub(crate) fn report_mask(value: &str) -> String {
    tighten(&rever_core::secret_scan::mask(value))
}

/// A URL, a constant or a comment's `name=value` as the report may show it: every
/// secret pattern masked with [`report_mask`], and the value of a query parameter
/// masked when its name can hold a credential or the value is long enough to be one.
pub(crate) fn scrub(text: &str) -> String {
    static QUERY_VALUE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?P<lead>^|[?&;#])(?P<name>[A-Za-z_][\w.-]*)=(?P<value>[^&#\s'"]+)"#)
            .expect("constant pattern")
    });
    // A password in a URL's userinfo, whatever the host: the email pattern sees only
    // a domain host.
    static USERINFO: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)(?P<user>[^/@\s:]*):[^/@\s]*@")
            .expect("constant pattern")
    });
    let mut out = USERINFO
        .replace_all(&without_key_bodies(text), "${scheme}${user}:****@")
        .into_owned();
    for pattern in SECRET_PATTERNS.iter().chain(PII_PATTERNS.iter()) {
        out = pattern
            .re
            .replace_all(&out, |found: &Captures| {
                format!("‹{}:{}›", pattern.kind, report_mask(&found[0]))
            })
            .into_owned();
    }
    QUERY_VALUE
        .replace_all(&out, |caps: &Captures| {
            let (lead, name, value) = (&caps["lead"], &caps["name"], &caps["value"]);
            let lower = name.to_ascii_lowercase();
            let credential = is_sensitive_field(name)
                || [
                    "key", "auth", "jwt", "sig", "session", "sid", "code", "cred",
                ]
                .iter()
                .any(|word| lower.contains(word));
            // A value already masked above starts with `‹`.
            if value.starts_with('‹') || !(credential || value.len() >= 16) {
                caps[0].to_owned()
            } else {
                format!("{lead}{name}={}", report_mask(value))
            }
        })
        .into_owned()
}

/// `http://h:1/a?b` as `/a?b`.
fn url_path(url: &str) -> &str {
    url.split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
        .unwrap_or(url)
}

/// `http://h:1/a?token=x#inline-script-1-L8` as `/a#inline-script-1-L8`: the query
/// can carry a token, so only the path and an inline script's tag are shown.
pub(crate) fn page_path(url: &str) -> String {
    let path = url_path(url);
    let tag = path.find("#inline-script-").map_or("", |at| &path[at..]);
    // A path segment can be a token too, e.g. a magic link's JWT.
    scrub(&format!(
        "{}{tag}",
        path.split(['?', '#']).next().unwrap_or(path)
    ))
}

/// The path of `url` without its query.
fn bare_path(url: &str) -> &str {
    let path = url_path(url);
    path.split(['?', '#']).next().unwrap_or(path)
}

/// Whether the scan saw `method url` in traffic. The query is ignored. An `:id` segment
/// of the map matches an id and what the script computes (`:id.json` those with that ending). It
/// matches no word that the script spells out: one that was called has its own row in the map. An
/// empty part matches: `/orders/` is the beginning of that call. What the script computes ([`ID`])
/// matches any text next to what it spells out. [`UNKNOWN_METHOD`] matches any method.
pub(crate) fn seen_in(seen: &[ApiEndpoint], method: &str, url: &str) -> bool {
    let fits = |theirs: &str, ours: &str| {
        if let Some(ending) = theirs.strip_prefix(":id") {
            return match ours.is_empty() || ours.starts_with(':') || ours.contains('{') {
                true => ours.ends_with(ending),
                false => rever_core::endpoint_path::id_ending(ours) == Some(ending),
            };
        }
        theirs == ours
            || match (ours.split_once(ID), ours.rsplit_once(ID)) {
                (Some((start, _)), Some((_, end))) => {
                    theirs.len() > start.len() + end.len()
                        && theirs.starts_with(start)
                        && theirs.ends_with(end)
                }
                _ => false,
            }
    };
    let segs: Vec<&str> = bare_path(url).split('/').collect();
    seen.iter().any(|ep| {
        let theirs: Vec<&str> = bare_path(&ep.path).split('/').collect();
        (method == UNKNOWN_METHOD || ep.method.eq_ignore_ascii_case(method))
            && theirs.len() == segs.len()
            && theirs.iter().zip(&segs).all(|(t, s)| fits(t, s))
    })
}

/// The framework files the API scan that started at `since` keeps out of its lists,
/// summaries, Markdown and exports, as plain rows (method, path, status) the HTML
/// report holds behind its switch: on every host of the target's site, including one
/// left with nothing but framework files, and on every host of `hosts` with a section.
/// The shelf gives what it holds, an earlier session's too; the scan's own map
/// (`seen`) adds what the shelf did not keep.
pub(crate) fn framework_rows(
    shelf: &[ShelfSite],
    seen: &[ApiEndpoint],
    hosts: &ApiHosts,
    target: &str,
    since: u64,
) -> Vec<EndpointRow> {
    let shown = |origin: &str| {
        own_origin(target, origin) || hosts.full.iter().any(|host| host.site.base_url == origin)
    };
    let sites: Vec<ShelfSite> = page_calls(shelf, since)
        .into_iter()
        .filter(|site| shown(&site.base_url))
        .collect();
    // The preflight of a call that is listed says nothing: its row has a note of it.
    let has_call = |origin: &str, method: &str, path: &str| {
        let asks = |method: &str| method.eq_ignore_ascii_case("OPTIONS");
        let of_shelf = sites.iter().filter(|site| site.base_url == origin);
        let mut of_shelf = of_shelf.flat_map(|site| &site.endpoints);
        let mut of_map = seen.iter().filter(|ep| ep.origin == origin);
        asks(method)
            && (of_shelf.any(|e| !asks(&e.command.method) && e.command.path == path)
                || of_map.any(|ep| !asks(&ep.method) && ep.path == path))
    };
    let mut rows: Vec<EndpointRow> = sites
        .iter()
        .flat_map(|site| {
            site.endpoints
                .iter()
                .filter(|e| hidden_endpoint(e.command.kind, &e.command.method, &e.command.path))
                .filter(|e| !has_call(&site.base_url, &e.command.method, &e.command.path))
                .map(|e| EndpointRow {
                    host: site.title.clone(),
                    method: e.command.method.clone(),
                    path: e.command.path.clone(),
                    kind: e.command.kind,
                    calls: e.calls as usize,
                    statuses: Some(e.last_status).filter(|s| *s > 0).into_iter().collect(),
                    earlier_session: earlier_session(e, since),
                    framework: true,
                    ..EndpointRow::default()
                })
        })
        .collect();
    rows.extend(
        page_seen(seen.to_vec(), since)
            .iter()
            .filter(|ep| {
                hidden_endpoint(ep.kind, &ep.method, &ep.path)
                    && !has_call(&ep.origin, &ep.method, &ep.path)
                    && shown(&ep.origin)
                    && joined(&sites, ep).is_none()
            })
            .map(|ep| EndpointRow {
                host: host_of(ep),
                method: ep.method.clone(),
                path: ep.path.clone(),
                kind: ep.kind,
                calls: ep.count,
                statuses: ep.statuses.clone(),
                framework: true,
                ..EndpointRow::default()
            }),
    );
    rows
}

/// What an API scan's map and report leave out, besides the hosts listed by name.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct LeftOut {
    /// Framework files the scan kept out ([`framework_rows`]).
    pub(crate) hidden: usize,
    /// Pages that the page limit left out, and that limit.
    pub(crate) limit: (Vec<String>, Option<u32>),
    /// Pages the scan did not queue, per parent path.
    pub(crate) parents: Vec<(String, usize)>,
    /// Pages the scan did not queue because its page ledger was full.
    pub(crate) ledger_full: usize,
    /// Pages left out of each page group that found no new endpoint, by its key.
    pub(crate) shapes: Vec<(String, usize)>,
    /// Pages left out of each other host that found no new endpoint.
    pub(crate) hosts: Vec<(String, usize)>,
    /// Pages whose worker stopped at its action backstop, and that backstop.
    pub(crate) unfinished: (usize, u8),
    /// Scripts that no page loaded and the scan did not read either, and how many it reads.
    pub(crate) scripts: (usize, usize),
    /// The jobs for agents that did not begin and the forms, controls and calls they were about:
    /// since the scan had used its `tokens`, and after agents that found nothing new.
    pub(crate) unstarted: [(usize, [usize; 3]); 2],
    pub(crate) tokens: u64,
    /// Controls nobody pressed: the page, the name and the reason.
    pub(crate) controls: Vec<(String, String, Unpressed)>,
}

/// The controls named for one reason at most.
const CONTROLS_NAMED: usize = 12;

/// One sentence for each reason a control was not pressed for, with the names of some.
fn unpressed_notes(controls: &[(String, String, Unpressed)], lang: Lang) -> Vec<String> {
    let reasons = [
        (Unpressed::ForGood, "apiScan.unpressed.forGood"),
        (Unpressed::Never, "apiScan.unpressed.never"),
        (Unpressed::Question, "apiScan.unpressed.question"),
        (Unpressed::Repeats, "apiScan.unpressed.repeats"),
        (Unpressed::Left, "apiScan.unpressed.left"),
        (Unpressed::Judged, "apiScan.unpressed.judged"),
        (Unpressed::Unsent, "apiScan.unpressed.unsent"),
    ];
    let of_reason = |(why, key): (Unpressed, &'static str)| {
        let these = controls.iter().filter(|control| control.2 == why);
        let count = these.clone().count();
        let mut names: Vec<String> = these
            .take(CONTROLS_NAMED)
            .map(|(page, name, _)| {
                let path = url::Url::parse(page).map(|url| url.path().to_owned());
                let path = path.unwrap_or_else(|_| "/".to_owned());
                let name = rever_tools_browser::explore_ledger::numbered(name);
                scrub(&format!("{name} ({path})")).replace('`', "'")
            })
            .collect();
        if count > names.len() {
            let more = lang.t("apiScan.unpressed.more");
            names.push(more.replace("{n}", &(count - names.len()).to_string()));
        }
        let note = lang.t(key).replace("{n}", &count.to_string());
        (count > 0).then(|| note.replace("{names}", &names.join(", ")))
    };
    reasons.into_iter().filter_map(of_reason).collect()
}

/// One sentence per thing an API scan's report leaves out, in `lang`: pages per parent,
/// pages past a full ledger, pages of a closed group or host, pages left unfinished,
/// hidden framework files and, per host, the endpoints with no command. `markdown`
/// writes a parent path or group as a code span.
pub(crate) fn report_notes(
    hosts: &ApiHosts,
    left_out: &LeftOut,
    lang: Lang,
    markdown: bool,
) -> Vec<String> {
    let t = |key: &'static str, n: usize| lang.t(key).replace("{n}", &n.to_string());
    let path = |path: &str| {
        let path = scrub(path);
        if markdown { format!("`{path}`") } else { path }
    };
    let mut notes: Vec<String> = left_out
        .parents
        .iter()
        .map(|(parent, count)| {
            t("apiScan.map.leftOutParent", *count).replace("{parent}", &path(parent))
        })
        .collect();
    if left_out.ledger_full > 0 {
        notes.push(t("apiScan.map.leftOutLedger", left_out.ledger_full));
    }
    // How many they are and what the limit is stands above the report (`ScanRun::notes`).
    if let (pages @ [_, ..], Some(_)) = (&left_out.limit.0[..], left_out.limit.1) {
        let named: Vec<String> = pages
            .iter()
            .take(CONTROLS_NAMED)
            .map(|page| path(page))
            .collect();
        let note = lang.t("apiScan.map.leftOutLimit");
        notes.push(note.replace("{pages}", &named.join(", ")));
    }
    notes.extend(left_out.shapes.iter().map(|(shape, count)| {
        t("apiScan.map.leftOutShape", *count).replace("{shape}", &path(shape))
    }));
    notes.extend(
        left_out
            .hosts
            .iter()
            .map(|(host, count)| t("apiScan.map.leftOutHost", *count).replace("{host}", host)),
    );
    if let (unfinished @ 1.., max) = left_out.unfinished {
        notes.push(t("apiScan.map.leftUnfinished", unfinished).replace("{max}", &max.to_string()));
    }
    if let (scripts @ 1.., max) = left_out.scripts {
        notes.push(t("apiScan.map.leftOutScripts", scripts).replace("{max}", &max.to_string()));
    }
    let reasons = ["apiScan.map.leftOutTokens", "apiScan.map.leftOutInVain"];
    for (key, (jobs, [forms, controls, calls])) in reasons.into_iter().zip(left_out.unstarted) {
        if jobs == 0 {
            continue;
        }
        let note = t(key, jobs).replace("{max}", &left_out.tokens.to_string());
        let note = note.replace("{forms}", &forms.to_string());
        let note = note.replace("{controls}", &controls.to_string());
        notes.push(note.replace("{calls}", &calls.to_string()));
    }
    notes.extend(unpressed_notes(&left_out.controls, lang));
    if left_out.hidden > 0 {
        notes.push(t("apiScan.map.hidden", left_out.hidden));
    }
    for host in hosts.full.iter().filter(|host| host.uncommanded > 0) {
        notes.push(
            t("apiScan.map.noCommand", host.uncommanded)
                .replace("{host}", &host.site.title)
                .replace("{max}", &MAX_ENDPOINTS.to_string()),
        );
    }
    notes
}

/// Whether the shelf last saw `e` before the scan that started at `since`: the one rule
/// of the map and the report cards. A scan's pump takes the capture into the shelf as
/// it records it, so what the scan saw is never older than `since` here.
fn earlier_session(e: &ShelfEndpoint, since: u64) -> bool {
    e.last_seen < since
}

/// What `Copy map` copies and what the scan's Markdown report holds: how many endpoints
/// the hosts of `hosts` with a section have, then a section per host with why it is
/// in and every command with its request, effect and flags. The endpoints last seen
/// before the scan started at `since` follow in their own group, each with its last
/// status. An endpoint with a summary is listed with it. The other hosts end the map,
/// by name and endpoint count. `left_out` is what the scan kept out.
pub(crate) fn api_map_markdown(
    rows: &[EndpointRow],
    hosts: &ApiHosts,
    target: &str,
    since: u64,
    summaries: &Summaries,
    left_out: &LeftOut,
    lang: Lang,
) -> String {
    let t = |key: &'static str, n: usize| lang.t(key).replace("{n}", &n.to_string());
    let hidden_line: String = report_notes(hosts, left_out, lang, true)
        .into_iter()
        .map(|note| format!("{note}\n\n"))
        .collect();
    let extra: Vec<_> = rows
        .iter()
        .filter(|row| row.shelf.is_none() && !row.framework && !row.earlier_session)
        .collect();
    let mut out = if hosts.full.is_empty() && extra.is_empty() {
        // A scan that saw only framework files did see something.
        let none = if left_out.hidden > 0 {
            "apiScan.map.onlyHidden"
        } else {
            "apiScan.map.none"
        };
        format!("{}{hidden_line}", lang.t(none))
    } else {
        let total = extra.len()
            + hosts
                .full
                .iter()
                .map(|host| host.site.endpoints.len())
                .sum::<usize>();
        let host_count = hosts
            .full
            .iter()
            .map(|h| &h.site.title)
            .chain(extra.iter().map(|r| &r.host))
            .collect::<HashSet<_>>()
            .len();
        format!(
            "{}\n\n{}\n\n{hidden_line}",
            lang.t("apiScan.map.title")
                .replace("{host}", &target_host(target)),
            t("apiScan.map.count", total).replace("{hosts}", &host_count.to_string()),
        )
    };
    for host in &hosts.full {
        host_section(&mut out, host, since, summaries, lang);
    }
    for row in extra {
        let path = scrub(&format!("{} {}{}", row.method, row.host, row.path)).replace('`', "%60");
        let kind = match row.kind {
            CallKind::Call => String::new(),
            kind => format!(" {kind}"),
        };
        let named = row.named_in.as_ref().map(|place| {
            let place = rever_scan_report::place_in(&scrub(place), lang);
            let place = place.replace('`', "'").replace('\\', "\\\\");
            // `src/__generated__/client.ts`
            let place = unlinked(&place.replace('_', "\\_").replace('*', "\\*"));
            format!(
                ". {}",
                lang.t("apiScan.map.namedIn").replace("{place}", &place)
            )
        });
        let named = named.unwrap_or_default();
        out.push_str(&format!("\n- `{path}`{kind}{named}\n"));
    }
    if !hosts.others.is_empty() {
        out.push_str(&format!("\n{}\n\n", lang.t("apiScan.map.others")));
        for (host, count) in &hosts.others {
            out.push_str(&format!(
                "- {host}: {}\n",
                t("apiScan.map.hostCount", *count)
            ));
        }
    }
    out
}

/// One host's section of [`api_map_markdown`].
fn host_section(out: &mut String, host: &ApiHost, since: u64, summaries: &Summaries, lang: Lang) {
    let site = &host.site;
    let t = |key: &'static str, n: usize| lang.t(key).replace("{n}", &n.to_string());
    let block = |endpoints: &[&ShelfEndpoint]| {
        let data = CliData {
            site: rever_cli_spec::cli_spec::slug_site(&site.title),
            title: site.title.clone(),
            base_url: site.base_url.clone(),
            commands: endpoints
                .iter()
                .filter(|e| !e.report_only)
                .map(|e| e.command.clone())
                .collect(),
            writes: false,
        };
        if data.commands.is_empty() {
            return String::new();
        }
        format!("```\n{}\n```\n", describe_cli(&data, None))
    };
    let (now, earlier): (Vec<&ShelfEndpoint>, Vec<&ShelfEndpoint>) =
        site.endpoints.iter().partition(|e| !host.earlier(e, since));
    let summary = |e: &ShelfEndpoint| {
        let summary = summaries.get(&crate::scan_summary::key(
            &site.title,
            &e.command.method,
            &e.command.path,
        ))?;
        let text = format!("{} {}", summary.purpose, summary.detail);
        Some(md_text(text.trim_end()))
    };
    let why = match host.why {
        Why::SameSite => lang.t("apiScan.map.sameSite"),
        Why::CalledAsApi => lang.t("apiScan.map.calledAsApi"),
    };
    out.push_str(&format!("## {}\n\n{why}\n\n", site.title));
    // Once the step wrote any summary, each host says how many of its endpoints have none.
    if !summaries.is_empty() {
        let summarized = site.endpoints.iter().filter_map(summary).count();
        out.push_str(&format!(
            "{}\n\n",
            t("apiScan.map.summarized", summarized)
                .replace("{total}", &site.endpoints.len().to_string())
                .replace("{host}", &site.title)
        ));
    }
    if now.is_empty() {
        out.push_str(lang.t("apiScan.map.noneCalled"));
        out.push('\n');
    } else {
        out.push_str(&format!("{}\n\n", t("apiScan.map.called", now.len())));
        let lines: Vec<String> = now
            .iter()
            .filter_map(|e| {
                let text = summary(e)?;
                Some(format!(
                    "- `{} {}`: {text}\n",
                    e.command.method, e.command.path
                ))
            })
            .collect();
        if !lines.is_empty() {
            out.push_str(&lines.concat());
            out.push('\n');
        }
        out.push_str(&block(&now));
    }
    if !earlier.is_empty() {
        out.push_str(&format!(
            "\n{}\n\n{}\n\n",
            lang.t("apiScan.map.earlier"),
            t("apiScan.map.notCalled", earlier.len())
        ));
        for e in &earlier {
            let status = match e.last_status {
                0 => lang.t("apiScan.map.noStatus").to_owned(),
                status => t("apiScan.map.lastStatus", usize::from(status)),
            };
            let summary = summary(e).map_or_else(String::new, |text| format!(": {text}"));
            out.push_str(&format!(
                "- `{} {}` {status}{summary}\n",
                e.command.method, e.command.path
            ));
        }
        out.push('\n');
        out.push_str(&block(&earlier));
    }
}

/// `text` of Markdown without a link of its own. A viewer makes one of each address, also of one
/// in the name of a file.
fn unlinked(text: &str) -> String {
    text.replace("](", "]\\(")
        .replace("://", "\\://")
        .replace("www.", "www\\.")
}

/// Text of a model or a site as a line or a table cell of Markdown shows it: on one line, with no
/// code span, link, tag or emphasis of its own.
pub(crate) fn md_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\`*_~[]<>#|".contains(c) {
            out.push('\\');
        }
        out.push(if matches!(c, '\n' | '\r') { ' ' } else { c });
    }
    unlinked(&out)
}

/// The bundle an API scan exports: the site's endpoints, writes off, and the sign-in
/// named the way the export carries it. Without the user's sign-in, a site whose
/// captured calls sent a credential gets an `env` sign-in for each one it sent.
pub(crate) fn api_bundle(
    site: &ShelfSite,
    captured: &[StoredRequest],
    generator: &str,
    summaries: &Record<rever_api_export::bundle::Summary>,
) -> ApiBundle {
    ApiBundle {
        generator: generator.to_owned(),
        auth: Auth::from_env(credentials_of(captured, &site.base_url)),
        ..ApiBundle::from_site(site, summaries)
    }
}

/// The credential headers the captured calls to `origin` sent ([`credentials_sent`]).
fn credentials_of(captured: &[StoredRequest], origin: &str) -> Record<Option<SentWith>> {
    let calls = of_origin(captured, origin);
    credentials_sent(calls.map(|row| (row.status, row.request_headers.iter().flatten())))
}

/// The user's sign-in for `origin`: the newest captured value of each credential header
/// and of each session header the commands name, and `cookie` from the tab's cookie
/// jar when it has one (a page's request is captured before its cookies are added).
pub(crate) fn sign_in_headers(
    captured: &[StoredRequest],
    origin: &str,
    session_headers: &[String],
    cookie: Option<String>,
) -> Record<String> {
    let names = credentials_of(captured, origin)
        .into_keys()
        .chain(session_headers.iter().map(|name| name.to_lowercase()));
    let mut headers: Record<String> = Record::new();
    for name in names {
        if headers.contains_key(&name) {
            continue;
        }
        if let Some(value) = of_origin(captured, origin).find_map(|row| header(row, &name)) {
            headers.insert(name, value.to_owned());
        }
    }
    if let Some(cookie) = cookie.filter(|cookie| !cookie.is_empty()) {
        headers.insert("cookie".to_owned(), cookie);
    }
    headers
}

/// The captured calls to `origin`, newest first as the store lists them.
fn of_origin<'a>(
    captured: &'a [StoredRequest],
    origin: &'a str,
) -> impl Iterator<Item = &'a StoredRequest> + 'a {
    captured.iter().filter(move |row| {
        url::Url::parse(&row.url).is_ok_and(|url| url.origin().ascii_serialization() == origin)
    })
}

/// The value of the request header `name` (any case), when it is not empty.
fn header<'a>(row: &'a StoredRequest, name: &str) -> Option<&'a str> {
    row.request_headers
        .iter()
        .flatten()
        .find(|(key, value)| key.eq_ignore_ascii_case(name) && !value.is_empty())
        .map(|(_, value)| value.as_str())
}

#[cfg(test)]
pub(crate) mod tests {
    use rever_api_export::bundle::AuthMode;
    use rever_cli_spec::cli_spec::{CliCommand, CliEffect, Record};

    use super::*;

    fn api_map_markdown(
        hosts: &ApiHosts,
        target: &str,
        since: u64,
        summaries: &Summaries,
        left_out: &LeftOut,
        lang: Lang,
    ) -> String {
        super::api_map_markdown(&[], hosts, target, since, summaries, left_out, lang)
    }

    #[test]
    fn api_source_marks_unsent_calls_drops_static_files_and_masks_secrets() {
        use rever_core::traffic::RequestPatch;
        let mut store = TrafficStore::default();
        let script = |id: &str, url: &str, body: &str| RequestPatch {
            request_id: id.to_owned(),
            url: Some(url.to_owned()),
            method: Some("GET".to_owned()),
            resource_type: Some("Script".to_owned()),
            status: Some(200),
            response_body: Some(body.to_owned()),
            response_body_base64: Some(false),
            ..RequestPatch::default()
        };
        store.upsert(
            script(
                "1.inline-1",
                "http://127.0.0.1:8120/#inline-script-1-L8",
                "const API_KEY = 'rvb_test_key_9f8e7d6c5b4a3210';\nhttp.post('/api/login', {});",
            ),
            1,
        );
        store.upsert(
            script(
                "2",
                "http://127.0.0.1:8120/static/api.js",
                "fetch('/api/users');\nconst LIVE = 'ws://127.0.0.1:8120/ws/live';\n\
                 fetch('/fonts/a.woff2?v=2');\nfetch('/_next/static/chunks/app.js');\n\
                 const SENTRY = 'https://o1.ingest.sentry.test/api/1';\n\
                 const FEED = 'wss://push.other.test/live';",
            ),
            2,
        );
        // Another site's script is not the target's API.
        store.upsert(
            script("3", "https://cdn.other.test/x.js", "http.get('/track');"),
            3,
        );
        let target = "http://127.0.0.1:8120/";
        let calls = store_calls(target, &store);
        let found = api_source(
            target,
            &source_rows(target, &store.live_snapshot(), &calls),
            &[seen("http://127.0.0.1:8120", "GET", "/api/users")],
            &calls,
        );
        let rows: Vec<(&str, &str, bool)> = found
            .endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.url.as_str(), e.seen))
            .collect();
        assert_eq!(
            rows,
            [("POST", "/api/login", false), ("GET", "/api/users", true)]
        );
        // Constants and sockets of another site are left out, as endpoints are.
        let names: Vec<&str> = found.constants.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["LIVE"]);
        let sockets: Vec<&str> = found.sockets.iter().map(|s| s.url.as_str()).collect();
        assert_eq!(sockets, ["ws://127.0.0.1:8120/ws/live"]);
        assert!(!found.secrets.is_empty());
        for secret in &found.secrets {
            assert!(!secret.masked.contains("9f8e7d6c5b4a"), "{secret:?}");
        }
    }

    /// The browser sends the session cookie with the request for a script file. The
    /// file does not hold it, so it is not found there.
    #[test]
    fn a_credential_the_browser_sent_is_not_found_in_the_file_it_asked_for() {
        use rever_core::traffic::RequestPatch;
        const KEY: &str = "rvb_test_key_9f8e7d6c5b4a3210";
        let mut store = TrafficStore::default();
        let row = |id: &str, kind: &str, headers: [(&str, &str); 1], body: &str| RequestPatch {
            request_id: id.to_owned(),
            url: Some(format!("http://127.0.0.1:8120/{id}")),
            method: Some("GET".to_owned()),
            resource_type: Some(kind.to_owned()),
            request_headers: Some(
                headers
                    .into_iter()
                    .map(|(name, value)| (name.to_owned(), value.to_owned()))
                    .collect(),
            ),
            status: Some(200),
            response_body: Some(body.to_owned()),
            response_body_base64: Some(false),
            ..RequestPatch::default()
        };
        // Sent as a header before the script that holds it is read.
        store.upsert(row("api/me", "Fetch", [("x-api-key", KEY)], "{}"), 1);
        let cookie = [("cookie", "session=rvbsessioncookie0011223344")];
        let script = format!("const API_KEY = '{KEY}';");
        store.upsert(row("app.js", "Script", cookie, &script), 2);
        let login = RequestPatch {
            method: Some("POST".to_owned()),
            request_post_data: Some("{\"password\":\"rvbtypedpassword5566\"}".to_owned()),
            ..row("api/login", "Fetch", cookie, "{}")
        };
        store.upsert(login, 3);
        let target = "http://127.0.0.1:8120/";
        let calls = store_calls(target, &store);
        let rows = source_rows(target, &store.live_snapshot(), &calls);
        let found = api_source(target, &rows, &[], &calls);
        let places: HashSet<&str> = found.secrets.iter().map(|s| s.location.as_str()).collect();
        let bodies = ["/app.js response-body", "/api/login request-body"];
        assert_eq!(places, HashSet::from(bodies));
    }

    /// Two pieces that the scan fetched itself. A page loaded one of them later, and what the
    /// other names stands in the script of the page too, but for one call.
    #[test]
    fn a_call_says_when_only_a_script_that_no_page_loaded_names_it() {
        let target = "https://a.test/";
        let url = |file: &str| format!("https://a.test/js/{file}");
        let script = |id: &str, file: &str, body: &str, by_page: bool| StoredRequest {
            request_id: id.to_owned(),
            url: url(file),
            method: "GET".to_owned(),
            resource_type: if by_page { "Script" } else { "Fetch" }.to_owned(),
            mime_type: Some("text/javascript".to_owned()),
            status: Some(200),
            started_at: id.parse().unwrap(),
            completed_at: Some(9),
            response_body: Some(body.to_owned()),
            ..StoredRequest::default()
        };
        let admin = "fetch('/api/orders');fetch('/api/admin/users');";
        let team = "fetch('/api/team');";
        let mut rows = vec![
            script("1", "admin.js", admin, false),
            script("2", "team.js", team, false),
            script("3", "main.js", "fetch('/api/orders');", true),
        ];
        let mut calls = SiteCalls::default();
        calls.fetched(&[url("admin.js"), url("team.js")]);
        let marked = |calls: &SiteCalls, rows: &[StoredRequest]| -> Vec<String> {
            let rows: Vec<_> = rows.iter().cloned().map(std::sync::Arc::new).collect();
            let rows = source_rows(target, &rows, calls);
            let found = api_source(target, &rows, &[], calls);
            let named = found.endpoints.iter().filter(|e| e.unloaded);
            named.map(|e| e.url.clone()).collect()
        };
        calls.read(&rows, target, 0, &HashSet::new());
        assert_eq!(marked(&calls, &rows), ["/api/admin/users", "/api/team"]);
        rows.push(script("4", "team.js", team, true));
        calls.read(&rows, target, 0, &HashSet::new());
        assert_eq!(marked(&calls, &rows), ["/api/admin/users"]);
        // An inline script has the address of its page.
        calls.fetched(&["https://a.test/join".to_owned()]);
        assert!(!calls.unloaded("https://a.test/join#inline-script-1-L4"));
    }

    #[test]
    fn the_scripts_that_a_scan_fetched_leave_room_for_those_of_the_pages() {
        let target = "https://a.test/";
        let row = |n: usize, kind: &str| StoredRequest {
            request_id: n.to_string(),
            url: format!("{target}js/{n}.js"),
            method: "GET".to_owned(),
            resource_type: kind.to_owned(),
            mime_type: Some("text/javascript".to_owned()),
            status: Some(200),
            completed_at: Some(9),
            response_body: Some("a".repeat(SOURCE_BODY_BYTES)),
            ..StoredRequest::default()
        };
        // The newest comes first, and the script of the page is the oldest.
        let pieces = SOURCE_TOTAL_BYTES / SOURCE_BODY_BYTES;
        let mut rows: Vec<StoredRequest> = (1..=pieces).map(|n| row(n, "Fetch")).collect();
        let mut calls = SiteCalls::default();
        let fetched: Vec<String> = rows.iter().map(|row| row.url.clone()).collect();
        calls.fetched(&fetched);
        rows.push(row(0, "Script"));
        calls.read(&rows, target, 0, &HashSet::new());
        let rows: Vec<_> = rows.into_iter().map(std::sync::Arc::new).collect();
        let kept = source_rows(target, &rows, &calls);
        let whole = kept.iter().map(|row| {
            let body = row.response_body.as_deref().unwrap_or_default();
            (
                row.url.trim_start_matches("https://a.test/js/"),
                body.len() == SOURCE_BODY_BYTES,
            )
        });
        let whole: Vec<(&str, bool)> = whole.collect();
        assert_eq!(whole[..2], [("0.js", true), ("1.js", true)]);
        assert_eq!(whole[pieces..], [("8.js", false)]);
    }

    /// A form of a page and a secret in an answer count as much as its scripts.
    #[test]
    fn a_page_and_an_answer_are_read_before_the_scripts_that_only_the_scan_fetched() {
        let target = "https://a.test/";
        let row = |path: &str, kind: &str, body: String| {
            std::sync::Arc::new(StoredRequest {
                url: format!("{target}{path}"),
                resource_type: kind.to_owned(),
                mime_type: path.ends_with(".js").then(|| "text/javascript".to_owned()),
                response_body: Some(body),
                ..StoredRequest::default()
            })
        };
        let script = |n: usize| {
            row(
                &format!("js/{n}.js"),
                "Script",
                "a".repeat(SOURCE_BODY_BYTES),
            )
        };
        let many = SOURCE_TOTAL_BYTES / SOURCE_BODY_BYTES;
        // The newest comes first, and the pages of a scan load scripts until its end.
        let mut rows = vec![row("js/piece.js", "Fetch", "b()".to_owned())];
        rows.push(row("join", "Document", "<form>".to_owned()));
        rows.push(row("api/me", "XHR", "{}".to_owned()));
        rows.extend((0..=many).map(script));
        let mut calls = SiteCalls::default();
        calls.fetched(&[rows[0].url.clone()]);
        let kept = source_rows(target, &rows, &calls);
        let left = |row: &StoredRequest| row.response_body.as_ref().map_or(0, String::len);
        let small: Vec<(&str, usize)> = kept
            .iter()
            .filter(|row| left(row) < SOURCE_BODY_BYTES)
            .map(|row| (row.url.trim_start_matches(target), left(row)))
            .collect();
        let last = format!("js/{many}.js");
        let first = [("join", 6), ("api/me", 2)];
        assert_eq!(small[..2], first);
        assert_eq!(small[3..], [(last.as_str(), 0), ("js/piece.js", 0)]);
    }

    #[test]
    fn a_panic_in_the_source_pass_costs_only_its_table() {
        let found: SourceFindings = guarded(|| panic!("a script the pass cannot read"));
        assert!(found.is_empty());
    }

    #[test]
    fn api_source_knows_a_sent_call_behind_a_computed_segment() {
        use rever_core::traffic::RequestPatch;
        let origin = "http://127.0.0.1:8120";
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                request_id: "1".to_owned(),
                url: Some(format!("{origin}/app.js")),
                method: Some("GET".to_owned()),
                resource_type: Some("Script".to_owned()),
                status: Some(200),
                response_body: Some(
                    "const api = (path, options) => fetch(path, options);
api(`/api/products/${sku}`);
api(`/api/orders/${number}`);
api(`/api/orders/${number}/track`);
api(`/api/export/${id}.txt`);
api('/api/users/me');
api(`/api/users/${id}`);
api('/api/report', init);
api('/api/carts/mine', init);
api(`/api/carts/${id}`);"
                        .to_owned(),
                ),
                response_body_base64: Some(false),
                ..RequestPatch::default()
            },
            1,
        );
        let target = "http://127.0.0.1:8120/";
        let calls = store_calls(target, &store);
        let found = api_source(
            target,
            &source_rows(target, &store.live_snapshot(), &calls),
            &[
                seen(origin, "GET", "/api/products/KIT-1"),
                seen(origin, "GET", "/api/orders/:id"),
                seen(origin, "GET", "/api/export/7.csv"),
                seen(origin, "GET", "/api/users/me"),
                seen(origin, "POST", "/api/report"),
                seen(origin, "GET", "/api/carts/mine"),
            ],
            &calls,
        );
        let rows: Vec<(&str, &str, bool)> = found
            .endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.url.as_str(), e.seen))
            .collect();
        assert_eq!(
            rows,
            [
                ("GET", "/api/products/{id}", true),
                ("GET", "/api/orders/{id}", true),
                ("GET", "/api/orders/{id}/track", false),
                ("GET", "/api/export/{id}.txt", false),
                ("GET", "/api/users/me", true),
                ("GET", "/api/users/{id}", false),
                ("?", "/api/report", true),
                ("?", "/api/carts/mine", true),
                ("GET", "/api/carts/{id}", false),
            ]
        );
    }

    /// Made-up secrets in every place the static pass reads: code, a comment, a URL
    /// query of a call, a constant, a socket, a script URL and a captured request.
    /// None may reach the rendered report whole.
    #[test]
    fn rendered_report_never_holds_a_raw_secret() {
        use rever_core::traffic::RequestPatch;
        const CODE: &str = "rvbcodekey0a1b2c3d4e5f6a7b";
        const COMMENT_JWT: &str = "eyJhbGciOiJub25lIn0xx.eyJzdWIiOiJ0ZXN0In0xx.c2lnbmF0dXJlZmFrZTE";
        const COMMENT_PLAIN: &str = "rvbcommentsecret7788";
        const CALL_QUERY: &str = "rvbendpointkey1234abcd";
        const CONSTANT: &str = "rvbconstkey9a8b7c6d5e4f";
        const SOCKET: &str = "rvbsocketkey5678efgh";
        const SCRIPT_URL: &str = "rvbscriptsig0011aabb";
        const REQUEST_QUERY: &str = "rvbquerytok7f6e5d4c3b2a1";
        const REQUEST_BODY: &str = "rvbpostpass44556677";
        const USERINFO: &str = "rvbuserpass3344";
        const PATH_JWT: &str = "eyJhbGciOiJub25lIn0yy.eyJzdWIiOiJtYWdpYyJ9yy.bWFnaWNzaWduYXR1cmUy";
        const FRAGMENT: &str = "rvbfragkey5566zz";
        let raw = [
            CODE,
            COMMENT_JWT,
            COMMENT_PLAIN,
            CALL_QUERY,
            CONSTANT,
            SOCKET,
            SCRIPT_URL,
            REQUEST_QUERY,
            REQUEST_BODY,
            USERINFO,
            PATH_JWT,
            FRAGMENT,
        ];
        let mut store = TrafficStore::default();
        let row = |id: &str, url: String, kind: &str| RequestPatch {
            request_id: id.to_owned(),
            url: Some(url),
            method: Some("GET".to_owned()),
            resource_type: Some(kind.to_owned()),
            status: Some(200),
            response_body_base64: Some(false),
            ..RequestPatch::default()
        };
        let body = format!(
            "const API_KEY = '{CODE}';\n\
             // try /api/feed?token={COMMENT_JWT}\n\
             /* old: /api/admin?secret={COMMENT_PLAIN} */\n\
             fetch('/api/x?api_key={CALL_QUERY}');\n\
             const API_BASE = 'http://127.0.0.1:8120/api?api_key={CONSTANT}';\n\
             const LIVE = 'wss://127.0.0.1:8120/live?access_key={SOCKET}';\n\
             const PUSH = 'wss://admin:{USERINFO}@127.0.0.1:8120/push';\n\
             fetch('/cb#access_key={FRAGMENT}&state=1');\n"
        );
        store.upsert(
            RequestPatch {
                response_body: Some(body),
                ..row(
                    "1",
                    format!("http://127.0.0.1:8120/static/api.js?sig={SCRIPT_URL}"),
                    "Script",
                )
            },
            1,
        );
        store.upsert(
            RequestPatch {
                method: Some("POST".to_owned()),
                request_post_data: Some(format!("{{\"password\":\"{REQUEST_BODY}\"}}")),
                ..row(
                    "2",
                    format!("http://127.0.0.1:8120/api/session?token={REQUEST_QUERY}"),
                    "Fetch",
                )
            },
            2,
        );
        // A magic link: the token is a path segment of a request that carries a secret.
        store.upsert(
            RequestPatch {
                method: Some("POST".to_owned()),
                request_post_data: Some(format!("{{\"password\":\"{PATH_JWT}-body\"}}")),
                ..row(
                    "3",
                    format!("http://127.0.0.1:8120/auth/magic/{PATH_JWT}"),
                    "Fetch",
                )
            },
            3,
        );
        let target = "http://127.0.0.1:8120/";
        let calls = store_calls(target, &store);
        let found = api_source(
            target,
            &source_rows(target, &store.live_snapshot(), &calls),
            &[],
            &calls,
        );
        assert!(!found.secrets.is_empty() && !found.comment_params.is_empty());
        let meta = report_meta(target, "full", 1, 60, false, 0);
        let mut input = api_report_input(meta, target, &[], &ApiHosts::default(), 0);
        input.source = Some(found);
        let html = rever_scan_report::render(&input);
        let markdown = api_map_markdown(
            &ApiHosts::default(),
            ORIGIN,
            0,
            &Summaries::new(),
            &LeftOut::default(),
            Lang::En,
        );
        let leaked: Vec<&str> = raw
            .into_iter()
            .filter(|value| html.contains(value) || markdown.contains(value))
            .collect();
        assert!(leaked.is_empty(), "is in the report: {leaked:?}");
    }

    #[test]
    fn report_mask_shows_no_more_than_a_quarter_of_a_value() {
        assert_eq!(report_mask("made-up-1"), "****");
        assert_eq!(report_mask("made-up-12345678"), "**** (16 chars)");
        assert_eq!(report_mask("made-up-1234567890ab"), "ma…ab (20 chars)");
        assert_eq!(
            report_mask("made-up-0123456789abcdef0123456789"),
            "made…6789 (34 chars)"
        );
    }

    #[test]
    fn scrub_masks_credential_and_long_query_values_only() {
        assert_eq!(
            scrub("/api/items?page=2&debug=1"),
            "/api/items?page=2&debug=1"
        );
        assert_eq!(
            scrub("/api/items?page=2&api_key=made-up-k1"),
            "/api/items?page=2&api_key=****"
        );
        assert_eq!(scrub("next=made-up-long-value-01"), "next=ma…01 (21 chars)");
        let key = "-----BEGIN RSA PRIVATE KEY-----\nAb0/Ab0/\n-----END RSA PRIVATE KEY-----";
        assert_eq!(scrub(key), "‹private-key:--…-- (31 chars)›");
    }

    /// What the pages of `target` called, read from every row of `store` as one scan tab.
    fn store_calls(target: &str, store: &TrafficStore) -> SiteCalls {
        let rows: Vec<StoredRequest> = store
            .list(&ListFilter {
                limit: Some(usize::MAX),
                ..ListFilter::default()
            })
            .into_iter()
            .map(|row| StoredRequest {
                tab_id: Some(1),
                started_at: 1,
                ..row.clone()
            })
            .collect();
        let mut calls = SiteCalls::default();
        calls.read(&rows, target, 0, &HashSet::from([1]));
        calls
    }

    /// A script `url` with `body`, loaded in tab `tab`.
    fn script_in(id: &str, url: &str, body: &str, tab: u64) -> StoredRequest {
        StoredRequest {
            request_id: id.to_owned(),
            url: url.to_owned(),
            method: "GET".to_owned(),
            resource_type: "Script".to_owned(),
            tab_id: Some(tab),
            started_at: 200,
            response_body: Some(body.to_owned()),
            ..StoredRequest::default()
        }
    }

    #[test]
    fn a_query_that_is_computed_as_a_whole_is_left_out() {
        for (url, left) in [
            ("/x/list.json?{id}", "/x/list.json"),
            ("/x/list.json?", "/x/list.json"),
            ("/x/{id}", "/x/{id}"),
            ("/x?page={id}", "/x?page={id}"),
        ] {
            assert_eq!(without_bare_query(url), left);
        }
    }

    #[test]
    fn a_query_without_a_value_is_no_part_of_an_address() {
        for (url, plain) in [
            ("/sheet/{id}?size=", "/sheet/{id}"),
            ("/list?{id}", "/list"),
            ("/list?a={id}&b=", "/list?a={id}"),
            ("/list?type=1&b=", "/list?type=1"),
            ("/a&b=", "/a&b="),
        ] {
            assert_eq!(without_bare_query(url), plain);
        }
    }

    #[test]
    fn a_json_that_a_script_asks_for_with_a_query_stands_beside_the_calls() {
        let target = "https://shop.test/";
        for script in [
            "const load=q=>fetch(`/data/list.json?${q}`).then(r=>r.json())",
            "const load=q=>fetch('/data/list.json?'+q).then(r=>r.json())",
        ] {
            let rows = [script_in("1", "https://shop.test/app.js", script, 1)];
            let found = api_source(target, &rows, &[], &SiteCalls::default());
            let named = named_rows(&found, target, &[], &[], &[]);
            let paths: Vec<&str> = named.iter().map(|row| row.path.as_str()).collect();
            assert_eq!(paths, ["/data/list.json"], "{script} {found:?}");
        }
    }

    #[test]
    fn a_call_that_an_earlier_session_saw_gets_no_second_beginning() {
        let target = "https://shop.test/";
        let script = r#"const r=axios.create({baseURL:"/v3"});
            const a=()=>r.post("/session",{}),b=()=>r.get("/orders")"#;
        let rows = [script_in("1", "https://shop.test/app.js", script, 1)];
        let named = |calls: &SiteCalls| -> Vec<String> {
            let found = api_source(target, &rows, &[], calls);
            found.markup.into_iter().map(|e| e.url).collect()
        };
        let orders = "https://shop.test/v3/orders".to_owned();
        let session = "https://shop.test/v3/session".to_owned();
        let mut calls = SiteCalls::default();
        assert_eq!(named(&calls), [session, orders.clone()]);
        let own = ["POST", "https://auth.shop.test", "/v1/session"].map(str::to_owned);
        let [method, origin, path] = own;
        calls.earlier.push((method, origin, path));
        assert_eq!(named(&calls), [orders]);
    }

    #[test]
    fn a_file_with_data_beside_the_scripts_is_no_call() {
        let sent = |url: &str, body: &str, headers: &[(&str, &str)]| StoredRequest {
            resource_type: "Fetch".to_owned(),
            status: Some(200),
            response_headers: Some(
                headers
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            ),
            ..script_in(url, url, body, 1)
        };
        const CHANGED: (&str, &str) = ("Last-Modified", "Mon, 10 Feb 2031 08:00:00 GMT");
        let row = |url: &str, body: &str| sent(url, body, &[CHANGED]);
        let answer = |headers: &[(&str, &str)]| {
            let rows = ["defs.xml", "parts/row.4f9a01c2.html", "prices-295c4f7b.csv"];
            rows.map(|name| {
                (
                    vec![sent(&format!("https://b.test/ui/{name}"), "x", headers)],
                    false,
                )
            })
        };
        let script = script_in("1", "https://b.test/ui/screens/a.js?v=20310210", "x", 1);
        // With the version of a build behind it, and a cache that may keep it for a while.
        let versioned = |name: &str, body: &str, cache: &str| {
            let url = format!("https://b.test/ui/{name}");
            vec![sent(&url, body, &[("cache-control", cache)])]
        };
        const DAY: &str = "max-age=86400";
        for (rows, file) in [
            (vec![row("https://b.test/ui/defs.xml", "<a/>")], true),
            (
                vec![
                    row("https://b.test/ui/defs.xml", "<a/>"),
                    row("https://b.test/ui/defs.xml", "<b/>"),
                ],
                false,
            ),
            (vec![row("https://b.test/ui/defs.xml?day=1", "<a/>")], false),
            (vec![row("https://b.test/data/defs.xml", "<a/>")], false),
            (vec![row("https://b.test/ui/cfg/x.tdf.xml", "<a/>")], true),
            (vec![row("https://b.test/ui/cfg/x.csv", "a,b")], false),
            (vec![row("https://b.test/ui/x.csv", "a,b")], true),
            (vec![row("https://b.test/ui/parts/row.html", "<li>")], true),
            (
                vec![row("https://b.test/parts/row.4f9a01c2.html", "<li>")],
                true,
            ),
            (vec![row("https://b.test/parts/row.html", "<li>")], false),
            (
                vec![row("https://b.test/parts/prices-295c4f7b.csv", "a")],
                true,
            ),
            (
                vec![row("https://b.test/parts/prices-20310115.csv", "a")],
                false,
            ),
            (
                vec![row("https://b.test/ui/x.tdf.xml?_=1735100000", "<a/>")],
                true,
            ),
            (vec![row("https://b.test/defs.xml", "<a/>")], false),
            (vec![row("https://b.test/ui/defs", "<a/>")], false),
            (
                vec![sent(
                    "https://b.test/ui/defs.xml",
                    "<a/>",
                    &[("cache-control", "public, max-age=31536000, immutable")],
                )],
                true,
            ),
        ]
        .into_iter()
        // The same names from a program: it says nothing of a file, or that the answer is for one.
        .chain(answer(&[]))
        .chain(answer(&[
            ("etag", "W/\"1a\""),
            ("cache-control", "max-age=0"),
        ]))
        .chain(answer(&[CHANGED, ("cache-control", "max-age=0, private")]))
        .chain(answer(&[CHANGED, ("set-cookie", "a=b")]))
        .chain([
            (versioned("x.tdf.xml?v=20310210", "<a/>", DAY), true),
            (versioned("parts/row.html?v=20310210", "\n<li>", DAY), true),
            // Data is an answer, whatever stands behind its name and however long it is kept.
            (versioned("prices.json?v=20310210", "[1]", DAY), false),
            (
                versioned("prices.json?v=20310210", "[1]", "max-age=60"),
                false,
            ),
            (versioned("prices.csv?v=20310210", "a,b", DAY), false),
            // No version, one that no script has, and an answer that is not to be kept.
            (versioned("x.tdf.xml", "<a/>", DAY), false),
            (versioned("x.tdf.xml?", "<a/>", DAY), false),
            (versioned("x.tdf.xml?day=20310211", "<a/>", DAY), false),
            (
                versioned("x.tdf.xml?v=20310210", "<a/>", "max-age=0"),
                false,
            ),
            (
                versioned("x.tdf.xml?v=20310210", "<a/>", "private, max-age=60"),
                false,
            ),
            (versioned("x.tdf.xml?v=20310210", "<a/>", ""), false),
            (
                vec![sent(
                    "https://b.test/ui/x.xml",
                    "<a/>",
                    &[CHANGED, ("cache-control", "max-age=0")],
                )],
                true,
            ),
        ]) {
            let mut calls = SiteCalls::default();
            for row in &rows {
                calls.note_file(row);
            }
            calls.note_file(&script);
            let path = url_path(&rows[0].url).split('?').next().unwrap();
            let is_file = calls.is_file("GET", "https://b.test", path);
            assert_eq!(
                is_file, file,
                "{} {:?}",
                rows[0].url, rows[0].response_headers
            );
            assert!(!calls.is_file("POST", "https://b.test", path));
            // The shelf has one row for several of them.
            let (folder, name) = path.rsplit_once('/').unwrap();
            let ending = name.rsplit_once('.').map_or("", |(_, ending)| ending);
            let row = format!("{folder}/{{id0}}.{ending}");
            let on_shelf = calls.is_file_on_shelf("GET", "https://b.test", &row);
            assert_eq!(on_shelf, file, "{row}");
        }
    }

    #[test]
    fn a_page_that_asks_for_what_the_scan_fetched_too_made_a_call() {
        let row = |id: &str, kind: &str| StoredRequest {
            resource_type: kind.to_owned(),
            status: Some(200),
            completed_at: Some(2),
            ..script_in(id, "https://b.test/enter", "<p>", 1)
        };
        // The scan read the page once by itself, and the page was opened once.
        let own = [row("1", "Fetch"), row("2", "Document")];
        let more = [row("3", "Fetch")];
        let mut calls = SiteCalls::default();
        calls.fetched(&["https://b.test/enter".to_owned()]);
        for (rows, file) in [(&own[..], true), (&more[..], false)] {
            calls.read(rows, "https://b.test/", 0, &HashSet::new());
            assert_eq!(calls.is_file("GET", "https://b.test", "/enter"), file);
        }
    }

    #[test]
    fn found_in_source_holds_nothing_of_a_sibling_tenant() {
        let target = "https://myapp.vercel.app/";
        let rows = [
            script_in(
                "1",
                "https://myapp.vercel.app/app.js",
                "fetch('/api/mine');",
                7,
            ),
            // Another customer's app on the same shared host, called by the scan's page.
            script_in(
                "2",
                "https://other.vercel.app/widget.js",
                "fetch('https://other.vercel.app/api/theirs');",
                7,
            ),
        ];
        let mut calls = SiteCalls::default();
        calls.read(&rows, target, 100, &HashSet::from([7]));
        assert!(calls.origin_called("https://other.vercel.app"));
        let mut store = TrafficStore::default();
        for (i, row) in rows.iter().enumerate() {
            let patch = rever_core::traffic::RequestPatch {
                request_id: row.request_id.clone(),
                url: Some(row.url.clone()),
                method: Some(row.method.clone()),
                resource_type: Some(row.resource_type.clone()),
                started_at: Some(row.started_at),
                tab_id: row.tab_id,
                response_body: row.response_body.clone(),
                ..rever_core::traffic::RequestPatch::default()
            };
            store.upsert(patch, i as u64);
        }
        let kept = source_rows(target, &store.live_snapshot(), &calls);
        let urls: Vec<&str> = kept.iter().map(|row| row.url.as_str()).collect();
        assert_eq!(urls, ["https://myapp.vercel.app/app.js"]);
        let found = api_source(target, &rows, &[], &calls);
        let endpoints: Vec<&str> = found.endpoints.iter().map(|e| e.url.as_str()).collect();
        assert!(
            endpoints
                .iter()
                .all(|url| !url.contains("other.vercel.app")),
            "{endpoints:?}"
        );
    }

    #[test]
    fn found_in_source_holds_nothing_of_another_local_project() {
        let target = "http://127.0.0.1:8765/";
        let rows = [
            script_in(
                "1",
                "http://127.0.0.1:8765/app.js",
                "fetch('/api/mine');",
                7,
            ),
            // The user's other project, open in another tab.
            script_in(
                "2",
                "http://localhost:3000/other.js",
                "fetch('http://localhost:3000/api/theirs');\nconst KEY = 'sk_live_madeupmadeupmadeup';",
                9,
            ),
        ];
        let mut calls = SiteCalls::default();
        calls.read(&rows, target, 100, &HashSet::from([7]));
        let mut store = TrafficStore::default();
        for (i, row) in rows.iter().enumerate() {
            let patch = rever_core::traffic::RequestPatch {
                request_id: row.request_id.clone(),
                url: Some(row.url.clone()),
                method: Some(row.method.clone()),
                resource_type: Some(row.resource_type.clone()),
                started_at: Some(row.started_at),
                tab_id: row.tab_id,
                response_body: row.response_body.clone(),
                ..rever_core::traffic::RequestPatch::default()
            };
            store.upsert(patch, i as u64);
        }
        let kept = source_rows(target, &store.live_snapshot(), &calls);
        let urls: Vec<&str> = kept.iter().map(|row| row.url.as_str()).collect();
        assert_eq!(urls, ["http://127.0.0.1:8765/app.js"]);
        let found = api_source(target, &kept, &[], &calls);
        let text = format!("{found:?}");
        assert!(
            !text.contains("3000") && !text.contains("theirs") && !text.contains("madeup"),
            "{text}"
        );
        // Even when handed the other project's row, nothing of it is listed.
        let all: Vec<StoredRequest> = rows.to_vec();
        let found = api_source(target, &all, &[], &calls);
        let endpoints: Vec<&str> = found.endpoints.iter().map(|e| e.url.as_str()).collect();
        assert!(
            endpoints.iter().all(|url| !url.contains("3000")),
            "{endpoints:?}"
        );
    }

    fn seen(origin: &str, method: &str, path: &str) -> ApiEndpoint {
        ApiEndpoint {
            key: format!("{method} {origin}{path}"),
            origin: origin.to_owned(),
            path: path.to_owned(),
            method: method.to_owned(),
            count: 4,
            statuses: vec![200],
            ..ApiEndpoint::default()
        }
    }

    pub(crate) fn structure(method: &str, path: &str) -> ShelfEndpoint {
        ShelfEndpoint {
            report_only: false,
            command: CliCommand {
                fixed_headers: Default::default(),
                name: path.to_owned(),
                desc: format!("Observed {method} {path}"),
                method: method.to_owned(),
                path: path.to_owned(),
                origin: None,
                effect: CliEffect::Read,
                evidence_request_ids: Vec::new(),
                params: Record::default(),
                query: Record::default(),
                body: None,
                session_headers: Vec::new(),
                response_pointers: Vec::new(),
                headers: Record::default(),
                extract: None,
                kind: CallKind::Call,
                messages: None,
                also_called: false,
                multipart: false,
                upload_fields: Record::default(),
                body_types: Default::default(),
            },
            tag: "api".to_owned(),
            calls: 9,
            last_status: 201,
            last_seen: 0,
            shape: None,
        }
    }

    pub(crate) fn site(base_url: &str, endpoints: Vec<ShelfEndpoint>) -> ShelfSite {
        ShelfSite {
            endpoints,
            ..ShelfSite::new(base_url, 0)
        }
    }

    const ORIGIN: &str = "http://127.0.0.1:8780";

    fn input(seen: &[ApiEndpoint], shelf: &[ShelfSite]) -> ReportInput {
        report_input(
            ReportMeta::default(),
            "127.0.0.1:8780",
            seen,
            &[],
            shelf,
            Vec::new(),
            String::new(),
        )
    }

    #[test]
    fn a_red_team_report_leaves_out_an_address_that_only_answered_404() {
        let answered = |path: &str, statuses: &[u16]| ApiEndpoint {
            statuses: statuses.to_vec(),
            ..seen(ORIGIN, "GET", path)
        };
        let seen = [
            answered("/api/guess", &[404]),
            answered("/api/admin", &[403]),
            answered("/api/item", &[200, 404]),
        ];
        let paths = |captured: &[ApiEndpoint]| -> Vec<String> {
            let meta = ReportMeta::default();
            report_input(
                meta,
                ORIGIN,
                &seen,
                captured,
                &[],
                Vec::new(),
                String::new(),
            )
            .endpoints
            .into_iter()
            .map(|row| row.path)
            .collect()
        };
        assert_eq!(paths(&seen), ["/api/admin", "/api/item"]);
        // Another tab got an answer from it.
        let elsewhere = [answered("/api/guess", &[404, 200])];
        assert_eq!(paths(&elsewhere), ["/api/guess", "/api/admin", "/api/item"]);
    }

    #[test]
    fn a_red_team_report_keeps_the_kind_the_shelf_knows() {
        let mut stream = structure("GET", "/api/events");
        stream.command.kind = CallKind::EventStream;
        let shelf = [site(ORIGIN, vec![stream, structure("GET", "/api/me")])];
        let rows = [
            seen(ORIGIN, "GET", "/api/events"),
            seen(ORIGIN, "GET", "/api/me"),
        ];
        let kinds: Vec<CallKind> = input(&rows, &shelf)
            .endpoints
            .iter()
            .map(|row| row.kind)
            .collect();
        assert_eq!(kinds, [CallKind::EventStream, CallKind::Call]);
    }

    #[test]
    fn scan_calls_warn_about_the_temporary_endpoint_in_both_reports() {
        let shelf = [site(
            ORIGIN,
            vec![
                structure("GET", "/real"),
                ShelfEndpoint::report_only("GET", "/temporary", CallKind::Call, 1),
            ],
        )];
        let seen = [
            seen(ORIGIN, "GET", "/real"),
            seen(ORIGIN, "GET", "/temporary"),
        ];
        let hosts = api_hosts(&shelf, &seen, &SiteCalls::default(), ORIGIN);
        let left = LeftOut::default();
        let mut input = api_report_input(ReportMeta::default(), ORIGIN, &seen, &hosts, 0);
        input.notes = report_notes(&hosts, &left, Lang::En, false);
        let map = api_map_markdown(&hosts, ORIGIN, 0, &Summaries::new(), &left, Lang::En);
        let notice = "1 endpoint(s) the scan saw on 127.0.0.1:8780 have no command";
        assert!(map.contains(notice));
        assert!(rever_scan_report::render(&input).contains(notice));
    }

    #[test]
    fn a_map_row_of_a_value_joins_the_folded_shelf_endpoint_and_an_exact_one_wins() {
        let shelf = [site(
            ORIGIN,
            vec![
                structure("GET", "/v1/tools/{id0}/run"),
                structure("GET", "/v1/tools/search/run"),
            ],
        )];
        let rows = input(
            &[
                seen(ORIGIN, "GET", "/v1/tools/tool01/run"),
                seen(ORIGIN, "GET", "/v1/tools/search/run"),
                seen(ORIGIN, "GET", "/v1/tools/tool01/stop"),
            ],
            &shelf,
        )
        .endpoints;
        let joined: Vec<Option<&str>> = rows
            .iter()
            .map(|row| row.shelf.as_ref().map(|e| e.command.path.as_str()))
            .collect();
        assert_eq!(
            joined,
            [
                Some("/v1/tools/{id0}/run"),
                Some("/v1/tools/search/run"),
                None
            ]
        );
    }

    #[test]
    fn a_map_id_joins_the_slot_with_its_own_ending() {
        let named = |paths: &[&str], path: &str| {
            let endpoints = paths.iter().map(|path| structure("GET", path)).collect();
            command_for(&site(ORIGIN, endpoints), "GET", path).map(|e| e.command.path.clone())
        };
        let (plain, json) = ("/posts/{id0}", "/posts/{id0}.json");
        for paths in [[plain, json], [json, plain]] {
            assert_eq!(named(&paths, "/posts/:id").as_deref(), Some(plain));
            assert_eq!(named(&paths, "/posts/:id.json").as_deref(), Some(json));
        }
        assert_eq!(named(&[json], "/posts/:id"), None);
        assert_eq!(named(&[plain], "/posts/:id.json"), None);
    }

    #[test]
    fn a_call_to_a_json_file_marks_no_source_path_without_the_ending() {
        let traffic = [seen(ORIGIN, "GET", "/posts/:id.json")];
        assert!(seen_in(&traffic, "GET", "/posts/7.json"));
        assert!(seen_in(&traffic, "GET", "/posts/{id}.json"));
        assert!(!seen_in(&traffic, "GET", "/posts/7"));
        assert!(!seen_in(&traffic, "GET", "/posts/{id}"));
    }

    #[test]
    fn a_word_that_a_script_spells_out_is_no_item_beside_it() {
        let traffic = [
            seen(ORIGIN, "GET", "/api/orders"),
            seen(ORIGIN, "GET", "/api/orders/latest"),
            seen(ORIGIN, "DELETE", "/api/orders/:id"),
        ];
        for (method, path, called) in [
            (UNKNOWN_METHOD, "/api/orders/quote", false),
            ("DELETE", "/api/orders/quote", false),
            (UNKNOWN_METHOD, "/api/orders/latest", true),
            // An id of the page, and a part that the script computes.
            ("DELETE", "/api/orders/7", true),
            (UNKNOWN_METHOD, "/api/orders/KIT-1", true),
            (UNKNOWN_METHOD, "/api/orders/{id}", true),
            (UNKNOWN_METHOD, "/api/orders/{order}", true),
            (UNKNOWN_METHOD, "/api/orders/:order", true),
            // The beginning of a call.
            (UNKNOWN_METHOD, "/api/orders/", true),
        ] {
            assert_eq!(seen_in(&traffic, method, path), called, "{method} {path}");
        }
        let script = "function send(path, init) { return fetch(path, init); }
send('/api/orders/quote', init);
send('/api/orders/latest', init);";
        let rows = [script_in("1", &format!("{ORIGIN}/app.js"), script, 1)];
        let found = api_source(ORIGIN, &rows, &traffic, &SiteCalls::default());
        let listed = ["/api/orders", "/api/orders/{id0}"].map(|path| EndpointRow {
            host: host_of(&traffic[0]),
            method: "GET".to_owned(),
            path: path.to_owned(),
            ..EndpointRow::default()
        });
        let named = named_rows(&found, ORIGIN, &traffic, &[], &listed);
        let named: Vec<_> = named.iter().map(|row| (&*row.method, &*row.path)).collect();
        assert_eq!(named, [("?", "/api/orders/quote")], "{found:?}");
    }

    fn one_host(site: ShelfSite) -> ApiHosts {
        ApiHosts {
            full: vec![ApiHost {
                site,
                observed: None,
                why: Why::SameSite,
                uncommanded: 0,
            }],
            others: Vec::new(),
        }
    }

    #[test]
    fn a_folded_endpoint_sums_the_calls_and_statuses_of_every_value() {
        let hosts = one_host(site(ORIGIN, vec![structure("GET", "/v1/tools/{id0}/run")]));
        let seen: Vec<ApiEndpoint> = [("tool01", 200), ("tool02", 200), ("tool15", 500)]
            .into_iter()
            .map(|(tool, status)| ApiEndpoint {
                count: 1,
                statuses: vec![status],
                ..seen(ORIGIN, "GET", &format!("/v1/tools/{tool}/run"))
            })
            .collect();
        let input = api_report_input(ReportMeta::default(), ORIGIN, &seen, &hosts, 0);
        let rows: Vec<(&str, usize, &[u16])> = input
            .endpoints
            .iter()
            .map(|row| (row.path.as_str(), row.calls, row.statuses.as_slice()))
            .collect();
        assert_eq!(rows, [("/v1/tools/{id0}/run", 3, &[200, 500][..])]);
    }

    #[test]
    fn a_word_value_joins_no_slot_of_the_shelf() {
        let shelf = [site(ORIGIN, vec![structure("GET", "/users/{id0}")])];
        let rows = input(
            &[
                seen(ORIGIN, "GET", "/users/me"),
                seen(ORIGIN, "GET", "/users/:id"),
                seen(ORIGIN, "GET", "/users/u_8f3a"),
            ],
            &shelf,
        )
        .endpoints;
        let joined: Vec<bool> = rows.iter().map(|row| row.shelf.is_some()).collect();
        assert_eq!(joined, [false, true, true]);
    }

    #[test]
    fn meta_names_the_target_by_host_and_port() {
        let meta = report_meta("127.0.0.1:8780/shop", "full", 8, 1574, false, 0);
        assert_eq!(meta.target, "127.0.0.1:8780");
        // As the endpoints, the findings and the scope name it.
        let meta = report_meta("\u{d55c}\u{ae00}.kr/shop", "full", 8, 1574, false, 0);
        assert_eq!(meta.target, "xn--bj0bj06e.kr");
        let key = rever_scope::scope::entry_of("\u{d55c}\u{ae00}.kr");
        assert_eq!(key.as_deref(), Some(meta.target.as_str()));
    }

    #[test]
    fn meta_uses_the_dialog_label_for_the_intensity() {
        let meta = report_meta("127.0.0.1:8780", "full", 8, 1574, false, 0);
        assert_eq!(meta.intensity, "Red Team");
    }

    #[test]
    fn meta_writes_the_time_in_utc_minutes() {
        // 2026-12-09T06:42:30Z
        let meta = report_meta(
            "https://example.test",
            "full",
            0,
            0,
            true,
            1_796_798_550_000,
        );
        assert_eq!(meta.generated_at, "2026-12-09 06:42 UTC");
    }

    #[test]
    fn rows_keep_only_the_target_site() {
        let rows = input(
            &[
                seen(ORIGIN, "GET", "/api/cart"),
                seen("https://cdn.example.test", "GET", "/lib.json"),
            ],
            &[],
        )
        .endpoints;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host, "127.0.0.1:8780");
    }

    #[test]
    fn a_row_joins_its_shelf_structure_by_method_and_template() {
        let shelf = [site(
            ORIGIN,
            vec![
                structure("POST", "/api/product/{id0}"),
                structure("GET", "/api/product/{id0}"),
            ],
        )];
        let rows = input(&[seen(ORIGIN, "GET", "/api/product/:id")], &shelf).endpoints;
        let joined = rows[0].shelf.as_ref().map(|s| s.command.method.as_str());
        assert_eq!(joined, Some("GET"));
    }

    #[test]
    fn a_row_without_shelf_structure_keeps_its_calls() {
        let rows = input(&[seen(ORIGIN, "GET", "/api/cart")], &[]).endpoints;
        assert_eq!((rows[0].calls, rows[0].shelf.is_none()), (4, true));
    }

    #[test]
    fn red_team_map_filters_captured_and_fallback_rows() {
        let paths = [
            ("GET", "/_next/image"),
            ("OPTIONS", "/api/cart"),
            ("GET", "/app.js"),
            ("GET", "/api/index.json"),
            ("GET", "/api/cart"),
        ];
        let live = paths.map(|(method, path)| seen(ORIGIN, method, path));
        let shelf = [site(
            ORIGIN,
            paths.map(|(method, path)| structure(method, path)).into(),
        )];
        for report in [input(&live, &[]), input(&[], &shelf)] {
            let rows: Vec<(&str, &str)> = report
                .endpoints
                .iter()
                .map(|row| (row.method.as_str(), row.path.as_str()))
                .collect();
            assert_eq!(rows, [("GET", "/api/index.json"), ("GET", "/api/cart")]);
        }
    }

    #[test]
    fn no_seen_endpoint_falls_back_to_the_target_shelf_site() {
        let shelf = [
            site("http://127.0.0.1:9999", vec![structure("GET", "/other")]),
            site(ORIGIN, vec![structure("GET", "/api/cart")]),
        ];
        let rows = input(&[], &shelf).endpoints;
        let paths: Vec<&str> = rows.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, ["/api/cart"]);
        assert_eq!(rows[0].statuses, [201]);
    }

    #[test]
    fn report_without_summaries_renders_the_fallback() {
        let shelf = [site(ORIGIN, vec![structure("GET", "/api/cart")])];
        let html = rever_scan_report::render(&input(&[seen(ORIGIN, "GET", "/api/cart")], &shelf));
        assert!(html.contains("No summaries were made."));
        assert!(html.contains("Observed GET /api/cart"));
    }

    mod api_scan {
        use super::*;

        const API: &str = "http://api.127.0.0.1.nip.io";

        fn request(url: &str, headers: &[(&str, &str)]) -> StoredRequest {
            StoredRequest {
                url: url.to_owned(),
                method: "GET".to_owned(),
                request_headers: Some(
                    headers
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                ),
                ..StoredRequest::default()
            }
        }

        /// The shelf endpoint `path`, last seen at `at`.
        fn seen_at(path: &str, at: u64) -> ShelfEndpoint {
            ShelfEndpoint {
                last_seen: at,
                ..structure("GET", path)
            }
        }

        /// The paths of the one site of `shelf` an API scan started at 100 reads.
        fn kept(endpoints: Vec<ShelfEndpoint>) -> Vec<String> {
            let shelf = api_shelf(&[site(ORIGIN, endpoints)], 100);
            shelf[0]
                .endpoints
                .iter()
                .map(|e| e.command.path.clone())
                .collect()
        }

        #[test]
        fn framework_files_stay_out_of_the_scan_lists() {
            let files = vec![
                seen_at("/_next/data/b1/portfolio/create.json", 100),
                seen_at("/_next/static/chunks/main.js", 100),
                seen_at("/api/me", 100),
            ];
            assert_eq!(kept(files.clone()), ["/api/me"]);
            let all = page_calls(&[site(ORIGIN, files.clone())], 100);
            assert_eq!(all[0].endpoints.len(), 3);
            assert_eq!(
                framework_rows(
                    &[site(ORIGIN, files)],
                    &[],
                    &ApiHosts::default(),
                    ORIGIN,
                    100
                )
                .len(),
                2
            );
            let page = |path: &str| ApiEndpoint {
                last_seen: 100,
                ..seen(ORIGIN, "GET", path)
            };
            let seen_paths: Vec<String> =
                api_seen(vec![page("/_next/data/b1/x.json"), page("/api/me")], 100)
                    .into_iter()
                    .map(|ep| ep.path)
                    .collect();
            assert_eq!(seen_paths, ["/api/me"]);
        }

        /// The framework files the scan kept out, and nothing else.
        fn hidden(n: usize) -> LeftOut {
            LeftOut {
                hidden: n,
                ..LeftOut::default()
            }
        }

        /// `site` as the one host of an API scan.
        fn one(site: &ShelfSite) -> ApiHosts {
            ApiHosts {
                full: vec![ApiHost {
                    site: site.clone(),
                    observed: None,
                    why: Why::SameSite,
                    uncommanded: 0,
                }],
                others: Vec::new(),
            }
        }

        /// The tab the scan's pages ran in, in the fixtures.
        const PAGE_TAB: u64 = 7;

        /// What the pages of `WWW` called, when every row of `captured` came from the
        /// scan's tab with the method of the `shelf` endpoint it is the evidence of.
        fn from_pages(shelf: &[ShelfSite], captured: &[StoredRequest]) -> SiteCalls {
            pages_of(shelf, captured, WWW)
        }

        fn pages_of(shelf: &[ShelfSite], captured: &[StoredRequest], target: &str) -> SiteCalls {
            let method = |row: &StoredRequest| {
                shelf
                    .iter()
                    .flat_map(|site| &site.endpoints)
                    .find(|e| e.command.evidence_request_ids.contains(&row.request_id))
                    .map_or_else(|| row.method.clone(), |e| e.command.method.clone())
            };
            let rows: Vec<StoredRequest> = captured
                .iter()
                .map(|row| StoredRequest {
                    tab_id: Some(PAGE_TAB),
                    started_at: 200,
                    method: method(row),
                    ..row.clone()
                })
                .collect();
            let mut calls = SiteCalls::default();
            calls.read(&rows, target, 100, &HashSet::from([PAGE_TAB]));
            calls
        }

        /// The hosts of an API scan of `target` that read `shelf`, every endpoint of which
        /// the pages called.
        fn of(shelf: &[ShelfSite], target: &str) -> ApiHosts {
            let rows: Vec<StoredRequest> = shelf
                .iter()
                .flat_map(|site| {
                    site.endpoints.iter().map(|e| StoredRequest {
                        request_id: format!("{}{}", site.base_url, e.command.path),
                        url: format!("{}{}", site.base_url, e.command.path),
                        method: e.command.method.clone(),
                        tab_id: Some(PAGE_TAB),
                        started_at: 200,
                        ..StoredRequest::default()
                    })
                })
                .collect();
            let mut calls = SiteCalls::default();
            calls.read(&rows, target, 100, &HashSet::from([PAGE_TAB]));
            api_hosts(shelf, &[], &calls, target)
        }

        /// A captured call `id` of `kind` to `url`, answered with `mime`.
        fn call(
            id: &str,
            url: &str,
            kind: &str,
            mime: &str,
            headers: &[(&str, &str)],
        ) -> StoredRequest {
            StoredRequest {
                request_id: id.to_owned(),
                resource_type: kind.to_owned(),
                mime_type: Some(mime.to_owned()).filter(|mime| !mime.is_empty()),
                ..request(url, headers)
            }
        }

        /// The shelf endpoint `method path` with the captured call `id` as its evidence.
        fn evidenced(method: &str, path: &str, id: &str) -> ShelfEndpoint {
            let mut endpoint = structure(method, path);
            endpoint.command.evidence_request_ids = vec![id.to_owned()];
            endpoint
        }

        const WWW: &str = "https://www.shop.test/";

        /// A page host, an API host of the same domain, an API host of another domain
        /// that gets the Authorization header, and an analytics host that gets a POST
        /// beacon, with the calls the capture holds of each.
        fn four_hosts() -> (Vec<ShelfSite>, Vec<StoredRequest>) {
            let shelf = vec![
                site(
                    "https://www.shop.test",
                    vec![evidenced("GET", "/home", "w1")],
                ),
                site(
                    "https://api.shop.test",
                    vec![
                        evidenced("GET", "/v1/me", "a1"),
                        evidenced("GET", "/v1/orders", "a2"),
                        evidenced("PUT", "/v1/orders/{id0}", "a3"),
                    ],
                ),
                site(
                    "https://pay.partner.test",
                    vec![
                        evidenced("GET", "/v2/cards", "p1"),
                        evidenced("POST", "/v2/charge", "p2"),
                    ],
                ),
                site(
                    "https://collect.metrics.test",
                    vec![evidenced("POST", "/beacon", "m1")],
                ),
            ];
            let bearer = [("Authorization", "Bearer made-up-token")];
            let json = "application/json";
            let captured = vec![
                call("w1", "https://www.shop.test/home", "Fetch", json, &[]),
                call("a1", "https://api.shop.test/v1/me", "XHR", json, &bearer),
                call(
                    "a2",
                    "https://api.shop.test/v1/orders",
                    "XHR",
                    json,
                    &bearer,
                ),
                call(
                    "a3",
                    "https://api.shop.test/v1/orders/7",
                    "XHR",
                    "",
                    &bearer,
                ),
                // Plain text answers: only the credential says it is an API.
                call(
                    "p1",
                    "https://pay.partner.test/v2/cards",
                    "Fetch",
                    "text/plain",
                    &bearer,
                ),
                call(
                    "p2",
                    "https://pay.partner.test/v2/charge",
                    "Fetch",
                    "text/plain",
                    &bearer,
                ),
                // A beacon sent with fetch: a cookie, no credential header, no JSON.
                call(
                    "m1",
                    "https://collect.metrics.test/beacon",
                    "Fetch",
                    "",
                    &[("Cookie", "uid=made-up")],
                ),
            ];
            (shelf, captured)
        }

        #[test]
        fn the_site_hosts_and_an_api_of_another_domain_get_sections() {
            let (shelf, captured) = four_hosts();
            let seen = [seen("https://ads.other.test", "GET", "/pixel")];
            let hosts = api_hosts(&shelf, &seen, &from_pages(&shelf, &captured), WWW);
            let full: Vec<(&str, Why)> = hosts
                .full
                .iter()
                .map(|host| (host.site.title.as_str(), host.why))
                .collect();
            assert_eq!(
                full,
                [
                    ("api.shop.test", Why::SameSite),
                    ("pay.partner.test", Why::CalledAsApi),
                    ("www.shop.test", Why::SameSite),
                ]
            );
            // The map saw ads.other.test, but no page of the site called it.
            assert_eq!(hosts.others, [("collect.metrics.test".to_owned(), 1)]);
        }

        /// The folders an export of `hosts` writes under `root`, with the sign-in each
        /// host gets from `captured` and the jar `cookie`.
        fn export_folders(
            hosts: &ApiHosts,
            captured: &[StoredRequest],
            cookie: &str,
            root: &std::path::Path,
        ) -> Vec<rever_api_export::folder::Export> {
            let mut bundles: Vec<ApiBundle> = hosts
                .full
                .iter()
                .map(|host| api_bundle(&host.site, captured, "rever test", &Record::new()))
                .collect();
            unique_sites(&mut bundles);
            hosts
                .full
                .iter()
                .zip(bundles)
                .map(|(host, bundle)| {
                    let sign_in =
                        export_sign_in(host, captured, Some(cookie.to_owned())).map(|headers| {
                            rever_api_export::folder::SignIn {
                                headers,
                                captured_at: 0,
                            }
                        });
                    rever_api_export::folder::Export::of_bundle(
                        bundle,
                        0,
                        root,
                        std::path::Path::new("rever"),
                        sign_in,
                    )
                })
                .collect()
        }

        /// An empty folder of its own under the system's temp folder.
        fn scratch(name: &str) -> std::path::PathBuf {
            let dir = std::env::temp_dir()
                .join(format!("rever-scan-report-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            dir
        }

        #[test]
        fn only_the_hosts_of_the_target_site_get_the_sign_in() {
            let (shelf, captured) = four_hosts();
            let hosts = api_hosts(&shelf, &[], &from_pages(&shelf, &captured), WWW);
            let root = scratch("sign-in");
            let exports = export_folders(&hosts, &captured, "sid=made-up", &root);
            let mut secrets: Vec<(&str, bool)> = Vec::new();
            for (host, export) in hosts.full.iter().zip(&exports) {
                export.write().expect("the export writes");
                let file = export.dir.join(rever_api_export::folder::SECRETS_JSON);
                secrets.push((host.site.title.as_str(), file.exists()));
            }
            let api = std::fs::read_to_string(
                exports[0].dir.join(rever_api_export::folder::SECRETS_JSON),
            )
            .expect("the site's folder has secrets.json");
            let _ = std::fs::remove_dir_all(&root);
            assert_eq!(
                secrets,
                [
                    ("api.shop.test", true),
                    ("pay.partner.test", false),
                    ("www.shop.test", true),
                ]
            );
            assert!(
                api.contains("Bearer made-up") && api.contains("sid=made-up"),
                "{api}"
            );
            // The partner's bearer header was captured, and still stays out.
            let partner = &hosts.full[1];
            assert_eq!(partner.why, Why::CalledAsApi);
            assert_eq!(
                export_sign_in(partner, &captured, Some("sid=made-up".into())),
                None
            );
            assert_eq!(
                unsigned_note(std::slice::from_ref(&partner.site.title), Lang::En).as_deref(),
                Some(
                    "Your sign-in was left out for pay.partner.test: it is not the scan target's site."
                )
            );
        }

        #[test]
        fn a_tenant_of_a_shared_hosting_suffix_is_a_site_of_its_own() {
            for (target, origin, same) in [
                (
                    "https://myapp.vercel.app/",
                    "https://other.vercel.app",
                    false,
                ),
                (
                    "https://myapp.vercel.app/",
                    "https://api.myapp.vercel.app",
                    true,
                ),
                (
                    "https://user.github.io/app",
                    "https://other.github.io",
                    false,
                ),
                (
                    "https://shop.herokuapp.com/",
                    "https://evil.herokuapp.com",
                    false,
                ),
                ("https://www.shop.co.kr/", "https://api.shop.co.kr", true),
                ("https://www.shop.co.kr/", "https://other.co.kr", false),
                ("https://www.shop.test/", "https://api.shop.test", true),
                (
                    "https://myapp.up.railway.app/",
                    "https://other.up.railway.app",
                    false,
                ),
                (
                    "https://myapp.up.railway.app/",
                    "https://api.myapp.up.railway.app",
                    true,
                ),
                (
                    "https://shop.myshopify.com/",
                    "https://other.myshopify.com",
                    false,
                ),
                (
                    "https://a.ngrok-free.app/",
                    "https://b.ngrok-free.app",
                    false,
                ),
                ("https://a.deno.dev/", "https://b.deno.dev", false),
                ("http://127.0.0.1:8780/", "http://127.0.0.1:9000", true),
                // The user's own machine is one site, whatever name a page uses for it.
                ("http://localhost:3000/", "http://127.0.0.1:8000", true),
                ("http://localhost:3000/", "http://127.0.0.2:8000", true),
                ("http://localhost:3000/", "http://[::1]:8000", true),
                ("http://127.0.0.1:3000/", "http://10.0.0.1:8000", false),
            ] {
                assert_eq!(same_site(target, origin), same, "{target} and {origin}");
            }
            // A sibling tenant the pages called with a bearer header gets a section of
            // another site, and no sign-in.
            let shelf = [
                site(
                    "https://myapp.vercel.app",
                    vec![evidenced("GET", "/api/me", "t1")],
                ),
                site(
                    "https://other.vercel.app",
                    vec![evidenced("GET", "/api/feed", "t2")],
                ),
            ];
            let bearer = [("Authorization", "Bearer made-up-token")];
            let json = "application/json";
            let captured = [
                call(
                    "t1",
                    "https://myapp.vercel.app/api/me",
                    "Fetch",
                    json,
                    &bearer,
                ),
                call(
                    "t2",
                    "https://other.vercel.app/api/feed",
                    "Fetch",
                    json,
                    &bearer,
                ),
            ];
            let hosts = api_hosts(
                &shelf,
                &[],
                &pages_of(&shelf, &captured, "https://myapp.vercel.app/"),
                "https://myapp.vercel.app/",
            );
            let signed: Vec<(&str, Why, bool)> = hosts
                .full
                .iter()
                .map(|host| {
                    let sign_in = export_sign_in(host, &captured, None);
                    (host.site.title.as_str(), host.why, sign_in.is_some())
                })
                .collect();
            assert_eq!(
                signed,
                [
                    ("myapp.vercel.app", Why::SameSite, true),
                    ("other.vercel.app", Why::CalledAsApi, false),
                ]
            );
        }

        #[test]
        fn the_sentence_about_hosts_without_sign_in_follows_the_notice_language() {
            let hosts = ["a.partner.test".to_owned(), "b.partner.test".to_owned()];
            assert_eq!(unsigned_note(&[], Lang::Ko), None);
            assert_eq!(
                unsigned_note(&hosts[..1], Lang::Ko).as_deref(),
                Some(
                    "a.partner.test에는 로그인 정보를 넣지 않았습니다. 스캔 대상과 다른 사이트입니다."
                )
            );
            assert_eq!(
                unsigned_note(&hosts, Lang::En).as_deref(),
                Some("Your sign-in was left out for 2 hosts that are not the scan target's site.")
            );
        }

        #[test]
        fn no_secret_value_reaches_the_report_the_map_or_the_notice() {
            let (shelf, captured) = four_hosts();
            let hosts = api_hosts(&shelf, &[], &from_pages(&shelf, &captured), WWW);
            let left_out = LeftOut {
                hidden: 1,
                parents: vec![("/reset?access_token=made-up-parent-token".to_owned(), 2)],
                ..LeftOut::default()
            };
            let mut input = api_report_input(ReportMeta::default(), WWW, &[], &hosts, 0);
            input.notes = report_notes(&hosts, &left_out, Lang::En, false);
            let html = rever_scan_report::render(&input);
            let map = api_map_markdown(&hosts, WWW, 0, &Summaries::default(), &left_out, Lang::En);
            let note =
                unsigned_note(&["pay.partner.test".to_owned()], Lang::En).unwrap_or_default();
            for text in [&html, &map, &note] {
                assert!(!text.contains("made-up"), "{text}");
            }
            assert!(map.contains("2 page(s) under `/reset?‹"), "{map}");
        }

        #[test]
        fn a_tracker_that_answers_json_to_a_fetch_gets_no_section() {
            let shelf = [site(
                "https://collect.tracker.test",
                vec![evidenced("POST", "/v1/events", "k1")],
            )];
            let captured = [call(
                "k1",
                "https://collect.tracker.test/v1/events",
                "Fetch",
                "application/json",
                &[],
            )];
            let hosts = api_hosts(&shelf, &[], &from_pages(&shelf, &captured), WWW);
            assert!(hosts.full.is_empty());
            assert_eq!(hosts.others, [("collect.tracker.test".to_owned(), 1)]);
        }

        #[test]
        fn another_domain_with_the_site_bearer_gets_a_section_and_one_with_its_own_key_does_not() {
            let shelf = [
                site(
                    "https://api.shop.test",
                    vec![evidenced("GET", "/v1/me", "s1")],
                ),
                site(
                    "https://data.partner.test",
                    vec![evidenced("GET", "/v2/items", "d1")],
                ),
                site(
                    "https://chat.widget.test",
                    vec![evidenced("GET", "/v1/boot", "c1")],
                ),
            ];
            let json = "application/json";
            let captured = [
                call(
                    "s1",
                    "https://api.shop.test/v1/me",
                    "XHR",
                    json,
                    &[("Authorization", "Bearer site-made-up")],
                ),
                call(
                    "d1",
                    "https://data.partner.test/v2/items",
                    "XHR",
                    json,
                    &[("Authorization", "Bearer site-made-up")],
                ),
                call(
                    "c1",
                    "https://chat.widget.test/v1/boot",
                    "XHR",
                    json,
                    &[("x-api-key", "widget-made-up")],
                ),
            ];
            let hosts = api_hosts(&shelf, &[], &from_pages(&shelf, &captured), WWW);
            let full: Vec<(&str, Why)> = hosts
                .full
                .iter()
                .map(|host| (host.site.title.as_str(), host.why))
                .collect();
            assert_eq!(
                full,
                [
                    ("api.shop.test", Why::SameSite),
                    ("data.partner.test", Why::CalledAsApi)
                ]
            );
            assert_eq!(hosts.others, [("chat.widget.test".to_owned(), 1)]);
        }

        #[test]
        fn an_api_of_another_domain_keeps_an_id_with_and_without_json() {
            let base = "https://data.partner.test";
            let id = "9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8";
            let key = [("Authorization", "Bearer site-made-up")];
            let captured = [
                tab_call("s1", "GET", "https://api.shop.test/v1/me", PAGE_TAB, &key),
                tab_call("d1", "GET", &format!("{base}/posts/{id}"), PAGE_TAB, &key),
                tab_call(
                    "d2",
                    "GET",
                    &format!("{base}/posts/{id}.json"),
                    PAGE_TAB,
                    &key,
                ),
            ];
            let paths = ["/posts/{id0}", "/posts/{id0}.json"];
            let shelf = [site(base, paths.map(|path| structure("GET", path)).into())];
            let hosts = api_hosts(&shelf, &[], &scan_calls(&captured), WWW);
            assert_eq!(hosts.full.len(), 1);
            let shown = hosts.full[0].site.endpoints.iter();
            assert_eq!(
                shown.map(|e| e.command.path.as_str()).collect::<Vec<_>>(),
                paths
            );
        }

        /// The capture of an API scan of `WWW` that started at 100 in `PAGE_TAB`, with
        /// the user's other browsing in tab 9.
        fn mixed_capture() -> (Vec<ShelfSite>, Vec<StoredRequest>) {
            let shelf = vec![
                site(
                    "https://api.shop.test",
                    vec![evidenced("GET", "/v1/me", "s1")],
                ),
                site(
                    "https://www.other-site.test",
                    vec![evidenced("GET", "/api/feed", "o1")],
                ),
                site(
                    "http://localhost:3000",
                    vec![evidenced("POST", "/api/save", "l1")],
                ),
                site("https://pixel.ads.test", vec![evidenced("GET", "/p", "a1")]),
                site(
                    "https://old.partner.test",
                    vec![evidenced("GET", "/v1/list", "e1")],
                ),
            ];
            let json = "application/json";
            let at = |mut row: StoredRequest, tab: u64, started_at: u64| {
                row.method = if row.request_id == "l1" {
                    "POST"
                } else {
                    "GET"
                }
                .to_owned();
                row.tab_id = Some(tab);
                row.started_at = started_at;
                row
            };
            let referred = |mut row: StoredRequest, referer: &str| {
                row.request_headers
                    .get_or_insert_with(Default::default)
                    .insert("Referer".to_owned(), referer.to_owned());
                row
            };
            let captured = vec![
                at(
                    call(
                        "s1",
                        "https://api.shop.test/v1/me",
                        "XHR",
                        json,
                        &[("Authorization", "Bearer site-made-up")],
                    ),
                    PAGE_TAB,
                    200,
                ),
                at(
                    call("a1", "https://pixel.ads.test/p", "Fetch", json, &[]),
                    PAGE_TAB,
                    210,
                ),
                // The user's other browsing, in another tab during the scan.
                at(
                    call(
                        "o1",
                        "https://www.other-site.test/api/feed",
                        "Fetch",
                        json,
                        &[("Authorization", "Bearer other-made-up")],
                    ),
                    9,
                    220,
                ),
                at(
                    call("l1", "http://localhost:3000/api/save", "Fetch", json, &[]),
                    9,
                    230,
                ),
                // Before the scan, from a page of the site: the earlier session.
                at(
                    referred(
                        call("e1", "https://old.partner.test/v1/list", "Fetch", json, &[]),
                        "https://www.shop.test/list",
                    ),
                    9,
                    50,
                ),
            ];
            (shelf, captured)
        }

        fn scan_calls(captured: &[StoredRequest]) -> SiteCalls {
            let mut calls = SiteCalls::default();
            calls.read(captured, WWW, 100, &HashSet::from([PAGE_TAB]));
            calls
        }

        #[test]
        fn hosts_the_pages_never_called_are_not_in_the_report() {
            let (shelf, captured) = mixed_capture();
            let seen = [
                seen("https://api.shop.test", "GET", "/v1/me"),
                seen("https://www.other-site.test", "GET", "/api/feed"),
                seen("http://localhost:3000", "POST", "/api/save"),
            ];
            let hosts = api_hosts(&shelf, &seen, &scan_calls(&captured), WWW);
            let full: Vec<&str> = hosts
                .full
                .iter()
                .map(|host| host.site.title.as_str())
                .collect();
            assert_eq!(full, ["api.shop.test"]);
            assert_eq!(
                hosts.others,
                [
                    ("pixel.ads.test".to_owned(), 1),
                    ("old.partner.test".to_owned(), 1)
                ]
            );
            let meta = ReportMeta::default();
            let input = api_report_input(meta, WWW, &seen, &hosts, 100);
            let map = api_map_markdown(
                &hosts,
                WWW,
                100,
                &Summaries::default(),
                &LeftOut::default(),
                Lang::En,
            );
            let html = rever_scan_report::render(&input);
            for unrelated in ["other-site", "localhost"] {
                assert!(!map.contains(unrelated), "{unrelated} in the map: {map}");
                assert!(!html.contains(unrelated), "{unrelated} in the HTML");
                assert!(
                    input
                        .endpoints
                        .iter()
                        .all(|row| !row.host.contains(unrelated))
                );
            }
            // The summary step reads these rows: only hosts with a section.
            let summarized: Vec<&str> = input
                .endpoints
                .iter()
                .map(|row| row.host.as_str())
                .collect();
            assert_eq!(summarized, ["api.shop.test"]);
            // The export writes one folder per host with a section.
            let root = scratch("scope");
            let folders = export_folders(&hosts, &captured, "sid=made-up", &root);
            let _ = std::fs::remove_dir_all(&root);
            assert_eq!(folders.len(), 1);
        }

        /// A captured call of `method` to `url` in `tab`, with `headers`.
        fn tab_call(
            id: &str,
            method: &str,
            url: &str,
            tab: u64,
            headers: &[(&str, &str)],
        ) -> StoredRequest {
            StoredRequest {
                method: method.to_owned(),
                tab_id: Some(tab),
                started_at: 200,
                ..call(id, url, "Fetch", "application/json", headers)
            }
        }

        #[test]
        fn a_local_target_keeps_its_api_port_and_leaves_the_other_projects_out() {
            const LOCAL: &str = "http://127.0.0.1:8120/";
            let shelf = vec![
                site(
                    "http://127.0.0.1:8120",
                    vec![evidenced("GET", "/api/page", "t1")],
                ),
                site(
                    "http://127.0.0.1:8080",
                    vec![
                        evidenced("GET", "/api/items", "t2"),
                        evidenced("POST", "/api/items", "t3"),
                    ],
                ),
                site(
                    "http://localhost:3000",
                    vec![
                        evidenced("POST", "/api/save", "u1"),
                        seen_at("/_next/static/chunks/x.js", 200),
                    ],
                ),
            ];
            let bearer = [("Authorization", "Bearer local-made-up-token")];
            let captured = [
                tab_call("t1", "GET", "http://127.0.0.1:8120/api/page", PAGE_TAB, &[]),
                tab_call(
                    "t2",
                    "GET",
                    "http://127.0.0.1:8080/api/items",
                    PAGE_TAB,
                    &bearer,
                ),
                tab_call(
                    "t3",
                    "POST",
                    "http://127.0.0.1:8080/api/items",
                    PAGE_TAB,
                    &bearer,
                ),
                // The user's own tab on another local project, with its own page as Referer.
                tab_call(
                    "u1",
                    "POST",
                    "http://localhost:3000/api/save",
                    9,
                    &[
                        ("Referer", "http://localhost:3000/"),
                        ("Authorization", "Bearer other-made-up-token"),
                    ],
                ),
                tab_call(
                    "u2",
                    "GET",
                    "http://localhost:3000/_next/static/chunks/x.js",
                    9,
                    &[],
                ),
            ];
            let mut calls = SiteCalls::default();
            calls.read(&captured, LOCAL, 100, &HashSet::from([PAGE_TAB]));
            let all = vec![
                seen("http://127.0.0.1:8120", "GET", "/api/page"),
                seen("http://127.0.0.1:8080", "GET", "/api/items"),
                seen("http://localhost:3000", "POST", "/api/save"),
                seen("http://localhost:3000", "GET", "/_next/static/chunks/x.js"),
            ];
            let seen = scope_seen(api_seen(all.clone(), 100), &calls, LOCAL);
            let hosts = api_hosts(&api_shelf(&shelf, 100), &seen, &calls, LOCAL);
            let full: Vec<(&str, Why)> = hosts
                .full
                .iter()
                .map(|host| (host.site.title.as_str(), host.why))
                .collect();
            assert_eq!(
                full,
                [
                    ("127.0.0.1:8080", Why::SameSite),
                    ("127.0.0.1:8120", Why::SameSite)
                ]
            );
            assert!(hosts.others.is_empty(), "{:?}", hosts.others);
            let input = api_report_input(ReportMeta::default(), LOCAL, &seen, &hosts, 100);
            let framework =
                framework_rows(&shelf, &scope_seen(all, &calls, LOCAL), &hosts, LOCAL, 100);
            let items = crate::scan_summary::items(&input.endpoints, &[]);
            assert_eq!(items.len(), 3);
            let map = api_map_markdown(
                &hosts,
                LOCAL,
                100,
                &Summaries::default(),
                &LeftOut::default(),
                Lang::En,
            );
            let html = rever_scan_report::render(&input);
            let bundles: Vec<String> = hosts
                .full
                .iter()
                .map(|host| {
                    let bundle = api_bundle(&host.site, &captured, "rever test", &Record::new());
                    let sign_in = export_sign_in(host, &captured, None);
                    format!(
                        "{}{sign_in:?}",
                        serde_json::to_string(&bundle).expect("a bundle serializes")
                    )
                })
                .collect();
            for text in [map.as_str(), html.as_str()]
                .into_iter()
                .chain(bundles.iter().map(String::as_str))
            {
                assert!(!text.contains("3000"), "{text}");
                assert!(!text.contains("other-made-up-token"), "{text}");
            }
            assert!(
                input
                    .endpoints
                    .iter()
                    .chain(&framework)
                    .all(|row| !row.host.contains("3000"))
            );
        }

        #[test]
        fn a_local_scan_summarizes_only_its_origin_and_the_api_port_it_called() {
            const LOCAL: &str = "http://127.0.0.1:8765/";
            let at = |method: &str, path: &str, when: u64| ShelfEndpoint {
                last_seen: when,
                ..structure(method, path)
            };
            let shelf = vec![
                site(
                    "http://127.0.0.1:8765",
                    vec![at("GET", "/api/page", 200), at("GET", "/api/old", 50)],
                ),
                site("http://127.0.0.1:8766", vec![at("GET", "/api/items", 200)]),
                // Earlier sessions: another local project, another local test site and a
                // public host.
                site("http://localhost:3000", vec![at("POST", "/api/save", 50)]),
                site("http://127.0.0.1:8120", vec![at("GET", "/api/x", 50)]),
                site("https://feed.public.test", vec![at("GET", "/v1/feed", 50)]),
            ];
            let captured = [
                tab_call("p1", "GET", "http://127.0.0.1:8765/api/page", PAGE_TAB, &[]),
                tab_call(
                    "p2",
                    "GET",
                    "http://127.0.0.1:8766/api/items",
                    PAGE_TAB,
                    &[],
                ),
                // The user's own tab on another local project, during the scan.
                tab_call(
                    "u1",
                    "POST",
                    "http://localhost:3000/api/save",
                    9,
                    &[("Referer", "http://localhost:3000/")],
                ),
            ];
            let mut calls = SiteCalls::default();
            calls.read(&captured, LOCAL, 100, &HashSet::from([PAGE_TAB]));
            let all = vec![
                seen("http://127.0.0.1:8765", "GET", "/api/page"),
                seen("http://127.0.0.1:8766", "GET", "/api/items"),
                seen("http://localhost:3000", "POST", "/api/save"),
            ];
            assert!(!calls.origin_called("http://localhost:3000"));
            let seen = scope_seen(api_seen(all, 100), &calls, LOCAL);
            assert_eq!(seen.len(), 2);
            let hosts = api_hosts(&api_shelf(&shelf, 100), &seen, &calls, LOCAL);
            let input = api_report_input(ReportMeta::default(), LOCAL, &seen, &hosts, 100);
            let items = crate::scan_summary::items(&input.endpoints, &[]);
            assert_eq!(
                crate::scan_summary::start_line(
                    items.len(),
                    crate::scan_summary::seen_now(&items),
                    0
                ),
                "Summarizing 3 endpoint(s). 2 were seen in this scan and 1 in an earlier session"
            );
            let mut origins: Vec<&str> = input
                .endpoints
                .iter()
                .map(|row| row.host.as_str())
                .collect();
            origins.sort_unstable();
            origins.dedup();
            assert_eq!(origins, ["127.0.0.1:8765", "127.0.0.1:8766"]);
            assert!(hosts.others.is_empty(), "{:?}", hosts.others);
            let map = api_map_markdown(
                &hosts,
                LOCAL,
                100,
                &Summaries::default(),
                &LeftOut::default(),
                Lang::En,
            );
            let html = rever_scan_report::render(&input);
            for text in [map.as_str(), html.as_str()] {
                for other in ["3000", "8120", "feed.public.test"] {
                    assert!(!text.contains(other), "{other}: {text}");
                }
            }
            let bundles: Vec<String> = hosts
                .full
                .iter()
                .map(|host| {
                    serde_json::to_string(&api_bundle(
                        &host.site,
                        &captured,
                        "rever test",
                        &Record::new(),
                    ))
                    .expect("a bundle serializes")
                })
                .collect();
            assert_eq!(bundles.len(), 2);
            assert!(
                bundles
                    .iter()
                    .all(|text| !text.contains("/api/save") && !text.contains("/v1/feed"))
            );
        }

        #[test]
        fn a_host_of_the_site_the_pages_never_called_is_out() {
            let shelf = vec![
                site(
                    "https://www.shop.test",
                    vec![evidenced("GET", "/api/home", "w1")],
                ),
                // A subdomain the user browsed weeks ago.
                site(
                    "https://mail.shop.test",
                    vec![evidenced("GET", "/api/inbox", "m1")],
                ),
            ];
            let captured = [tab_call(
                "w1",
                "GET",
                "https://www.shop.test/api/home",
                PAGE_TAB,
                &[],
            )];
            let calls = scan_calls(&captured);
            let all = vec![
                seen("https://www.shop.test", "GET", "/api/home"),
                seen("https://mail.shop.test", "GET", "/api/inbox"),
            ];
            let seen = scope_seen(all, &calls, WWW);
            assert_eq!(seen.len(), 1);
            let hosts = api_hosts(&shelf, &seen, &calls, WWW);
            let full: Vec<&str> = hosts
                .full
                .iter()
                .map(|host| host.site.title.as_str())
                .collect();
            assert_eq!(full, ["www.shop.test"]);
            assert!(hosts.others.is_empty());
            let input = api_report_input(ReportMeta::default(), WWW, &seen, &hosts, 100);
            assert!(
                input
                    .endpoints
                    .iter()
                    .all(|row| row.host == "www.shop.test")
            );
        }

        #[test]
        fn a_partner_path_only_the_user_tab_sent_is_not_a_row() {
            let shelf = vec![
                site(
                    "https://api.shop.test",
                    vec![evidenced("GET", "/v1/me", "s1")],
                ),
                site(
                    "https://data.partner.test",
                    vec![evidenced("GET", "/v2/items", "d1")],
                ),
            ];
            let bearer = [("Authorization", "Bearer site-made-up-token")];
            let captured = [
                tab_call(
                    "s1",
                    "GET",
                    "https://api.shop.test/v1/me",
                    PAGE_TAB,
                    &bearer,
                ),
                tab_call(
                    "d1",
                    "GET",
                    "https://data.partner.test/v2/items",
                    PAGE_TAB,
                    &bearer,
                ),
                tab_call(
                    "d2",
                    "GET",
                    "https://data.partner.test/v2/private",
                    9,
                    &bearer,
                ),
            ];
            let calls = scan_calls(&captured);
            let all = vec![
                seen("https://data.partner.test", "GET", "/v2/items"),
                seen("https://data.partner.test", "GET", "/v2/private"),
            ];
            let seen = scope_seen(all, &calls, WWW);
            let paths: Vec<&str> = seen.iter().map(|ep| ep.path.as_str()).collect();
            assert_eq!(paths, ["/v2/items"]);
            let hosts = api_hosts(&shelf, &seen, &calls, WWW);
            let input = api_report_input(ReportMeta::default(), WWW, &seen, &hosts, 100);
            assert!(input.endpoints.iter().all(|row| row.path != "/v2/private"));
        }

        #[test]
        fn a_placeholder_bearer_is_not_the_site_key() {
            let null = [("Authorization", "Bearer null")];
            let short = [("x-api-key", "abc")];
            let captured = [
                tab_call("s1", "GET", "https://api.shop.test/v1/me", PAGE_TAB, &null),
                tab_call(
                    "s2",
                    "GET",
                    "https://api.shop.test/v1/cart",
                    PAGE_TAB,
                    &short,
                ),
                tab_call(
                    "c1",
                    "GET",
                    "https://chat.widget.test/v1/boot",
                    PAGE_TAB,
                    &null,
                ),
                tab_call(
                    "c2",
                    "GET",
                    "https://chat.widget.test/v1/ping",
                    PAGE_TAB,
                    &short,
                ),
            ];
            let calls = scan_calls(&captured);
            assert!(calls.origin_called("https://chat.widget.test"));
            assert!(!calls.carries_site_key("https://chat.widget.test"));
        }

        #[test]
        fn read_ids_leave_with_the_ring() {
            let captured = [
                tab_call("r1", "GET", "https://www.shop.test/api/a", PAGE_TAB, &[]),
                tab_call("r2", "GET", "https://www.shop.test/api/b", PAGE_TAB, &[]),
            ];
            let mut calls = scan_calls(&captured);
            assert_eq!(calls.read.len(), 2);
            calls.read(&captured[1..], WWW, 100, &HashSet::from([PAGE_TAB]));
            assert_eq!(calls.read.len(), 1);
            // What was learned stays.
            assert!(calls.called("GET", "https://www.shop.test", "/api/a"));
        }

        #[test]
        fn a_call_from_the_site_before_the_scan_counts_by_its_referer() {
            let (_, captured) = mixed_capture();
            let calls = scan_calls(&captured);
            assert!(calls.origin_called("https://old.partner.test"));
            assert!(!calls.origin_called("https://www.other-site.test"));
            assert!(!calls.origin_called("http://localhost:3000"));
            // The other tab's bearer is not the site's.
            assert!(!calls.carries_site_key("https://www.other-site.test"));
        }

        #[test]
        fn hosts_that_slug_alike_get_folders_of_their_own() {
            let shelf = [
                site("https://api.shop.test", vec![structure("GET", "/v1/me")]),
                site("https://api-shop.test", vec![structure("GET", "/v1/me")]),
                site("http://api.shop.test", vec![structure("GET", "/v1/you")]),
            ];
            let mut bundles: Vec<ApiBundle> = shelf
                .iter()
                .map(|site| api_bundle(site, &[], "rever test", &Record::new()))
                .collect();
            let before: Vec<String> = bundles.iter().map(|b| b.site.clone()).collect();
            unique_sites(&mut bundles);
            let after: Vec<String> = bundles.iter().map(|b| b.site.clone()).collect();
            let unique: HashSet<&String> = after.iter().collect();
            assert_eq!(unique.len(), 3, "{before:?} became {after:?}");
            assert_eq!(after[0], before[0]);
            assert!(after[1].starts_with(&before[1]), "{after:?}");
        }

        #[test]
        fn the_map_has_a_section_per_host_and_lists_the_rest_by_name() {
            let (shelf, captured) = four_hosts();
            let hosts = api_hosts(&shelf, &[], &from_pages(&shelf, &captured), WWW);
            let map = api_map_markdown(
                &hosts,
                WWW,
                0,
                &Summaries::new(),
                &LeftOut::default(),
                Lang::En,
            );
            let at = |text: &str| map.find(text).unwrap_or_else(|| panic!("{text}\n{map}"));
            assert!(
                map.starts_with("# API map of www.shop.test\n\n6 endpoint(s) on 3 host(s).\n\n"),
                "{map}"
            );
            let api = at("## api.shop.test\n\nSame site as the scan target.");
            let partner =
                at("## pay.partner.test\n\nAnother site. The scanned pages called it as an API.");
            let page = at("## www.shop.test\n\nSame site as the scan target.");
            assert!(api < partner && partner < page, "{map}");
            // One spec block per host, each with its own base URL.
            assert_eq!(map.matches("```\n").count(), 6, "{map}");
            for base in [
                "https://api.shop.test",
                "https://pay.partner.test",
                "https://www.shop.test",
            ] {
                assert!(map.contains(base), "{base}\n{map}");
            }
            assert!(
                map.ends_with(
                    "## Other hosts\n\nThe pages also called these hosts. They are not mapped:\n\n\
                     - collect.metrics.test: 1 endpoint(s)\n"
                ),
                "{map}"
            );
            assert!(!map.contains("/beacon"), "{map}");
            let korean = api_map_markdown(
                &hosts,
                WWW,
                0,
                &Summaries::new(),
                &LeftOut::default(),
                Lang::Ko,
            );
            for line in [
                "호스트 3곳에서 엔드포인트 6개를 찾았습니다.",
                "다른 사이트입니다. 스캔한 페이지가 이 호스트를 API로 호출했습니다.",
                "## 다른 호스트",
                "- collect.metrics.test: 엔드포인트 1개",
            ] {
                assert!(korean.contains(line), "{line}\n{korean}");
            }
        }

        #[test]
        fn every_host_says_how_many_of_its_endpoints_have_no_summary() {
            let (shelf, captured) = four_hosts();
            let hosts = api_hosts(&shelf, &[], &from_pages(&shelf, &captured), WWW);
            let summaries: Summaries = [(
                crate::scan_summary::key("api.shop.test", "GET", "/v1/me"),
                rever_scan_report::Summary {
                    purpose: "Reads the user.".to_owned(),
                    detail: String::new(),
                },
            )]
            .into_iter()
            .collect();
            let map = api_map_markdown(&hosts, WWW, 0, &summaries, &LeftOut::default(), Lang::En);
            for line in [
                "1 of the 3 endpoint(s) of api.shop.test summarized.",
                "0 of the 2 endpoint(s) of pay.partner.test summarized.",
            ] {
                assert!(map.contains(line), "{line}\n{map}");
            }
        }

        #[test]
        fn notes_say_what_the_scan_left_out_in_the_app_language() {
            let (shelf, captured) = four_hosts();
            let seen = [
                seen("https://api.shop.test", "GET", "/v1/me"),
                seen("https://api.shop.test", "GET", "/v1/evicted"),
            ];
            let hosts = api_hosts(&shelf, &seen, &from_pages(&shelf, &captured), WWW);
            let left_out = LeftOut {
                hidden: 4,
                parents: vec![("/article/*".to_owned(), 13)],
                ledger_full: 2,
                ..LeftOut::default()
            };
            assert_eq!(
                report_notes(&hosts, &left_out, Lang::En, true),
                [
                    "13 page(s) under `/article/*` were left out.",
                    "2 page(s) were left out: the page ledger was full.",
                    "4 static file(s) and preflight (OPTIONS) call(s) are left out of this map.",
                    "1 endpoint(s) the scan saw on api.shop.test have no command in this map or \
                     the export. The Client shelf keeps the newest 200 of a host.",
                ]
            );
            let korean = report_notes(&hosts, &left_out, Lang::Ko, false);
            assert_eq!(korean[0], "/article/* 아래 페이지 13개를 넣지 않았습니다.");
            assert_eq!(
                korean[1],
                "페이지 장부가 가득 차서 페이지 2개를 넣지 않았습니다."
            );
            let map = api_map_markdown(&hosts, WWW, 0, &Summaries::new(), &left_out, Lang::En);
            assert!(
                map.contains("6 endpoint(s) on 3 host(s).\n\n13 page(s) under `/article/*`"),
                "{map}"
            );
        }

        #[test]
        fn a_call_only_a_script_names_is_listed_with_its_place() {
            let seen = [seen("https://api.shop.test", "GET", "/v9/orders/:id")];
            let named = |method: &str, url: &str| SourceEndpoint {
                method: method.to_owned(),
                url: url.to_owned(),
                script: "https://www.shop.test/app.js".to_owned(),
                line: 12,
                ..SourceEndpoint::default()
            };
            let found = SourceFindings {
                endpoints: vec![
                    named("POST", "https://api.shop.test/v9/orders"),
                    // In the list already.
                    named("GET", "https://api.shop.test/v9/orders/{id}"),
                    // Nobody knows its method, and nothing else has the path of the first.
                    named(UNKNOWN_METHOD, "https://api.shop.test/v9/teams"),
                    named(UNKNOWN_METHOD, "https://api.shop.test/v9/orders"),
                    // No page called anything there: its start may be missing.
                    named("GET", "https://api.shop.test/orders"),
                ],
                // An address in the markup of a page is whole.
                markup: vec![SourceEndpoint {
                    line: 0,
                    ..named("DELETE", "https://api.shop.test/session")
                }],
                ..SourceFindings::default()
            };
            let listed = [EndpointRow {
                host: "api.shop.test".to_owned(),
                method: "GET".to_owned(),
                path: "/v9/orders/{id0}".to_owned(),
                ..EndpointRow::default()
            }];
            // Only the beginning of what was called.
            let beginning = SourceFindings {
                endpoints: vec![named("POST", "https://api.shop.test/v9/")],
                ..SourceFindings::default()
            };
            assert!(named_rows(&beginning, WWW, &seen, &[], &[]).is_empty());
            // Nothing of its folder was called, and it is a program with its method all the same.
            let program = |method| named(method, "https://api.shop.test/old/list.do");
            let programs = SourceFindings {
                endpoints: vec![program("POST"), program(UNKNOWN_METHOD)],
                ..SourceFindings::default()
            };
            let (rows, left_out) = named_and_left_out(&programs, WWW, &seen, &[], &[]);
            assert_eq!((rows.len(), &*rows[0].method), (1, "POST"));
            assert_eq!(left_out.into_values().sum::<usize>(), 1);
            // The analyst read this one, in a script that only the scan fetched.
            let read = [SourceEndpoint {
                unloaded: true,
                ..named("PUT", "https://api.shop.test/v9/orders/{id}/note")
            }];
            let rows = named_rows(&found, WWW, &seen, &read, &listed);
            let rows: Vec<_> = rows
                .iter()
                .map(|row| {
                    (
                        &*row.method,
                        &*row.host,
                        &*row.path,
                        row.named_in.as_deref(),
                    )
                })
                .collect();
            let place = Some("/app.js line 12");
            assert_eq!(
                rows,
                [
                    ("DELETE", "api.shop.test", "/session", Some("/app.js")),
                    ("POST", "api.shop.test", "/v9/orders", place),
                    ("?", "api.shop.test", "/v9/teams", place),
                    (
                        "PUT",
                        "api.shop.test",
                        "/v9/orders/:id/note",
                        Some("/app.js line 12 (no page of the scan loaded this script)")
                    )
                ]
            );
        }

        #[test]
        fn notes_name_what_nobody_pressed_with_the_reason() {
            let on =
                |label: &str, why| ("http://a.test/box?id=1".to_owned(), label.to_owned(), why);
            let mut controls = vec![
                on("button \"Log out\"", Unpressed::Never),
                on("button \"Undo\"", Unpressed::Left),
                on("button \"Yes\"", Unpressed::Question),
            ];
            assert_eq!(
                unpressed_notes(&controls, Lang::En),
                [
                    "1 control(s) were not pressed, since their names say that they send, pay, \
                     sign out or change your own site: button \"Log out\" (/box).",
                    "1 control(s) were not pressed, since they answer the question before \
                     something is deleted: button \"Yes\" (/box).",
                    "1 control(s) were not pressed, since they did not show again: \
                     button \"Undo\" (/box)."
                ]
            );
            controls.extend((0..12).map(|n| on(&format!("button \"{n}\""), Unpressed::Left)));
            let korean = unpressed_notes(&controls, Lang::Ko);
            assert!(
                korean[2].contains("13") && korean[2].contains("1개 더"),
                "{korean:?}"
            );
        }

        #[test]
        fn notes_say_which_groups_hosts_and_pages_the_scan_closed_in_the_app_language() {
            let (shelf, captured) = four_hosts();
            let hosts = api_hosts(&shelf, &[], &from_pages(&shelf, &captured), WWW);
            let left_out = LeftOut {
                shapes: vec![("/article/*".to_owned(), 5), ("/tag/".to_owned(), 3)],
                hosts: vec![("blog.shop.test".to_owned(), 41)],
                unfinished: (2, 100),
                scripts: (380, 120),
                unstarted: [(3, [2, 5, 1]), (1, [0, 4, 0])],
                tokens: 1_500_000,
                ..LeftOut::default()
            };
            assert_eq!(
                report_notes(&hosts, &left_out, Lang::En, true),
                [
                    "5 page(s) of `/article/*` were left out: its pages found no new endpoint.",
                    "3 page(s) of `/tag/` were left out: its pages found no new endpoint.",
                    "41 page(s) on blog.shop.test were left out: its pages found no new endpoint.",
                    "2 page(s) were left unfinished: new endpoints still came after 100 actions.",
                    "380 script(s) that no page of the scan loaded were not read. A scan reads 120 of them at most.",
                    "3 job(s) for agents did not begin, since the scan had used its 1500000 tokens: 2 form(s), 5 control(s) and 1 call(s) are left.",
                    "1 job(s) for agents did not begin, since the ones before found nothing new: 0 form(s), 4 control(s) and 0 call(s) are left.",
                ]
            );
            assert_eq!(
                report_notes(&hosts, &left_out, Lang::Ko, false),
                [
                    "/article/* 페이지에서 새 엔드포인트가 나오지 않아 페이지 5개를 넣지 않았습니다.",
                    "/tag/ 페이지에서 새 엔드포인트가 나오지 않아 페이지 3개를 넣지 않았습니다.",
                    "blog.shop.test 페이지에서 새 엔드포인트가 나오지 않아 페이지 41개를 넣지 않았습니다.",
                    "동작 100번 뒤에도 새 엔드포인트가 나와서 페이지 2개를 끝내지 못했습니다.",
                    "스캔이 연 페이지에서 불러오지 않은 스크립트 380개는 읽지 않았습니다. 스캔은 이런 스크립트를 최대 120개까지 읽습니다.",
                    "스캔이 토큰 1500000개를 다 써서 에이전트 작업 3개를 시작하지 않았습니다. 폼 2개와 요소 5개와 호출 1개가 남았습니다.",
                    "앞선 에이전트들이 새 호출을 찾지 못해 에이전트 작업 1개를 시작하지 않았습니다. 폼 0개와 요소 4개와 호출 0개가 남았습니다.",
                ]
            );
        }

        #[test]
        fn hidden_files_count_on_every_host_with_a_section() {
            let (mut shelf, captured) = four_hosts();
            let framework = |path: &str| seen_at(path, 100);
            // The target holds framework files only.
            shelf[0].endpoints = vec![
                framework("/_next/static/chunks/a.js"),
                framework("/_next/data/b1/home.json"),
            ];
            shelf[1].endpoints.push(framework("/_next/static/b.js"));
            shelf[2].endpoints.push(framework("/_next/data/b1/x.json"));
            // A host listed by name only: its files are not this map's.
            shelf[3].endpoints.push(framework("/_next/static/c.js"));
            let read = api_shelf(&shelf, 0);
            let hosts = api_hosts(&read, &[], &from_pages(&read, &captured), WWW);
            let titles: Vec<&str> = hosts
                .full
                .iter()
                .map(|host| host.site.title.as_str())
                .collect();
            assert_eq!(titles, ["api.shop.test", "pay.partner.test"]);
            assert_eq!(framework_rows(&shelf, &[], &hosts, WWW, 0).len(), 4);
            // The other hosts still have their sections: not an empty scan.
            let map = api_map_markdown(&hosts, WWW, 0, &Summaries::new(), &hidden(4), Lang::En);
            assert!(map.contains("## api.shop.test"), "{map}");
            assert!(map.contains("5 endpoint(s) on 2 host(s)."), "{map}");
            assert!(!map.contains("No API endpoint"), "{map}");
        }

        #[test]
        fn preflights_are_held_behind_the_switch_and_left_out_of_everything_else() {
            let at = |method: &str, path: &str| ShelfEndpoint {
                last_seen: 100,
                ..structure(method, path)
            };
            let shelf = [site(
                ORIGIN,
                vec![
                    at("POST", "/api/save"),
                    // The twin of the call above.
                    at("OPTIONS", "/api/save"),
                    // A preflight with no call the shelf kept.
                    at("OPTIONS", "/api/lone"),
                ],
            )];
            let saw = vec![
                seen(ORIGIN, "POST", "/api/save"),
                seen(ORIGIN, "OPTIONS", "/api/save"),
                seen(ORIGIN, "OPTIONS", "/api/lone"),
            ];
            let hosts = api_hosts(&api_shelf(&shelf, 100), &[], &SiteCalls::default(), ORIGIN);
            let mut input = api_report_input(
                ReportMeta::default(),
                ORIGIN,
                &api_seen(saw.clone(), 100),
                &hosts,
                100,
            );
            let methods: Vec<&str> = input.endpoints.iter().map(|e| e.method.as_str()).collect();
            assert_eq!(methods, ["POST"]);
            // The summary step never receives one.
            let items = crate::scan_summary::items(&input.endpoints, &[]);
            assert_eq!(items.len(), 1);
            let rows = framework_rows(&shelf, &saw, &hosts, ORIGIN, 100);
            let held: Vec<(&str, &str, bool)> = rows
                .iter()
                .map(|row| (row.method.as_str(), row.path.as_str(), row.framework))
                .collect();
            assert_eq!(held, [("OPTIONS", "/api/lone", true)]);
            input.endpoints.extend(rows);
            input.framework_label = Lang::En.t("apiScan.report.frameworkFiles").to_owned();
            let html = rever_scan_report::render(&input);
            assert!(
                html.contains("Static files and preflights (1)</label>"),
                "{html}"
            );
            // With the switch off one endpoint is counted, and it alone can be summarized.
            assert!(
                html.contains("<b>1</b><span>Endpoints</span>")
                    && !html.contains("Endpoints summarized"),
                "{html}"
            );
            let left_out = hidden(framework_rows(&shelf, &saw, &hosts, ORIGIN, 100).len());
            let map = api_map_markdown(&hosts, ORIGIN, 100, &Summaries::new(), &left_out, Lang::En);
            assert!(!map.contains("OPTIONS /"), "{map}");
            assert!(
                map.contains("1 static file(s) and preflight (OPTIONS) call(s)"),
                "{map}"
            );
            let bundle = api_bundle(&hosts.full[0].site, &[], "rever test", &Record::new());
            let text = serde_json::to_string(&bundle).expect("a bundle serializes");
            assert!(!text.contains("OPTIONS"), "{text}");
        }

        #[test]
        fn the_html_holds_framework_files_behind_a_switch_that_starts_off() {
            let shelf = [site(
                ORIGIN,
                vec![
                    seen_at("/api/me", 100),
                    seen_at("/_next/data/b1/home.json", 100),
                    // An earlier session's framework file follows the same switch.
                    seen_at("/_next/static/chunks/a.js", 50),
                ],
            )];
            let page = |path: &str| ApiEndpoint {
                last_seen: 100,
                ..seen(ORIGIN, "GET", path)
            };
            let saw = vec![page("/api/me"), page("/_next/data/b1/home.json")];
            let hosts = api_hosts(&api_shelf(&shelf, 100), &[], &SiteCalls::default(), ORIGIN);
            let mut input = api_report_input(
                ReportMeta::default(),
                ORIGIN,
                &api_seen(saw.clone(), 100),
                &hosts,
                100,
            );
            // What the summary step reads holds no framework file.
            let paths: Vec<&str> = input.endpoints.iter().map(|e| e.path.as_str()).collect();
            assert_eq!(paths, ["/api/me"]);
            let rows = framework_rows(&shelf, &saw, &hosts, ORIGIN, 100);
            let marks: Vec<(&str, bool)> = rows
                .iter()
                .map(|row| (row.path.as_str(), row.earlier_session))
                .collect();
            assert_eq!(
                marks,
                [
                    ("/_next/data/b1/home.json", false),
                    ("/_next/static/chunks/a.js", true)
                ]
            );
            assert!(rows.iter().all(|row| row.framework && row.shelf.is_none()));
            input.endpoints.extend(rows);
            input.framework_label = Lang::Ko.t("apiScan.report.frameworkFiles").to_owned();
            let html = rever_scan_report::render(&input);
            let switch = "<input type=\"checkbox\" id=\"show-fw\" class=\"fwbox\" \
                          autocomplete=\"off\" aria-controls=\"fw-rows\"><label for=\"show-fw\" class=\"fwlabel\">\
                          정적 파일과 사전 요청 (2개)</label>";
            assert!(html.contains(switch), "{html}");
            assert!(html.contains("#show-fw:not(:checked) ~ section .fw { display:none; }"));
            let block = &html[html
                .find("<div class=\"fw\" id=\"fw-rows\">")
                .expect("a framework block")..];
            assert!(block.contains("/_next/data/b1/home.json"));
            assert!(block.contains("Seen in an earlier session."));
            // Counted nowhere: one endpoint, and it alone can be summarized.
            assert!(
                html.contains("<b>1</b><span>Endpoints</span>")
                    && !html.contains("Endpoints summarized"),
                "{html}"
            );
            // The Markdown map and the export cannot switch: they leave them out.
            let left_out = hidden(framework_rows(&shelf, &saw, &hosts, ORIGIN, 100).len());
            let map = api_map_markdown(&hosts, ORIGIN, 100, &Summaries::new(), &left_out, Lang::En);
            assert!(!map.contains("/_next/"), "{map}");
            assert!(
                map.contains(
                    "2 static file(s) and preflight (OPTIONS) call(s) are left out of this map."
                ),
                "{map}"
            );
            let bundle = api_bundle(&hosts.full[0].site, &[], "rever test", &Record::new());
            let text = serde_json::to_string(&bundle).expect("a bundle serializes");
            assert!(!text.contains("_next"), "{text}");
        }

        #[test]
        fn a_scan_of_only_framework_files_says_so() {
            let map = api_map_markdown(
                &ApiHosts::default(),
                WWW,
                0,
                &Summaries::new(),
                &hidden(2),
                Lang::En,
            );
            assert!(
                map.starts_with(
                    "# API map\n\nThe scan saw only static files and preflights. They are hidden.\n"
                ),
                "{map}"
            );
            assert!(map.contains("2 static file(s)"), "{map}");
        }

        #[test]
        fn the_report_has_rows_of_every_host_with_a_section() {
            let (shelf, captured) = four_hosts();
            let hosts = api_hosts(&shelf, &[], &from_pages(&shelf, &captured), WWW);
            let input = api_report_input(ReportMeta::default(), WWW, &[], &hosts, 0);
            let mut rows: Vec<&str> = input
                .endpoints
                .iter()
                .map(|row| row.host.as_str())
                .collect();
            rows.dedup();
            assert_eq!(rows, ["api.shop.test", "pay.partner.test", "www.shop.test"]);
        }

        #[test]
        fn scan_map_hides_framework_and_asset_paths() {
            let paths = [
                "/_next/data/b1/x.json",
                "/_next/static/chunks/a.js",
                "/_next/image",
                "/app.js",
                "/v1/export.json",
                "/products.json",
                "/users/{id0}.json",
                "/api/items.JSON",
                "/api/items",
            ];
            let kept_paths = &paths[4..];
            let files: Vec<ShelfEndpoint> = paths.iter().map(|path| seen_at(path, 100)).collect();
            let shelf = api_shelf(&[site(ORIGIN, files.clone())], 100);
            let page = |path: &str| ApiEndpoint {
                last_seen: 100,
                ..seen(ORIGIN, "GET", path)
            };
            let seen = api_seen(paths.iter().map(|path| page(path)).collect(), 100);
            assert_eq!(
                seen.iter().map(|ep| ep.path.as_str()).collect::<Vec<_>>(),
                kept_paths
            );
            // The report and the summary step read the same rows.
            let input = api_report_input(
                ReportMeta::default(),
                ORIGIN,
                &seen,
                &of(&shelf, ORIGIN),
                100,
            );
            let rows: Vec<&str> = input
                .endpoints
                .iter()
                .map(|row| row.path.as_str())
                .collect();
            assert_eq!(rows, kept_paths);
            let items = crate::scan_summary::items(&input.endpoints, &[]);
            let asked: Vec<&str> = items.iter().map(|item| item.key.2.as_str()).collect();
            assert_eq!(asked, kept_paths);
            // The export.
            let bundle = api_bundle(&shelf[0], &[], "rever test", &Record::new());
            let exported: Vec<&str> = bundle
                .endpoints
                .iter()
                .map(|endpoint| endpoint.command.path.as_str())
                .collect();
            assert_eq!(exported, kept_paths);
            assert_eq!(
                framework_rows(
                    &[site(ORIGIN, files)],
                    &[],
                    &ApiHosts::default(),
                    ORIGIN,
                    100
                )
                .len(),
                paths.len() - kept_paths.len()
            );
        }

        #[test]
        fn the_map_counts_the_hidden_files_and_names_the_switch() {
            let shelf = site(ORIGIN, vec![seen_at("/api/me", 100)]);
            let map = api_map_markdown(
                &one(&shelf),
                ORIGIN,
                100,
                &Summaries::new(),
                &hidden(2),
                Lang::En,
            );
            assert!(
                map.contains(
                    "2 static file(s) and preflight (OPTIONS) call(s) are left out of this map."
                ),
                "{map}"
            );
            let none = api_map_markdown(
                &one(&shelf),
                ORIGIN,
                100,
                &Summaries::new(),
                &LeftOut::default(),
                Lang::En,
            );
            assert!(!none.contains("hidden"), "{none}");
        }

        #[test]
        fn the_map_speaks_korean_for_a_korean_user() {
            let shelf = site(
                ORIGIN,
                vec![seen_at("/api/me", 50), seen_at("/api/cart", 100)],
            );
            let summaries: Summaries = [(
                crate::scan_summary::key("127.0.0.1:8780", "GET", "/api/cart"),
                rever_scan_report::Summary {
                    purpose: "장바구니를 읽습니다.".to_owned(),
                    detail: String::new(),
                },
            )]
            .into_iter()
            .collect();
            let map = api_map_markdown(&one(&shelf), ORIGIN, 100, &summaries, &hidden(3), Lang::Ko);
            for line in [
                format!("# {} API 맵", shelf.title),
                format!("{}의 엔드포인트 2개 중 1개를 요약했습니다.", shelf.title),
                "스캔 중에 엔드포인트 1개를 호출했습니다.".to_owned(),
                "## 이전 세션에서 본 엔드포인트".to_owned(),
                "엔드포인트 1개입니다. 이번 스캔은 이 엔드포인트를 호출하지 않았습니다.".to_owned(),
                "마지막 상태 201".to_owned(),
                "정적 파일과 사전 요청(OPTIONS) 3개는 이 맵에서 뺐습니다.".to_owned(),
                "- `GET /api/cart`: 장바구니를 읽습니다.".to_owned(),
            ] {
                assert!(map.contains(&line), "{line}\n{map}");
            }
            // The CLI block stays English.
            assert!(map.contains("effect: read"), "{map}");
            let named = EndpointRow {
                host: "a.test".to_owned(),
                method: "POST".to_owned(),
                path: "/orders".to_owned(),
                named_in: Some("/app.js line 12".to_owned()),
                ..EndpointRow::default()
            };
            let (hosts, none) = (one(&shelf), hidden(0));
            let map = crate::scan_report::api_map_markdown(
                &[named],
                &hosts,
                ORIGIN,
                100,
                &summaries,
                &none,
                Lang::Ko,
            );
            assert!(map.contains(": /app.js 12번째 줄\n"), "{map}");
        }

        /// The site writes the names in its source maps.
        #[test]
        fn the_name_of_a_file_is_no_link_in_the_report() {
            let named = |name: &str| EndpointRow {
                method: "POST".to_owned(),
                path: "/orders".to_owned(),
                named_in: Some(format!("{name} line 3 (source map of /js/app.js)")),
                ..EndpointRow::default()
            };
            let (hosts, none) = (ApiHosts::default(), LeftOut::default());
            for (name, text) in [
                ("src/app/(shop)/[id].js", "src/app/(shop)/[id].js"),
                ("http://evil.test/login.js", "http\\://evil.test/login.js"),
                ("www.evil.test/login.js", "www\\.evil.test/login.js"),
                ("src/__generated__/a.ts", "src/\\_\\_generated\\_\\_/a.ts"),
                (
                    "a\\://evil.test/[b](c).js",
                    "a\\\\\\://evil.test/[b]\\(c).js",
                ),
            ] {
                let map = crate::scan_report::api_map_markdown(
                    &[named(name)],
                    &hosts,
                    ORIGIN,
                    100,
                    &Summaries::new(),
                    &none,
                    Lang::En,
                );
                assert!(map.contains(&format!(" {text} ")), "{text}\n{map}");
            }
            assert_eq!(md_text("see http://a.test"), "see http\\://a.test");
        }

        #[test]
        fn an_api_scan_leaves_out_the_sweep_absent_baseline_even_when_new() {
            assert!(kept(vec![seen_at("/__rever_absent_z1a2b3z", 200)]).is_empty());
        }

        #[test]
        fn an_api_scan_leaves_out_a_sweep_path_from_before_the_scan() {
            assert!(kept(vec![seen_at("/.env", 50), seen_at("/phpinfo.php", 50)]).is_empty());
        }

        #[test]
        fn the_action_of_a_form_that_a_script_took_over_is_no_call() {
            let named = |method: &str, url: &str| SourceEndpoint {
                method: method.to_owned(),
                url: format!("https://a.test{url}"),
                ..SourceEndpoint::default()
            };
            let mut found = SourceFindings {
                markup: vec![
                    named("POST", "/join/{id}"),
                    named("POST", "/leave"),
                    named("GET", "/join/{id}"),
                ],
                ..SourceFindings::default()
            };
            let taken = ("POST".to_owned(), "https://a.test/join/7?x=1".to_owned());
            leave_out_taken_forms(&mut found, &HashSet::from([taken]));
            let left: Vec<&str> = found.markup.iter().map(|e| e.url.as_str()).collect();
            assert_eq!(left, ["https://a.test/leave", "https://a.test/join/{id}"]);
        }

        #[test]
        fn a_picture_from_an_address_like_that_of_a_call_is_a_call() {
            let mut scan = crate::scan::ScanRun::api_scan("http://127.0.0.1:8099", None);
            scan.set_explore(true, false);
            let load = |id: &str, url: &str| StoredRequest {
                request_id: id.to_owned(),
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:8099{url}"),
                resource_type: "Image".to_owned(),
                status: Some(200),
                started_at: scan.since_ms + 1,
                ..StoredRequest::default()
            };
            let all = [
                load("1", "/api/orders/7/label"),
                load("2", "/api/orders/8/label?x=1"),
                load("3", "/api/logo.png"),
                load("4", "/pictures/7"),
            ];
            for request in &all {
                scan.call_answered(None, request);
            }
            let seen = [seen("http://127.0.0.1:8099", "GET", "/api/orders")];
            let rows = load_rows(scan.loads(), &seen, &[]);
            let rows: Vec<_> = rows.iter().map(|row| (&*row.path, row.calls)).collect();
            assert_eq!(rows, [("/api/orders/:id/label", 2)]);
        }

        #[test]
        fn a_link_that_ends_the_session_is_listed_and_was_not_called() {
            let listed = [EndpointRow {
                host: "a.test".to_owned(),
                method: "GET".to_owned(),
                path: "/logoff".to_owned(),
                ..EndpointRow::default()
            }];
            let home = "https://a.test/home?y=1";
            let links = [
                ("https://a.test/account/7/SignOut?x=1", home),
                ("https://a.test/logoff", home),
                ("https://a.test/may.csv", home),
                // What a deletion has in its query says nothing here.
                ("https://a.test/account/7/SignOut?cancel_url=/home", home),
                // Only the query or the route says it, and the row of its page does not.
                ("https://a.test/home?y=1&do=logout", home),
                ("https://a.test/home?userLogout", home),
                (
                    "https://a.test/home?next=%2Flogout%3Fof%3Djane@example.com",
                    home,
                ),
                ("https://a.test/#/users/7/logout", home),
                ("https://a.test/#!/me?do=logout", home),
                // Its text said it.
                ("https://a.test/#/leave", home),
            ];
            let captured = [links[2].0, home].map(|url| StoredRequest {
                method: "GET".to_owned(),
                url: url.to_owned(),
                status: Some(200),
                ..StoredRequest::default()
            });
            let place = Lang::En.t("apiScan.map.endsSession");
            let rows = link_rows(&links, place, ends_row, &captured, &listed);
            let shown = rows
                .iter()
                .map(|row| (&*row.path, row.calls, row.named_in.as_deref()));
            let link = |path| (path, 0, Some("a link on /home that ends the session"));
            assert_eq!(
                shown.collect::<Vec<_>>(),
                [
                    link("/account/:id/SignOut"),
                    ("/may.csv", 1, None),
                    link("/home?do=logout"),
                    link("/home?userLogout"),
                    link("/home?next=…logout"),
                    link("/#/users/:id/logout"),
                    link("/#!/me?do=logout"),
                    link("/#/leave"),
                ]
            );
        }

        /// What only the query says is in the row, also beside the page of that path.
        #[test]
        fn a_link_that_reads_like_a_deletion_is_listed_with_what_says_so() {
            let listed = [EndpointRow {
                host: "a.test".to_owned(),
                method: "GET".to_owned(),
                path: "/cart".to_owned(),
                ..EndpointRow::default()
            }];
            let page = "https://a.test/cart";
            let links = [
                "https://a.test/cart/7/clear",
                "https://a.test/cart?lang=en&remove_item=7",
                "https://a.test/list.php?mode=del&id=7",
                "https://a.test/list.php?mode=del&id=8",
                "https://a.test/list.php?mode=cancel&id=7",
                "https://a.test/login?return=%2Faccount%2Fdelete",
                "https://a.test/booking/cancel/Tq7LmZ0xVb3KdR9w",
                "https://a.test/#/account/7/delete",
                "https://a.test/#!/list?mode=del&id=7",
                "https://a.test/newsletter/unsubscribe/jane@example.com",
                "https://a.test/newsletter/remove/jane%40example.com",
            ]
            .map(|link| (link, page));
            // The site answered pages of these paths. The app held what would have deleted.
            let hook = format!("{}7", rever_core::traffic::HOOK_ID);
            let answered = [page, "https://a.test/list.php?id=7"].map(|url| (url, "7"));
            let held = [links[0].0, links[2].0].map(|url| (url, &*hook));
            let captured = [answered, held].concat().into_iter();
            let captured: Vec<StoredRequest> = captured
                .map(|(url, id)| StoredRequest {
                    request_id: id.to_owned(),
                    method: "GET".to_owned(),
                    url: url.to_owned(),
                    status: Some(if id == "7" { 200 } else { 204 }),
                    ..StoredRequest::default()
                })
                .collect();
            assert!(captured[2].kept_back());
            let place = Lang::En.t("apiScan.map.readsLikeDeletion");
            let rows = link_rows(&links, place, takes_row, &captured, &listed);
            let paths: Vec<&str> = rows.iter().map(|row| &*row.path).collect();
            let (others, of_jane) = paths.split_at(paths.len() - 2);
            assert_eq!(
                others,
                [
                    "/cart/:id/clear",
                    "/cart?remove_item",
                    "/list.php?mode=del",
                    "/list.php?mode=cancel",
                    "/login?return=…delete",
                    "/booking/cancel/:id",
                    "/#/account/:id/delete",
                    "/#!/list?mode=del",
                ]
            );
            let shown = |path: &&str| path.starts_with("/newsletter/") && !path.contains("jane");
            assert!(of_jane.iter().all(shown), "{of_jane:?}");
            assert!(rows.iter().all(|row| row.calls == 0));
            let said = Some("a link on /cart that reads like a deletion");
            assert!(rows.iter().all(|row| row.named_in.as_deref() == said));
        }

        #[test]
        fn an_api_scan_keeps_a_sweep_path_a_page_called_during_the_scan() {
            assert_eq!(kept(vec![seen_at("/health", 100)]), ["/health"]);
        }

        #[test]
        fn an_api_scan_keeps_an_api_the_pages_called_before_the_scan() {
            assert_eq!(
                kept(vec![seen_at("/api/admin/impersonate", 50)]),
                ["/api/admin/impersonate"]
            );
        }

        #[test]
        fn an_api_scan_keeps_an_api_that_answered_404() {
            let missing = ShelfEndpoint {
                last_status: 404,
                ..seen_at("/api/me", 50)
            };
            assert_eq!(kept(vec![missing]), ["/api/me"]);
        }

        #[test]
        fn an_api_scan_keeps_a_sweep_path_a_page_posted_to() {
            let mut login = seen_at("/admin", 50);
            login.command.method = "POST".to_owned();
            assert_eq!(kept(vec![login]), ["/admin"]);
        }

        #[test]
        fn an_api_scan_drops_a_sweep_path_the_capture_held_before_it() {
            let before = ApiEndpoint {
                last_seen: 50,
                ..seen(ORIGIN, "GET", "/.env")
            };
            let page = ApiEndpoint {
                last_seen: 50,
                ..seen(ORIGIN, "GET", "/api/me")
            };
            let paths: Vec<String> = api_seen(vec![before, page], 100)
                .into_iter()
                .map(|ep| ep.path)
                .collect();
            assert_eq!(paths, ["/api/me"]);
        }

        #[test]
        fn hosts_with_the_most_endpoints_come_first_and_an_empty_site_is_left_out() {
            let shelf = [
                site("https://shop.test", Vec::new()),
                site("https://static.shop.test", vec![structure("GET", "/a")]),
                site(
                    "https://api.shop.test",
                    vec![structure("GET", "/a"), structure("GET", "/b")],
                ),
            ];
            let titles: Vec<String> = of(&shelf, "https://shop.test/")
                .full
                .into_iter()
                .map(|host| host.site.title)
                .collect();
            assert_eq!(titles, ["api.shop.test", "static.shop.test"]);
        }

        #[test]
        fn rows_follow_the_shelf_order_with_what_the_scan_saw() {
            let shelf = [site(
                ORIGIN,
                vec![
                    structure("POST", "/api/cart"),
                    structure("GET", "/api/product/{id0}"),
                ],
            )];
            let input = api_report_input(
                ReportMeta::default(),
                ORIGIN,
                &[
                    seen(ORIGIN, "GET", "/api/product/:id"),
                    seen(ORIGIN, "GET", "/api/unknown"),
                ],
                &of(&shelf, ORIGIN),
                0,
            );
            let rows: Vec<(&str, &str, usize, bool)> = input
                .endpoints
                .iter()
                .map(|r| {
                    (
                        r.method.as_str(),
                        r.path.as_str(),
                        r.calls,
                        r.shelf.is_some(),
                    )
                })
                .collect();
            assert_eq!(
                rows,
                [
                    ("POST", "/api/cart", 9, true),
                    ("GET", "/api/product/{id0}", 4, true),
                    ("GET", "/api/unknown", 4, false),
                ]
            );
        }

        #[test]
        fn the_api_report_is_of_its_kind_and_carries_no_finding() {
            let input =
                api_report_input(ReportMeta::default(), ORIGIN, &[], &ApiHosts::default(), 0);
            assert_eq!((input.kind, input.findings.len()), (ReportKind::ApiScan, 0));
        }

        #[test]
        fn the_api_report_keeps_full_command_names() {
            let named = |name: &str, path: &str| {
                let mut endpoint = structure("GET", path);
                endpoint.command.name = name.to_owned();
                endpoint
            };
            // Two commands share the same first 64 characters.
            let long = "get-".to_owned() + &"a".repeat(70);
            let shelf = [site(
                ORIGIN,
                vec![
                    named(&format!("{long}-1"), "/a/1"),
                    named(&format!("{long}-2"), "/a/2"),
                ],
            )];
            let html = rever_scan_report::render(&api_report_input(
                ReportMeta::default(),
                ORIGIN,
                &[],
                &of(&shelf, ORIGIN),
                0,
            ))
            .replace("<wbr>", "");
            let bundle = api_bundle(&shelf[0], &[], "rever test", &Record::new());
            for endpoint in bundle.endpoints {
                let name = endpoint.command.name;
                assert!(html.contains(&name), "{name} is missing");
            }
        }

        #[test]
        fn the_map_lists_every_command_of_the_site() {
            let shelf = site(ORIGIN, vec![structure("GET", "/api/cart")]);
            let map = api_map_markdown(
                &one(&shelf),
                ORIGIN,
                0,
                &Summaries::new(),
                &LeftOut::default(),
                Lang::En,
            );
            assert!(
                map.starts_with("# API map of 127.0.0.1:8780") && map.contains("GET /api/cart"),
                "{map}"
            );
        }

        #[test]
        fn the_map_lists_each_summary_and_the_count() {
            let shelf = site(
                ORIGIN,
                vec![
                    seen_at("/api/me", 50),
                    seen_at("/api/cart", 100),
                    seen_at("/api/list", 100),
                ],
            );
            let summary = |purpose: &str| rever_scan_report::Summary {
                purpose: purpose.to_owned(),
                detail: "Takes nothing.".to_owned(),
            };
            let summaries: Summaries = [
                (
                    crate::scan_summary::key("127.0.0.1:8780", "GET", "/api/cart"),
                    summary("Reads the cart."),
                ),
                (
                    crate::scan_summary::key("127.0.0.1:8780", "GET", "/api/me"),
                    summary("Reads the user."),
                ),
            ]
            .into_iter()
            .collect();
            let map = api_map_markdown(
                &one(&shelf),
                ORIGIN,
                100,
                &summaries,
                &LeftOut::default(),
                Lang::En,
            );
            assert!(
                map.contains(&format!(
                    "2 of the 3 endpoint(s) of {} summarized.",
                    shelf.title
                )),
                "{map}"
            );
            assert!(
                map.contains("2 endpoint(s) called during the scan."),
                "{map}"
            );
            assert!(
                map.contains("- `GET /api/cart`: Reads the cart. Takes nothing."),
                "{map}"
            );
            let heading = map.find("## Seen in an earlier session").expect("group");
            assert!(
                map[heading..].contains("- `GET /api/me` last status 201: Reads the user."),
                "{map}"
            );
            assert!(!map.contains("`GET /api/list`:"), "{map}");
        }

        #[test]
        fn the_map_escapes_a_summary() {
            let shelf = site(ORIGIN, vec![seen_at("/api/cart", 100)]);
            let summaries: Summaries = [(
                crate::scan_summary::key("127.0.0.1:8780", "GET", "/api/cart"),
                rever_scan_report::Summary {
                    purpose: "Reads `x` [here](http://made.up) <b>now</b> *a*_b_.".to_owned(),
                    detail: String::new(),
                },
            )]
            .into_iter()
            .collect();
            let map = api_map_markdown(
                &one(&shelf),
                ORIGIN,
                100,
                &summaries,
                &LeftOut::default(),
                Lang::En,
            );
            assert!(
                map.contains(
                    r"- `GET /api/cart`: Reads \`x\` \[here\]\(http\://made.up) \<b\>now\</b\> \*a\*\_b\_."
                ),
                "{map}"
            );
        }

        #[test]
        fn a_hostile_stored_summary_is_cut_and_escaped_in_the_map_and_the_html() {
            let shelf = site(ORIGIN, vec![seen_at("/api/cart", 100)]);
            let hosts = one(&shelf);
            let mut input = api_report_input(ReportMeta::default(), ORIGIN, &[], &hosts, 100);
            let items = crate::scan_summary::items(&input.endpoints, &[]);
            let dir =
                std::env::temp_dir().join(format!("rever-summary-hostile-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let (host, method, path) = items[0].key.clone();
            let purpose = format!(
                "Reads `x` <script>alert(1)</script>\n# *a* {}",
                "b".repeat(4_000)
            );
            let book = serde_json::json!({ "entries": [{
                "host": host, "method": method, "path": path, "lang": "en",
                "line": crate::summary_store::hash(&items[0].line),
                "prompt": "v1", "purpose": purpose, "detail": "", "made_ms": 5,
            }]});
            std::fs::write(dir.join(crate::summary_store::FILE), book.to_string()).unwrap();
            let (left, reused) =
                crate::summary_store::Store::new(&dir).reuse(items, Lang::En, "v1");
            let _ = std::fs::remove_dir_all(&dir);
            assert!(left.is_empty());
            let map = api_map_markdown(&hosts, ORIGIN, 100, &reused, &LeftOut::default(), Lang::En);
            assert!(
                map.contains(r"Reads \`x\` \<script\>alert(1)\</script\> \# \*a\* bbb"),
                "{map}"
            );
            assert!(!map.contains(&"b".repeat(300)), "the stored text is cut");
            for row in &mut input.endpoints {
                row.summary = reused
                    .get(&crate::scan_summary::key(&row.host, &row.method, &row.path))
                    .cloned();
            }
            let html = rever_scan_report::render(&input);
            assert!(!html.contains("<script>alert"), "the HTML escapes it");
            assert!(
                html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
                "{html}"
            );
        }

        #[test]
        fn the_map_of_nothing_says_so() {
            assert!(
                api_map_markdown(
                    &ApiHosts::default(),
                    ORIGIN,
                    0,
                    &Summaries::new(),
                    &LeftOut::default(),
                    Lang::En
                )
                .contains("No API endpoint was seen")
            );
        }

        #[test]
        fn the_map_lists_endpoints_of_an_earlier_session_last_with_their_status() {
            let missing = ShelfEndpoint {
                last_status: 404,
                ..seen_at("/api/me", 50)
            };
            let shelf = site(ORIGIN, vec![missing, seen_at("/api/cart", 100)]);
            let map = api_map_markdown(
                &one(&shelf),
                ORIGIN,
                100,
                &Summaries::new(),
                &LeftOut::default(),
                Lang::En,
            );
            let cart = map.find("GET /api/cart").expect("cart is listed");
            let heading = map
                .find("## Seen in an earlier session")
                .expect("an earlier group");
            let me = map.rfind("GET /api/me").expect("me is listed");
            assert!(cart < heading && heading < me, "{map}");
            assert!(map[heading..].contains("last status 404"), "{map}");
            assert!(!map[..heading].contains("/api/me"), "{map}");
        }

        #[test]
        fn a_map_of_this_scan_only_has_no_earlier_group() {
            let shelf = site(ORIGIN, vec![seen_at("/api/cart", 100)]);
            assert!(
                !api_map_markdown(
                    &one(&shelf),
                    ORIGIN,
                    100,
                    &Summaries::new(),
                    &LeftOut::default(),
                    Lang::En
                )
                .contains("earlier session")
            );
        }

        #[test]
        fn a_report_card_marks_an_endpoint_of_an_earlier_session() {
            let shelf = [site(
                ORIGIN,
                vec![seen_at("/api/me", 50), seen_at("/api/cart", 100)],
            )];
            let input =
                api_report_input(ReportMeta::default(), ORIGIN, &[], &of(&shelf, ORIGIN), 100);
            let earlier: Vec<(&str, bool)> = input
                .endpoints
                .iter()
                .map(|r| (r.path.as_str(), r.earlier_session))
                .collect();
            assert_eq!(earlier, [("/api/me", true), ("/api/cart", false)]);
            let html = rever_scan_report::render(&input);
            assert_eq!(html.matches("Seen in an earlier session.").count(), 1);
        }

        #[test]
        fn the_card_and_the_map_tell_an_earlier_session_by_one_rule() {
            let shelf = [site(ORIGIN, vec![seen_at("/api/me", 50)])];
            let seen = [seen(ORIGIN, "GET", "/api/me")];
            let input = api_report_input(
                ReportMeta::default(),
                ORIGIN,
                &seen,
                &of(&shelf, ORIGIN),
                100,
            );
            let map = api_map_markdown(
                &one(&shelf[0]),
                ORIGIN,
                100,
                &Summaries::new(),
                &LeftOut::default(),
                Lang::En,
            );
            assert_eq!(
                input.endpoints[0].earlier_session,
                map.contains("## Seen in an earlier session")
            );
        }

        #[test]
        fn a_bundle_without_a_captured_credential_needs_no_sign_in() {
            let shelf = site(ORIGIN, vec![structure("GET", "/api/cart")]);
            let bundle = api_bundle(
                &shelf,
                &[request(&format!("{ORIGIN}/api/cart"), &[])],
                "rever 1.0",
                &Record::new(),
            );
            assert_eq!(
                (bundle.auth.mode, bundle.generator.as_str()),
                (AuthMode::None, "rever 1.0")
            );
        }

        #[test]
        fn a_bundle_names_a_variable_for_each_credential_the_site_was_sent() {
            let shelf = site(ORIGIN, vec![structure("GET", "/api/cart")]);
            let captured = [
                request(
                    &format!("{ORIGIN}/api/cart"),
                    &[("Authorization", "Bearer x")],
                ),
                request(&format!("{API}/x"), &[("Cookie", "sid=1")]),
            ];
            let env = api_bundle(&shelf, &captured, "", &Record::new())
                .auth
                .env
                .unwrap_or_default();
            let named: Vec<(&str, &str)> =
                env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            assert_eq!(named, [("authorization", "REVER_API_AUTHORIZATION")]);
        }

        #[test]
        fn api_key_header_is_named_and_its_value_is_not_in_the_export() {
            use rever_api_export::folder::{Export, SignIn};
            let shelf = site(ORIGIN, vec![structure("GET", "/api/cart")]);
            let captured = [
                request(
                    &format!("{ORIGIN}/api/cart"),
                    &[
                        ("X-Api-Key", "SECRET-1"),
                        ("X-Auth-Token", "SECRET-2"),
                        ("X-CSRF-Token", "SECRET-3"),
                        ("X-Tenant", "SECRET-4"),
                    ],
                ),
                request(&format!("{API}/x"), &[("apikey", "SECRET-5")]),
            ];
            let export = |sign_in: Option<SignIn>| {
                Export::of_bundle(
                    api_bundle(&shelf, &captured, "", &Record::new()),
                    0,
                    std::path::Path::new("/exports"),
                    std::path::Path::new("rever"),
                    sign_in,
                )
            };
            let plain = export(None);
            assert_eq!(plain.secrets, None);
            for name in ["`REVER_API_X_API_KEY`", "`REVER_API_X_AUTH_TOKEN`"] {
                let readme = &plain.files.readme;
                assert!(readme.contains(name), "{name}: {readme}");
            }
            let headers = sign_in_headers(&captured, ORIGIN, &[], None);
            let got: Vec<(&str, &str)> = headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            assert_eq!(
                got,
                [("x-api-key", "SECRET-1"), ("x-auth-token", "SECRET-2")]
            );
            let signed = export(Some(SignIn {
                headers,
                captured_at: 0,
            }));
            for (name, text) in plain
                .files
                .entries()
                .into_iter()
                .chain(signed.files.entries())
            {
                assert!(!text.contains("SECRET-"), "{name}: {text}");
            }
        }

        /// Values that look like plain words: only the name of the header hides them.
        #[test]
        fn no_value_of_a_sign_in_header_reaches_an_export_or_the_prompt_of_a_model() {
            use rever_api_export::folder::Export;
            let names = [
                "Ocp-Apim-Subscription-Key",
                "Access-Key",
                "Session-Key",
                "X-Auth-Key",
                "X-Functions-Key",
                "X-JWT",
                "csrf_token",
            ];
            let mut row = request(&format!("{ORIGIN}/api/cart"), &[]);
            row.request_id = "1".to_owned();
            row.resource_type = "XHR".to_owned();
            row.status = Some(200);
            for name in names {
                let headers = row.request_headers.as_mut().unwrap();
                headers.insert(name.to_owned(), "plainword".to_owned());
            }
            // An answer that says the value back, as the name of a field.
            row.response_body = Some(r#"{"plainword":1,"items":[]}"#.to_owned());
            row.mime_type = Some("application/json".to_owned());
            let mut shelf = rever_cli_spec::shelf::Shelf::default();
            shelf.ingest(&[rever_api_export::capture::captured_call(&row)], 1);
            let site = shelf.sites()[0].clone();
            assert_eq!(site.endpoints[0].command.session_headers, ["csrf_token"]);
            let captured = [row];
            let bundle = api_bundle(&site, &captured, "", &Record::new());
            let env = bundle.auth.env.clone().unwrap_or_default();
            for name in &names[..6] {
                assert!(env.contains_key(&name.to_lowercase()), "{name}: {env:?}");
            }
            let folder = std::path::Path::new("/exports");
            let export = Export::of_bundle(bundle, 0, folder, std::path::Path::new("rever"), None);
            let endpoint = EndpointRow {
                host: "127.0.0.1:8780".to_owned(),
                method: "GET".to_owned(),
                path: "/api/cart".to_owned(),
                shelf: Some(site.endpoints[0].clone()),
                ..EndpointRow::default()
            };
            let items = crate::scan_summary::items(&[endpoint], &captured);
            let prompt = crate::scan_summary::prompt(&items, Lang::En);
            for text in [&export.files.api_curl_sh, &export.files.readme, &prompt] {
                assert!(!text.contains("plainword"), "{text}");
            }
            // The compiler lists the fields of an answer: no header value but the site's
            // own word for one.
            let api_json = export.files.api_json.replace("\"/plainword\"", "");
            assert!(!api_json.contains("plainword"), "{api_json}");
        }

        #[test]
        fn a_cookie_that_some_captured_calls_lack_is_not_called_optional() {
            let shelf = site(ORIGIN, vec![structure("GET", "/api/cart")]);
            let served = |path: &str, headers: &[(&str, &str)]| StoredRequest {
                status: Some(200),
                ..request(&format!("{ORIGIN}{path}"), headers)
            };
            let token = ("X-Auth-Token", "t");
            let session = ("X-Session-Id", "s");
            let captured = [
                served("/api/cart", &[("Cookie", "sid=1"), token, session]),
                served("/api/me", &[token]),
            ];
            let auth = api_bundle(&shelf, &captured, "", &Record::new()).auth;
            assert_eq!(auth.env.map_or(0, |env| env.len()), 3);
            let sent: Vec<(&str, SentWith)> = auth
                .sent
                .iter()
                .map(|(name, with)| (name.as_str(), *with))
                .collect();
            assert_eq!(
                sent,
                [
                    ("x-auth-token", SentWith::Every),
                    ("x-session-id", SentWith::Part)
                ]
            );
        }

        #[test]
        fn a_sign_in_takes_the_newest_value_of_each_header_of_the_origin() {
            let captured = [
                request(
                    &format!("{ORIGIN}/a"),
                    &[("Authorization", "Bearer new"), ("X-CSRF-Token", "t1")],
                ),
                request(&format!("{ORIGIN}/b"), &[("Authorization", "Bearer old")]),
                request(&format!("{API}/c"), &[("x-api-key", "other-origin")]),
            ];
            let headers = sign_in_headers(
                &captured,
                ORIGIN,
                &["x-csrf-token".to_owned()],
                Some("sid=1".to_owned()),
            );
            let got: Vec<(&str, &str)> = headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            assert_eq!(
                got,
                [
                    ("authorization", "Bearer new"),
                    ("x-csrf-token", "t1"),
                    ("cookie", "sid=1"),
                ]
            );
        }
    }

    /// A Next.js Server Action posts to the address of its own page. It is a call of its
    /// own in the report, sent or held by the app.
    #[test]
    fn a_server_action_has_a_row_beside_the_call_that_reads_its_page() {
        use rever_core::traffic::HELD;
        use rever_ui_apimap::api_map_panel::EndpointMap;
        let target = "https://www.made-up.test/";
        let row = |id: &str, method: &str, query: &str, status: u16| StoredRequest {
            request_id: id.to_owned(),
            method: method.to_owned(),
            url: format!("{target}notes/new{query}"),
            resource_type: "XHR".to_owned(),
            status: Some(status),
            mime_type: Some("text/x-component".to_owned()),
            completed_at: Some(2),
            started_at: 1,
            tab_id: Some(1),
            ..StoredRequest::default()
        };
        // The fence held the second one.
        for (id, status, shown) in [("sent", 200, 200), ("servo-4", 204, HELD)] {
            let mut action = row(id, "POST", "", status);
            action.request_headers = Some(
                [
                    ("next-action", "7f3a"),
                    ("content-type", "text/plain;charset=UTF-8"),
                ]
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .into_iter()
                .collect(),
            );
            action.request_post_data = Some(r#"["made-up"]"#.to_owned());
            let rows = [row("read", "GET", "?_rsc=1", 200), action];
            let mut calls = SiteCalls::default();
            calls.read(&rows, target, 0, &HashSet::from([1]));
            let (mut map, mut arrivals) = (EndpointMap::uncapped(), Vec::new());
            for row in &rows {
                assert!(rever_api_export::capture::is_api_call(row));
                map.observe(row, &mut arrivals);
            }
            let seen = api_seen(map.sorted(), 0);
            let mut shelf = rever_cli_spec::shelf::Shelf::default();
            let captured: Vec<_> = rows
                .iter()
                .map(rever_api_export::capture::captured_call)
                .collect();
            shelf.ingest(&captured, 2);
            let hosts = report_hosts(shelf.sites().to_vec(), &seen, &calls, target, &rows);
            let input = api_report_input(ReportMeta::default(), target, &seen, &hosts, 0);
            let mut listed: Vec<_> = input
                .endpoints
                .iter()
                .map(|ep| (ep.method.as_str(), ep.path.as_str(), ep.statuses.clone()))
                .collect();
            listed.sort();
            assert_eq!(
                listed,
                [
                    ("GET", "/notes/new", vec![200]),
                    ("POST", "/notes/new", vec![shown])
                ]
            );
        }
    }
}
