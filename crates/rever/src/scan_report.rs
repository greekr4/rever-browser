//! The scan's HTML report: the endpoints the scan saw, joined with the Client shelf's
//! structure and handed to `rever_scan_report`. An API scan's endpoints carry the
//! summaries of [`crate::scan_summary`]; a card without one shows the compiler's
//! description in its place.
//!
//! An API scan's report and its export come from one shelf site, [`api_site`], so the
//! report's tool names are the ones the exported server serves.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use rever_analysis::endpoints::site_of;
use rever_analysis::source_scan::{SourceFindings, SourceSecret, scan_sources};
use rever_api_export::bundle::{ApiBundle, Auth, AuthMode, swept};
use rever_cli_spec::cli_spec::{CliData, Record, describe_cli};
use rever_cli_spec::shelf::{ShelfEndpoint, ShelfSite};
use rever_core::address::normalize_address;
use rever_core::secret_scan::{PII_PATTERNS, SECRET_PATTERNS, is_sensitive_field, scan_request};
use rever_core::sweep::{ABSENT_MARKER, is_sweep_path};
use rever_core::traffic::{ListFilter, StoredRequest, TrafficStore};
use rever_scan_report::{EndpointRow, McpInfo, ReportInput, ReportKind, ReportMeta};
use rever_tools_redteam::findings::Finding;
use rever_ui_apimap::api_map_panel::{ApiEndpoint, host_of};

use crate::scan_summary::Summaries;
use rever_ui_kit::i18n::Lang;

/// The credential headers a sign-in carries, each with the environment variable a
/// runner reads it from when the export does not carry it.
pub(crate) const CREDENTIALS: [(&str, &str); 3] = [
    ("cookie", "REVER_API_COOKIE"),
    ("authorization", "REVER_API_AUTHORIZATION"),
    ("x-api-key", "REVER_API_X_API_KEY"),
];

/// The header of the report. `target` is what was typed into the dialog.
pub(crate) fn report_meta(
    target: &str,
    intensity: &str,
    pages: u32,
    duration_secs: u32,
    fenced: bool,
    now_ms: u64,
) -> ReportMeta {
    let url = url::Url::parse(&normalize_address(target)).ok();
    let host = url.as_ref().and_then(|url| {
        let host = url.host_str()?;
        Some(match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        })
    });
    // `2026-12-09T06:42:30.000Z` as `2026-12-09 06:42 UTC`.
    let generated_at = rever_core::time::to_iso_string(now_ms)
        .and_then(|iso| iso.get(..16).map(|minutes| minutes.replace('T', " ")))
        .map_or_else(String::new, |minutes| format!("{minutes} UTC"));
    ReportMeta {
        target: host.unwrap_or_else(|| target.to_owned()),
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
        summary_model: None,
    }
}

/// The report's input. Only endpoints of the target's site are kept (a scanned page
/// can call third parties). When the scan saw none, which happens when the capture
/// was cleared while it ran, the shelf's entry for the target's origin stands in.
pub(crate) fn report_input(
    meta: ReportMeta,
    target: &str,
    seen: &[ApiEndpoint],
    shelf: &[ShelfSite],
    findings: Vec<Finding>,
    findings_markdown: String,
) -> ReportInput {
    let target = normalize_address(target);
    let site = site_of(&target).filter(|site| !site.is_empty());
    let mut endpoints: Vec<EndpointRow> = seen
        .iter()
        .filter(|ep| site.is_some() && site_of(&ep.origin) == site)
        .map(|ep| EndpointRow {
            host: host_of(ep),
            method: ep.method.clone(),
            path: ep.path.clone(),
            calls: ep.count,
            statuses: ep.statuses.clone(),
            shelf: joined(shelf, ep).cloned(),
            summary: None,
            earlier_session: false,
        })
        .collect();
    if endpoints.is_empty() {
        endpoints = shelf_rows(shelf, &target);
    }
    ReportInput {
        meta,
        endpoints,
        findings,
        findings_markdown,
        summary_missing: None,
        kind: ReportKind::RedTeam,
        mcp: None,
        source: None,
    }
}

/// The shelf's structure for a map row: same origin, method and path template.
/// shortcut: the shelf and the map template ids by slightly different rules, so a few
/// rows find no structure and show calls and statuses only; share one rule to fix it.
fn joined<'a>(shelf: &'a [ShelfSite], ep: &ApiEndpoint) -> Option<&'a ShelfEndpoint> {
    let site = shelf.iter().find(|site| site.base_url == ep.origin)?;
    site.endpoints.iter().find(|e| {
        e.command.method.eq_ignore_ascii_case(&ep.method) && colon_ids(&e.command.path) == ep.path
    })
}

/// `/a/{id0}/b` the way the map writes it: `/a/:id/b`.
fn colon_ids(path: &str) -> String {
    let segs = path.split('/').map(|seg| {
        if seg.starts_with("{id") && seg.ends_with('}') {
            ":id"
        } else {
            seg
        }
    });
    segs.collect::<Vec<_>>().join("/")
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
        calls: e.calls as usize,
        statuses: Some(e.last_status).filter(|s| *s > 0).into_iter().collect(),
        shelf: Some(e.clone()),
        summary: None,
        earlier_session: false,
    });
    rows.collect()
}

/// The shelf site an API scan of `target` maps and exports: the target's origin when
/// the shelf saw an endpoint there, or else the site of the same registrable domain
/// with the most endpoints (a page on `shop.test` that calls `api.shop.test`).
pub(crate) fn api_site<'a>(shelf: &'a [ShelfSite], target: &str) -> Option<&'a ShelfSite> {
    let target = normalize_address(target);
    let origin = url::Url::parse(&target)
        .ok()
        .map(|url| url.origin().ascii_serialization());
    let site = site_of(&target).filter(|site| !site.is_empty())?;
    let used = shelf.iter().filter(|s| !s.endpoints.is_empty());
    if let Some(exact) = used.clone().find(|s| Some(&s.base_url) == origin.as_ref()) {
        return Some(exact);
    }
    // `max_by_key` keeps the last of equals; the first listed should win.
    used.filter(|s| site_of(&s.base_url).as_ref() == Some(&site))
        .rev()
        .max_by_key(|s| s.endpoints.len())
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

/// The shelf as an API scan that started at `since` reads it: each site with only
/// the endpoints the pages called ([`page_call`]), without the framework files when
/// `hide` is on ([`hidden`]).
pub(crate) fn api_shelf(shelf: &[ShelfSite], since: u64, hide: bool) -> Vec<ShelfSite> {
    shelf
        .iter()
        .map(|site| ShelfSite {
            endpoints: site
                .endpoints
                .iter()
                .filter(|e| {
                    page_call(&e.command.path, swept(&e.command), e.last_seen, since)
                        && !hidden(&e.command.path, hide)
                })
                .cloned()
                .collect(),
            ..site.clone()
        })
        .collect()
}

/// What an API scan that started at `since` saw of the capture, without what the
/// pages did not call ([`page_call`]) and, when `hide` is on, without the framework
/// files ([`hidden`]). The capture can still hold a Red Team sweep from before the scan.
pub(crate) fn api_seen(seen: Vec<ApiEndpoint>, since: u64, hide: bool) -> Vec<ApiEndpoint> {
    seen.into_iter()
        .filter(|ep| {
            let swept = ep.method.eq_ignore_ascii_case("GET") && is_sweep_path(&ep.path);
            page_call(&ep.path, swept, ep.last_seen, since) && !hidden(&ep.path, hide)
        })
        .collect()
}

/// An API scan's report input. Its rows are the endpoints of [`api_site`] in shelf
/// order, which is the order of the exported bundle, with what the scan saw of each.
/// The scan's other endpoints of the target's site follow, without a command.
pub(crate) fn api_report_input(
    meta: ReportMeta,
    target: &str,
    seen: &[ApiEndpoint],
    shelf: &[ShelfSite],
    mcp: Option<McpInfo>,
    since: u64,
) -> ReportInput {
    let site = api_site(shelf, target);
    let mut endpoints: Vec<EndpointRow> = site
        .into_iter()
        .flat_map(|site| {
            site.endpoints.iter().map(move |e| {
                let saw = seen.iter().find(|ep| {
                    joined(std::slice::from_ref(site), ep).is_some_and(|j| std::ptr::eq(j, e))
                });
                EndpointRow {
                    host: saw.map_or_else(|| site.title.clone(), host_of),
                    method: e.command.method.clone(),
                    path: e.command.path.clone(),
                    calls: saw.map_or(e.calls as usize, |ep| ep.count),
                    statuses: saw.map_or_else(
                        || Some(e.last_status).filter(|s| *s > 0).into_iter().collect(),
                        |ep| ep.statuses.clone(),
                    ),
                    shelf: Some(e.clone()),
                    summary: None,
                    earlier_session: earlier_session(e, since),
                }
            })
        })
        .collect();
    let target_site = site_of(&normalize_address(target)).filter(|site| !site.is_empty());
    let unjoined = seen.iter().filter(|ep| {
        target_site.is_some()
            && site_of(&ep.origin) == target_site
            && site.is_none_or(|site| {
                ep.origin != site.base_url || joined(std::slice::from_ref(site), ep).is_none()
            })
    });
    endpoints.extend(unjoined.map(|ep| EndpointRow {
        host: host_of(ep),
        method: ep.method.clone(),
        path: ep.path.clone(),
        calls: ep.count,
        statuses: ep.statuses.clone(),
        shelf: None,
        summary: None,
        earlier_session: false,
    }));
    ReportInput {
        meta,
        endpoints,
        findings: Vec::new(),
        findings_markdown: String::new(),
        summary_missing: None,
        kind: ReportKind::ApiScan,
        mcp,
        source: None,
    }
}

/// Bytes of one body the static pass reads. A larger bundle is read up to here.
const SOURCE_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Bytes of all bodies the static pass reads, so a report stays quick to build.
const SOURCE_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// The target site's captured rows the static pass reads, copied out of `store` with
/// each body cut to [`SOURCE_BODY_BYTES`] and all of them to [`SOURCE_TOTAL_BYTES`], so
/// the traffic lock is not held while the pass scans.
pub(crate) fn source_rows(target: &str, store: &TrafficStore) -> Vec<StoredRequest> {
    let site = site_of(&normalize_address(target)).filter(|site| !site.is_empty());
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
    store
        .list(&ListFilter {
            limit: Some(500),
            ..ListFilter::default()
        })
        .into_iter()
        .filter(|row| site.is_some() && site_of(&row.url) == site)
        .map(|row| StoredRequest {
            url: row.url.clone(),
            resource_type: row.resource_type.clone(),
            started_at: row.started_at,
            request_headers: row.request_headers.clone(),
            request_post_data: cut(&row.request_post_data),
            response_body: cut(&row.response_body),
            response_body_base64: row.response_body_base64,
            ..StoredRequest::default()
        })
        .collect()
}

/// The static pass of an API scan over [`source_rows`]: what the target site's
/// scripts (fetched and inline) name, and the masked secrets its captured requests
/// carry in scripts, bodies and credential headers. No model. A row is `seen` when
/// the scan saw the call in traffic. Nothing of another site is listed, and no text
/// leaves here with a secret whole: see [`scrub`] and [`report_mask`].
pub(crate) fn api_source(
    target: &str,
    rows: &[StoredRequest],
    seen: &[ApiEndpoint],
) -> SourceFindings {
    let target = normalize_address(target);
    let site = site_of(&target).filter(|site| !site.is_empty());
    let on_site = |url: &str| {
        // `site_of` knows http(s) only; a socket's host is read the same way.
        let url = url.replacen("ws", "http", usize::from(url.starts_with("ws")));
        site.is_some() && site_of(&url) == site
    };
    let mut scripts: Vec<&StoredRequest> = rows
        .iter()
        .filter(|row| row.resource_type == "Script" && row.response_body_base64 != Some(true))
        .collect();
    // Page order, so the report lists what comes first in the page first.
    scripts.sort_by(|a, b| (a.started_at, &a.url).cmp(&(b.started_at, &b.url)));
    let bodies: Vec<(&str, &str)> = scripts
        .iter()
        .filter_map(|row| Some((row.url.as_str(), row.response_body.as_deref()?)))
        .collect();
    let mut found = scan_sources(&bodies);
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
    for e in &mut found.endpoints {
        e.seen = seen_in(seen, &e.method, &e.url);
        e.url = scrub(&e.url);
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
            // One value found in a script and again in the header it is sent in.
            if known.insert(hit.masked.clone()) {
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
fn report_mask(value: &str) -> String {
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
        .replace_all(text, "${scheme}${user}:****@")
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
fn page_path(url: &str) -> String {
    let path = url_path(url);
    let tag = path.find("#inline-script-").map_or("", |at| &path[at..]);
    // A path segment can be a token too, e.g. a magic link's JWT.
    scrub(&format!(
        "{}{tag}",
        path.split(['?', '#']).next().unwrap_or(path)
    ))
}

/// Whether the scan saw `method url` in traffic. The query is ignored, and an `:id`
/// segment of the map matches any segment.
fn seen_in(seen: &[ApiEndpoint], method: &str, url: &str) -> bool {
    let path = url_path(url);
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let segs: Vec<&str> = path.split('/').collect();
    seen.iter().any(|ep| {
        let theirs: Vec<&str> = ep
            .path
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .split('/')
            .collect();
        ep.method.eq_ignore_ascii_case(method)
            && theirs.len() == segs.len()
            && theirs
                .iter()
                .zip(&segs)
                .all(|(t, s)| t == s || t.starts_with(':'))
    })
}

/// Whether "hide static" keeps the endpoint at `path` out of an API scan's lists: a
/// framework file ([`rever_core::traffic::is_framework_path`]). The API Map's wider
/// asset rule is not used: a scan's outputs keep `/products.json` and the like.
fn hidden(path: &str, hide: bool) -> bool {
    hide && rever_core::traffic::is_framework_path(path)
}

/// How many page calls of the target's site (every host of it) "hide static" keeps out
/// of the API scan that started at `since`.
pub(crate) fn api_hidden(shelf: &[ShelfSite], target: &str, since: u64) -> usize {
    let site = site_of(&normalize_address(target)).filter(|site| !site.is_empty());
    api_shelf(shelf, since, false)
        .iter()
        .filter(|s| site.is_some() && site_of(&s.base_url) == site)
        .flat_map(|s| &s.endpoints)
        .filter(|e| hidden(&e.command.path, true))
        .count()
}

/// Whether the shelf last saw `e` before the scan that started at `since`: the one rule
/// of the map and the report cards. A scan's pump takes the capture into the shelf as
/// it records it, so what the scan saw is never older than `since` here.
fn earlier_session(e: &ShelfEndpoint, since: u64) -> bool {
    e.last_seen < since
}

/// What `Copy map` copies and what the scan's Markdown report holds: every command of
/// the API site with its request, effect and flags. The endpoints last seen before the
/// scan started at `since` follow in their own group, each with its last status. An
/// endpoint with a summary is listed with it.
pub(crate) fn api_map_markdown(
    site: Option<&ShelfSite>,
    since: u64,
    summaries: &Summaries,
    hidden: usize,
    lang: Lang,
) -> String {
    let t = |key: &'static str, n: usize| lang.t(key).replace("{n}", &n.to_string());
    let hidden_line = if hidden > 0 {
        format!("{}\n\n", t("apiScan.map.hidden", hidden))
    } else {
        String::new()
    };
    let Some(site) = site.filter(|site| !site.endpoints.is_empty()) else {
        return format!("{}{hidden_line}", lang.t("apiScan.map.none"));
    };
    let block = |endpoints: &[&ShelfEndpoint]| {
        let data = CliData {
            site: rever_cli_spec::cli_spec::slug_site(&site.title),
            title: site.title.clone(),
            base_url: site.base_url.clone(),
            commands: endpoints.iter().map(|e| e.command.clone()).collect(),
            writes: false,
        };
        format!("```\n{}\n```\n", describe_cli(&data, None))
    };
    let (now, earlier): (Vec<&ShelfEndpoint>, Vec<&ShelfEndpoint>) = site
        .endpoints
        .iter()
        .partition(|e| !earlier_session(e, since));
    let summary = |e: &ShelfEndpoint| {
        let summary = summaries.get(&crate::scan_summary::key(
            &e.command.method,
            &e.command.path,
        ))?;
        let text = format!("{} {}", summary.purpose, summary.detail);
        Some(md_text(text.trim_end()))
    };
    let mut out = format!(
        "{}\n\n{hidden_line}",
        lang.t("apiScan.map.title").replace("{host}", &site.title)
    );
    let summarized = site.endpoints.iter().filter_map(summary).count();
    if summarized > 0 {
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
    out
}

/// Model-written text as Markdown shows it: no code span, link, tag or emphasis of its own.
fn md_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\`*_[]()<>#|".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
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
    let mut bundle = ApiBundle::from_site(site, summaries);
    bundle.generator = generator.to_owned();
    let sent = credentials_sent(captured, &site.base_url);
    if !sent.is_empty() {
        bundle.auth = Auth {
            mode: AuthMode::Env,
            env: Some(
                CREDENTIALS
                    .iter()
                    .filter(|(name, _)| sent.contains(name))
                    .map(|(name, variable)| ((*name).to_owned(), (*variable).to_owned()))
                    .collect(),
            ),
            file: None,
        };
    }
    bundle
}

/// The credential headers the captured calls to `origin` sent.
fn credentials_sent(captured: &[StoredRequest], origin: &str) -> Vec<&'static str> {
    CREDENTIALS
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| of_origin(captured, origin).any(|row| header(row, name).is_some()))
        .collect()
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
    let names = CREDENTIALS
        .iter()
        .map(|(name, _)| (*name).to_owned())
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
    use rever_cli_spec::cli_spec::{CliCommand, CliEffect, Record};

    use super::*;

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
        let found = api_source(
            target,
            &source_rows(target, &store),
            &[seen("http://127.0.0.1:8120", "GET", "/api/users")],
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
        let found = api_source(target, &source_rows(target, &store), &[]);
        assert!(!found.secrets.is_empty() && !found.comment_params.is_empty());
        let meta = report_meta(target, "full", 1, 60, false, 0);
        let mut input = api_report_input(meta, target, &[], &[], None, 0);
        input.source = Some(found);
        let html = rever_scan_report::render(&input);
        let markdown = api_map_markdown(None, 0, &Summaries::new(), 0, Lang::En);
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
            command: CliCommand {
                fixed_headers: Default::default(),
                name: path.to_owned(),
                desc: format!("Observed {method} {path}"),
                method: method.to_owned(),
                path: path.to_owned(),
                effect: CliEffect::Read,
                evidence_request_ids: Vec::new(),
                params: Record::default(),
                query: Record::default(),
                body: None,
                session_headers: Vec::new(),
                response_pointers: Vec::new(),
                headers: Record::default(),
                extract: None,
            },
            tag: "api".to_owned(),
            calls: 9,
            last_status: 201,
            last_seen: 0,
        }
    }

    pub(crate) fn site(base_url: &str, endpoints: Vec<ShelfEndpoint>) -> ShelfSite {
        ShelfSite {
            version: 1,
            base_url: base_url.to_owned(),
            title: base_url.trim_start_matches("http://").to_owned(),
            endpoints,
            saved: Vec::new(),
            updated_at: 0,
        }
    }

    const ORIGIN: &str = "http://127.0.0.1:8780";

    fn input(seen: &[ApiEndpoint], shelf: &[ShelfSite]) -> ReportInput {
        report_input(
            ReportMeta::default(),
            "127.0.0.1:8780",
            seen,
            shelf,
            Vec::new(),
            String::new(),
        )
    }

    #[test]
    fn meta_names_the_target_by_host_and_port() {
        let meta = report_meta("127.0.0.1:8780/shop", "full", 8, 1574, false, 0);
        assert_eq!(meta.target, "127.0.0.1:8780");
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
            let shelf = api_shelf(&[site(ORIGIN, endpoints)], 100, true);
            shelf[0]
                .endpoints
                .iter()
                .map(|e| e.command.path.clone())
                .collect()
        }

        #[test]
        fn hide_static_keeps_framework_files_out_of_the_scan_lists() {
            let files = vec![
                seen_at("/_next/data/b1/portfolio/create.json", 100),
                seen_at("/_next/static/chunks/main.js", 100),
                seen_at("/api/me", 100),
            ];
            assert_eq!(kept(files.clone()), ["/api/me"]);
            let all = api_shelf(&[site(ORIGIN, files.clone())], 100, false);
            assert_eq!(all[0].endpoints.len(), 3);
            assert_eq!(api_hidden(&[site(ORIGIN, files)], ORIGIN, 100), 2);
            let page = |path: &str| ApiEndpoint {
                last_seen: 100,
                ..seen(ORIGIN, "GET", path)
            };
            let seen_paths = |hide| -> Vec<String> {
                api_seen(
                    vec![page("/_next/data/b1/x.json"), page("/api/me")],
                    100,
                    hide,
                )
                .into_iter()
                .map(|ep| ep.path)
                .collect()
            };
            assert_eq!(seen_paths(true), ["/api/me"]);
            assert_eq!(seen_paths(false).len(), 2);
        }

        #[test]
        fn a_scan_drops_only_framework_files_and_keeps_json_apis() {
            let paths = [
                "/_next/data/b1/x.json",
                "/_next/static/chunks/a.js",
                "/v1/export.json",
                "/products.json",
                "/users/{id0}.json",
            ];
            let kept_paths = &paths[2..];
            let files: Vec<ShelfEndpoint> = paths.iter().map(|path| seen_at(path, 100)).collect();
            let shelf = api_shelf(&[site(ORIGIN, files.clone())], 100, true);
            let page = |path: &str| ApiEndpoint {
                last_seen: 100,
                ..seen(ORIGIN, "GET", path)
            };
            let seen = api_seen(paths.iter().map(|path| page(path)).collect(), 100, true);
            assert_eq!(
                seen.iter().map(|ep| ep.path.as_str()).collect::<Vec<_>>(),
                kept_paths
            );
            // The report and the summary step read the same rows.
            let input = api_report_input(ReportMeta::default(), ORIGIN, &seen, &shelf, None, 100);
            let rows: Vec<&str> = input
                .endpoints
                .iter()
                .map(|row| row.path.as_str())
                .collect();
            assert_eq!(rows, kept_paths);
            let items = crate::scan_summary::items(&input.endpoints, &[]);
            let asked: Vec<&str> = items.iter().map(|item| item.key.1.as_str()).collect();
            assert_eq!(asked, kept_paths);
            // The export.
            let bundle = api_bundle(&shelf[0], &[], "rever test", &Record::new());
            let exported: Vec<&str> = bundle
                .endpoints
                .iter()
                .map(|endpoint| endpoint.command.path.as_str())
                .collect();
            assert_eq!(exported, kept_paths);
            assert_eq!(api_hidden(&[site(ORIGIN, files)], ORIGIN, 100), 2);
        }

        #[test]
        fn the_map_counts_the_hidden_files_and_names_the_switch() {
            let shelf = site(ORIGIN, vec![seen_at("/api/me", 100)]);
            let map = api_map_markdown(Some(&shelf), 100, &Summaries::new(), 2, Lang::En);
            assert!(
                map.contains(
                    "2 framework file(s) of this site are hidden. Turn off Hide static in the \
                     API Map to list them in the next report."
                ),
                "{map}"
            );
            let none = api_map_markdown(Some(&shelf), 100, &Summaries::new(), 0, Lang::En);
            assert!(!none.contains("hidden"), "{none}");
        }

        #[test]
        fn the_map_speaks_korean_for_a_korean_user() {
            let shelf = site(
                ORIGIN,
                vec![seen_at("/api/me", 50), seen_at("/api/cart", 100)],
            );
            let summaries: Summaries = [(
                crate::scan_summary::key("GET", "/api/cart"),
                rever_scan_report::Summary {
                    purpose: "장바구니를 읽습니다.".to_owned(),
                    detail: String::new(),
                },
            )]
            .into_iter()
            .collect();
            let map = api_map_markdown(Some(&shelf), 100, &summaries, 3, Lang::Ko);
            for line in [
                format!("# {} API 지도", shelf.title),
                format!("{}의 엔드포인트 2개 중 1개를 요약했습니다.", shelf.title),
                "스캔 중에 엔드포인트 1개를 호출했습니다.".to_owned(),
                "## 이전 세션에서 본 엔드포인트".to_owned(),
                "엔드포인트 1개입니다. 이번 스캔은 이 엔드포인트를 호출하지 않았습니다.".to_owned(),
                "마지막 상태 201".to_owned(),
                "이 사이트의 프레임워크 파일 3개를 숨겼습니다.".to_owned(),
                "- `GET /api/cart`: 장바구니를 읽습니다.".to_owned(),
            ] {
                assert!(map.contains(&line), "{line}\n{map}");
            }
            // The CLI block stays English.
            assert!(map.contains("effect: read"), "{map}");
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
            let paths: Vec<String> = api_seen(vec![before, page], 100, true)
                .into_iter()
                .map(|ep| ep.path)
                .collect();
            assert_eq!(paths, ["/api/me"]);
        }

        #[test]
        fn the_api_site_is_the_target_origin_when_it_has_endpoints() {
            let shelf = [
                site("http://other.test", vec![structure("GET", "/a")]),
                site(ORIGIN, vec![structure("GET", "/api/cart")]),
            ];
            assert_eq!(
                api_site(&shelf, ORIGIN).map(|s| s.base_url.as_str()),
                Some(ORIGIN)
            );
        }

        #[test]
        fn the_api_site_falls_back_to_the_busiest_site_of_the_same_domain() {
            let shelf = [
                site("https://shop.test", Vec::new()),
                site("https://static.shop.test", vec![structure("GET", "/a")]),
                site(
                    "https://api.shop.test",
                    vec![structure("GET", "/a"), structure("GET", "/b")],
                ),
                site(
                    "https://elsewhere.test",
                    vec![
                        structure("GET", "/a"),
                        structure("GET", "/b"),
                        structure("GET", "/c"),
                    ],
                ),
            ];
            assert_eq!(
                api_site(&shelf, "https://shop.test/").map(|s| s.base_url.as_str()),
                Some("https://api.shop.test")
            );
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
                &shelf,
                None,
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
            let input = api_report_input(ReportMeta::default(), ORIGIN, &[], &[], None, 0);
            assert_eq!((input.kind, input.findings.len()), (ReportKind::ApiScan, 0));
        }

        #[test]
        fn the_api_report_names_its_tools_as_the_bundle_does() {
            let named = |name: &str, path: &str| {
                let mut endpoint = structure("GET", path);
                endpoint.command.name = name.to_owned();
                endpoint
            };
            // Two names that clash once cut to 64 characters: order picks the suffix.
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
                &shelf,
                None,
                0,
            ))
            .replace("<wbr>", "");
            let bundle = api_bundle(&shelf[0], &[], "rever test", &Record::new());
            for tool in bundle.tools() {
                assert!(html.contains(&tool.name), "{} is missing", tool.name);
            }
        }

        #[test]
        fn the_map_lists_every_command_of_the_site() {
            let shelf = site(ORIGIN, vec![structure("GET", "/api/cart")]);
            let map = api_map_markdown(Some(&shelf), 0, &Summaries::new(), 0, Lang::En);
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
                    crate::scan_summary::key("GET", "/api/cart"),
                    summary("Reads the cart."),
                ),
                (
                    crate::scan_summary::key("GET", "/api/me"),
                    summary("Reads the user."),
                ),
            ]
            .into_iter()
            .collect();
            let map = api_map_markdown(Some(&shelf), 100, &summaries, 0, Lang::En);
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
                crate::scan_summary::key("GET", "/api/cart"),
                rever_scan_report::Summary {
                    purpose: "Reads `x` [here](http://made.up) <b>now</b> *a*_b_.".to_owned(),
                    detail: String::new(),
                },
            )]
            .into_iter()
            .collect();
            let map = api_map_markdown(Some(&shelf), 100, &summaries, 0, Lang::En);
            assert!(
                map.contains(
                    r"- `GET /api/cart`: Reads \`x\` \[here\]\(http://made.up\) \<b\>now\</b\> \*a\*\_b\_."
                ),
                "{map}"
            );
        }

        #[test]
        fn the_map_of_nothing_says_so() {
            assert!(
                api_map_markdown(None, 0, &Summaries::new(), 0, Lang::En)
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
            let map = api_map_markdown(Some(&shelf), 100, &Summaries::new(), 0, Lang::En);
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
                !api_map_markdown(Some(&shelf), 100, &Summaries::new(), 0, Lang::En)
                    .contains("earlier session")
            );
        }

        #[test]
        fn a_report_card_marks_an_endpoint_of_an_earlier_session() {
            let shelf = [site(
                ORIGIN,
                vec![seen_at("/api/me", 50), seen_at("/api/cart", 100)],
            )];
            let input = api_report_input(ReportMeta::default(), ORIGIN, &[], &shelf, None, 100);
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
            let input = api_report_input(ReportMeta::default(), ORIGIN, &seen, &shelf, None, 100);
            let map = api_map_markdown(Some(&shelf[0]), 100, &Summaries::new(), 0, Lang::En);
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
}
