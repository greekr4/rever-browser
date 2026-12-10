//! The scan's HTML report: the endpoints the scan saw, joined with the Client shelf's
//! structure and handed to `rever_scan_report`. There is no summary yet, so each card
//! shows the compiler's description in its place.

use rever_analysis::endpoints::site_of;
use rever_cli_spec::shelf::{ShelfEndpoint, ShelfSite};
use rever_core::address::normalize_address;
use rever_scan_report::{EndpointRow, ReportInput, ReportKind, ReportMeta};
use rever_tools_redteam::findings::Finding;
use rever_ui_apimap::api_map_panel::{ApiEndpoint, host_of};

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
    });
    rows.collect()
}

#[cfg(test)]
mod tests {
    use rever_cli_spec::cli_spec::{CliCommand, CliEffect, Record};

    use super::*;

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

    fn structure(method: &str, path: &str) -> ShelfEndpoint {
        ShelfEndpoint {
            command: CliCommand {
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
                extract: None,
            },
            tag: "api".to_owned(),
            calls: 9,
            last_status: 201,
            last_seen: 0,
        }
    }

    fn site(base_url: &str, endpoints: Vec<ShelfEndpoint>) -> ShelfSite {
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
}
